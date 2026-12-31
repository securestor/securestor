import React from 'react';
import { render, screen, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import PlatformStorage, { settingsFor } from './PlatformStorage';
import { platformApi } from './platformApi';

vi.mock('../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: vi.fn(), showError: vi.fn() }) }));
vi.mock('./StorageZones', () => ({ default: () => null }));
vi.mock('./platformApi', () => ({ platformApi: { storage: vi.fn(), testStorage: vi.fn() } }));

const DISK = { status: 'healthy', message: 'Volumes: 1.', storage: { kind: 'disk', data_shards: 6, parity_shards: 3, volumes: [{ path: '/data', free_bytes: 1024, total_bytes: 4096 }] } };
const S3 = { status: 'unhealthy', message: 'The object store does not answer.', storage: { kind: 'object_store', object_store: 's3://b/' }, settings: { backend: 's3', bucket: 'artifacts', region: 'eu-west-1' } };
const ok = (name) => ({ name, ok: true });

beforeEach(() => vi.resetAllMocks());

test('tests an S3 store and shows the settings without the secret', async () => {
  platformApi.storage.mockResolvedValue(DISK);
  platformApi.testStorage.mockResolvedValue({
    result: { ok: true, store: 's3://artifacts/', steps: ['write', 'read', 'list', 'delete'].map(ok) },
    env: [{ name: 'BLOB_BACKEND', value: 's3' }, { name: 'AWS_SECRET_ACCESS_KEY', value: '', secret: true }],
  });
  render(<PlatformStorage />);
  expect(await screen.findByText("This server's disks")).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Test this storage' })).not.toBeInTheDocument();

  userEvent.click(screen.getByRole('button', { name: /Test an object store/ }));
  userEvent.type(screen.getByLabelText(/^Bucket(?! name)/), 'artifacts');
  userEvent.click(screen.getByLabelText(/An access key/));
  userEvent.type(screen.getByLabelText('Access key ID'), 'id');
  userEvent.type(screen.getByLabelText('Secret access key'), 'topsecret');
  userEvent.click(screen.getByRole('button', { name: 'Test connection' }));

  const env = await screen.findByLabelText('Server settings');
  expect(env).toHaveTextContent('BLOB_BACKEND=s3');
  expect(env).not.toHaveTextContent('topsecret');
  expect(screen.getByText(/do not move by themselves/)).toBeInTheDocument();
  expect(platformApi.testStorage).toHaveBeenCalledWith(expect.objectContaining({ backend: 's3', bucket: 'artifacts', secret_access_key: 'topsecret' }));

  // A result does not stay for settings that were not tested
  userEvent.type(screen.getByLabelText(/^Prefix/), 'x');
  expect(screen.queryByLabelText('Server settings')).not.toBeInTheDocument();
});

test('shows which step failed in the storage in use, and no settings to copy', async () => {
  platformApi.storage.mockResolvedValue(S3);
  platformApi.testStorage.mockResolvedValue({ result: { ok: false, store: 's3://artifacts/', steps: [{ name: 'write', ok: false, message: 'Access is denied.', detail: 'AccessDenied' }] } });
  render(<PlatformStorage />);
  userEvent.click(await screen.findByRole('button', { name: 'Test this storage' }));
  const status = await screen.findByRole('status');
  expect(within(status).getByText('Access is denied. (AccessDenied)')).toBeInTheDocument();
  expect(within(status).getByText(/Read it back: not tried/)).toBeInTheDocument();
  expect(platformApi.testStorage).toHaveBeenCalledWith({ current: true });
  expect(screen.queryByLabelText('Server settings')).not.toBeInTheDocument();
});

test('sends only the fields of the chosen backend and sign-in', () => {
  const form = { backend: 'azure', bucket: 'c', prefix: '', identity: 'server', account_url: 'https://a.blob.core.windows.net', connection_string: 'old', region: 'r', secret_access_key: 's' };
  expect(settingsFor(form)).toEqual({ backend: 'azure', bucket: 'c', prefix: '', account_url: 'https://a.blob.core.windows.net' });
  expect(settingsFor({ ...form, backend: 'gcs' })).toEqual({ backend: 'gcs', bucket: 'c', prefix: '' });
});
