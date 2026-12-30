import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import PlatformStorage, { settingsFor } from './PlatformStorage';
import { platformApi } from './platformApi';

vi.mock('../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: vi.fn(), showError: vi.fn() }) }));
vi.mock('./platformApi', () => ({ platformApi: {
  storage: vi.fn(), testStorage: vi.fn(), connectStorage: vi.fn(), storageCredentials: vi.fn(), disconnectStorage: vi.fn(),
  copyStorage: vi.fn(), switchStorage: vi.fn(), cancelStorage: vi.fn(),
} }));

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

const connection = (values) => ({
  state: 'connected', settings: { backend: 's3', bucket: 'artifacts', region: 'eu-west-1' }, keys: false, paused: false,
  files_total: 0, files_done: 0, files_copied: 0, bytes_copied: 0, unreadable: 0, servers: [{ id: '1', hostname: 'api-1', store: 'disk' }], ...values,
});
const onDisk = (values) => ({ ...DISK, store: 'disk', can_save_keys: true, connection: values ? connection(values) : null });

test('connects a store, then offers to copy', async () => {
  platformApi.storage.mockResolvedValueOnce(onDisk()).mockResolvedValue(onDisk({}));
  platformApi.connectStorage.mockResolvedValue({ result: { ok: true, store: 's3://artifacts/', steps: [ok('write')] } });
  platformApi.copyStorage.mockResolvedValue({});
  render(<PlatformStorage />);
  userEvent.type(await screen.findByLabelText(/^Bucket(?! name)/), 'artifacts');
  userEvent.click(screen.getByRole('button', { name: 'Test and connect' }));
  userEvent.click(await screen.findByRole('button', { name: 'Copy artifacts' }));
  expect(platformApi.connectStorage).toHaveBeenCalledWith(expect.objectContaining({ backend: 's3', bucket: 'artifacts' }));
  await waitFor(() => expect(platformApi.copyStorage).toHaveBeenCalled());
  expect(screen.queryByRole('button', { name: 'Switch to this store' })).not.toBeInTheDocument();
});

test('keeps the form when the store does not work', async () => {
  platformApi.storage.mockResolvedValue({ ...onDisk(), can_save_keys: false });
  platformApi.connectStorage.mockResolvedValue({ result: { ok: false, store: 's3://x/', steps: [{ name: 'write', ok: false, message: 'Access is denied.' }] } });
  render(<PlatformStorage />);
  userEvent.type(await screen.findByLabelText(/^Bucket(?! name)/), 'x');
  expect(screen.getByText(/not saved: this server runs with the test key service/)).toBeInTheDocument();
  userEvent.click(screen.getByRole('button', { name: 'Test and connect' }));
  expect(await screen.findByText('Access is denied.')).toBeInTheDocument();
  expect(screen.getByLabelText(/^Bucket(?! name)/)).toHaveValue('x');
});

test('switches only after a confirmation that names the damaged files', async () => {
  platformApi.storage.mockResolvedValue(onDisk({ state: 'ready', unreadable: 2, unreadable_examples: ['t/r/a'] }));
  platformApi.switchStorage.mockResolvedValue({});
  render(<PlatformStorage />);
  userEvent.click(await screen.findByRole('button', { name: 'Switch to this store' }));
  expect(screen.getByText(/every API server has been restarted/)).toBeInTheDocument();
  const go = screen.getByRole('button', { name: 'Pause uploads and switch' });
  expect(go).toBeDisabled();
  userEvent.click(screen.getByLabelText(/Switch without the 2 files/));
  userEvent.click(go);
  await waitFor(() => expect(platformApi.switchStorage).toHaveBeenCalledWith(2));
});

test('shows a refusal, the progress and that a restart is needed', async () => {
  platformApi.storage.mockResolvedValue(onDisk({ state: 'switching', paused: true, files_total: 200, files_done: 50 }));
  platformApi.cancelStorage.mockRejectedValue(new Error('The switch is done.'));
  const { unmount } = render(<PlatformStorage />);
  expect(await screen.findByRole('progressbar')).toHaveAttribute('aria-valuenow', '25');
  expect(screen.getByText(/paused on all servers/)).toBeInTheDocument();
  userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(await screen.findByText('The switch is done.')).toBeInTheDocument();
  unmount();

  platformApi.storage.mockResolvedValue(onDisk({ state: 'switched' }));
  render(<PlatformStorage />);
  expect(await screen.findByText('Restart every API server now.')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Disconnect' })).not.toBeInTheDocument();
});

test('shows the connected store in use and the servers that still need a restart', async () => {
  platformApi.storage.mockResolvedValue({ ...S3, settings: undefined, store: 'object_store', can_save_keys: true, connection: connection({ state: 'switched' }) });
  render(<PlatformStorage />);
  expect(await screen.findByText('Connected on this page.')).toBeInTheDocument();
  expect(screen.getByText(/Restart these servers, too/)).toHaveTextContent('api-1');
  expect(screen.getByRole('button', { name: 'Test this storage' })).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Test and connect' })).not.toBeInTheDocument();
});

test('the settings of the server win over this page', async () => {
  platformApi.storage.mockResolvedValue({ ...DISK, store: 'settings', connection: connection({ state: 'switched' }) });
  render(<PlatformStorage />);
  expect(await screen.findByText(/BLOB_BACKEND=local/)).toBeInTheDocument();
  expect(screen.queryByText('Connected object store')).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Test connection' })).toBeInTheDocument();
});
