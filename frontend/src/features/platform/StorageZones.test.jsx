import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import StorageZones from './StorageZones';
import { platformApi } from './platformApi';
import { connectionFor, preset, withRegion } from './zoneSettings';

vi.mock('../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: vi.fn(), showError: vi.fn() }) }));
vi.mock('./platformApi', () => ({ platformApi: { zones: vi.fn(), checkZone: vi.fn(), createZone: vi.fn(), updateZone: vi.fn(), deleteZone: vi.fn(), tenants: vi.fn() } }));

const MAIN = { id: 'd', name: 'Default', description: '', kind: 'default', confined: false, all_tenants: true, tenant_ids: [], settings: {}, files: 3, bytes: 2048, repositories: 2, state: 'ok' };
const CLOUD = { ...MAIN, id: 'c', name: 'Cloud', kind: 'object_store', confined: true, keys: true, settings: { provider: 'ovh', backend: 's3', bucket: 'files', region: 'gra', endpoint: 'https://s3.gra.io.cloud.ovh.net' } };
const answer = (values) => ({ zones: [MAIN], moves: [], master_key: 'local', no_object_stores: '', disk_available: false, servers_not_ready: [], ...values });

beforeEach(() => {
  vi.resetAllMocks();
  platformApi.tenants.mockResolvedValue({ tenants: [{ id: 't1', name: 'Acme' }], total: 1 });
});

test('adds a zone at a European provider with its address filled in', async () => {
  platformApi.zones.mockResolvedValue(answer());
  platformApi.createZone.mockResolvedValue({ id: 'n' });
  render(<StorageZones />);
  userEvent.click(await screen.findByRole('button', { name: 'Add a zone' }));
  const form = within(screen.getByRole('dialog'));
  userEvent.type(form.getByLabelText(/^Name/), 'Germany');
  userEvent.selectOptions(form.getByLabelText('Where'), 'scaleway');
  expect(form.getByLabelText(/^Endpoint/)).toHaveValue('https://s3.fr-par.scw.cloud');
  userEvent.type(form.getByLabelText(/^Bucket(?! name)/), 'files');
  userEvent.click(form.getByLabelText(/^An access key/));
  userEvent.type(form.getByLabelText('Access key ID'), 'id');
  userEvent.type(form.getByLabelText('Secret access key'), 'topsecret');
  userEvent.click(form.getByLabelText(/^Files may not leave/));
  userEvent.click(form.getByLabelText('All organizations'));
  userEvent.click(await form.findByLabelText('Acme'));
  expect(form.getByText(/without them nobody can read the files/)).toBeInTheDocument();
  userEvent.click(form.getByRole('button', { name: 'Test and save' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  expect(platformApi.createZone).toHaveBeenCalledWith(expect.objectContaining({
    name: 'Germany', kind: 'object_store', provider: 'scaleway', confined: true, all_tenants: false, tenant_ids: ['t1'], keep_keys: false,
    connection: expect.objectContaining({ bucket: 'files', part_size_mb: 64, secret_access_key: 'topsecret' }),
  }));
});

test('keeps the form open and names the step when the storage does not work', async () => {
  platformApi.zones.mockResolvedValue(answer());
  platformApi.createZone.mockResolvedValue({ result: { ok: false, store: 's3://x/', steps: [{ name: 'write', ok: true }, { name: 'large', ok: false, message: 'Too many parts.' }] } });
  render(<StorageZones />);
  userEvent.click(await screen.findByRole('button', { name: 'Add a zone' }));
  const form = within(screen.getByRole('dialog'));
  userEvent.type(form.getByLabelText(/^Name/), 'X');
  userEvent.type(form.getByLabelText(/^Region/), 'eu-central-1');
  userEvent.type(form.getByLabelText(/^Bucket(?! name)/), 'x');
  userEvent.click(form.getByRole('button', { name: 'Test and save' }));
  expect(await screen.findByText('Too many parts.')).toBeInTheDocument();
  expect(screen.getByRole('dialog')).toBeInTheDocument();
});

test('asks for a reason before files may leave a zone, and leaves the connection alone', async () => {
  platformApi.zones.mockResolvedValue(answer({ zones: [MAIN, CLOUD] }));
  platformApi.updateZone.mockResolvedValue({ saved: true });
  render(<StorageZones />);
  expect(await screen.findByText('OVHcloud, gra')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Delete Default' })).not.toBeInTheDocument();
  userEvent.click(screen.getByRole('button', { name: 'Change Cloud' }));
  const form = within(screen.getByRole('dialog'));
  userEvent.click(form.getByLabelText(/^Files may not leave/));
  userEvent.type(form.getByLabelText(/^Reason/), 'Contract ended');
  userEvent.click(form.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(platformApi.updateZone).toHaveBeenCalled());
  const [id, body] = platformApi.updateZone.mock.calls[0];
  expect(id).toBe('c');
  expect(body).toMatchObject({ confined: false, reason: 'Contract ended' });
  expect(body).not.toHaveProperty('connection');
});

test('shows moves with what they wait for, and why no object store can be added', async () => {
  platformApi.zones.mockResolvedValue(answer({ no_object_stores: 'Encryption is off.', servers_not_ready: ['api-2'],
    moves: [{ id: 'm', repository_name: 'plans', from_name: 'Default', to_name: 'Cloud', state: 'open', files_moved: 4, bytes_moved: 10, files_left: 2, waiting_for: 'unreachable', created_at: '2026-12-01T10:00:00Z' }] }));
  render(<StorageZones />);
  expect(await screen.findByText('Encryption is off.')).toBeInTheDocument();
  expect(screen.getByText(/older version.*api-2/)).toBeInTheDocument();
  expect(screen.getByText(/does not answer/)).toBeInTheDocument();
  expect(screen.getByText(/2 files left/)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Add a zone' })).not.toBeInTheDocument();
});

test('sends only the fields of the chosen backend, and keeps an endpoint that was typed', () => {
  const f = { ...preset('stackit'), bucket: 'b', prefix: '', identity: 'server', secret_access_key: 'old' };
  expect(connectionFor(f)).not.toHaveProperty('secret_access_key');
  expect(withRegion(f, 'eu02').endpoint).toBe('https://object.storage.eu02.onstackit.cloud');
  expect(withRegion({ ...f, endpoint: 'https://own' }, 'eu02')).toEqual({ region: 'eu02' });
  expect(connectionFor({ ...f, backend: 'gcs', identity: 'keys', gcs_credentials: '{}' })).toEqual({ backend: 'gcs', bucket: 'b', prefix: '', gcs_credentials: '{}' });
});
