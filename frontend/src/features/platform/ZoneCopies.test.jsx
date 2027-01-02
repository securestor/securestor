import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import StorageZones from './StorageZones';
import { platformApi } from './platformApi';
import { confirmAction } from '../../components/common/ConfirmDialog/confirmAction';

const toast = vi.hoisted(() => ({ showSuccess: vi.fn(), showError: vi.fn() }));
vi.mock('../../context/ToastContext', () => ({ useToast: () => toast }));
vi.mock('../../components/common/ConfirmDialog/confirmAction', () => ({ confirmAction: vi.fn() }));
vi.mock('./platformApi', () => ({ platformApi: { zones: vi.fn(), setZoneTargets: vi.fn(), zoneSwitch: vi.fn(), makeZoneMain: vi.fn(), checkZoneFiles: vi.fn(), stopZoneCheck: vi.fn(), convertNode: vi.fn() } }));

const zone = (id, name, values) => ({ id, name, description: '', kind: 'object_store', confined: false, all_tenants: true, tenant_ids: [], settings: { provider: 'aws' },
  files: 3, bytes: 2048, repositories: 2, copy_files: 0, copies: [], state: 'ok', ...values });
const COPY = { zone_id: 'b', name: 'Backup site', files: 1240, copied: 1200, bytes: 4096, waiting: 40, oldest_waiting: '2027-01-02T08:00:00Z', last_error: 'Nothing answers.' };
const answer = (zones, values) => ({ zones, moves: [], nodes: [], copies_allowed: true, master_key: 'local', no_object_stores: '', disk_available: false, servers_not_ready: [], ...values });

beforeEach(() => vi.resetAllMocks());

test('shows how far the copies are and changes the targets', async () => {
  platformApi.zones.mockResolvedValue(answer([zone('a', 'Main', { copies: [COPY] }), zone('b', 'Backup site'), zone('c', 'Third')]));
  platformApi.setZoneTargets.mockResolvedValue(null);
  render(<StorageZones />);
  const copies = await screen.findByRole('list', { name: 'Copies of Main' });
  expect(copies).toHaveTextContent('1,200 of 1,240 files copied');
  expect(copies).toHaveTextContent('Nothing answers. SecureStor tries again on its own.');
  userEvent.click(screen.getByRole('button', { name: 'Copies of Main' }));
  const form = within(screen.getByRole('dialog'));
  userEvent.click(form.getByLabelText(/^Backup site/));
  expect(form.getByText(/The copies in Backup site will be deleted/)).toBeInTheDocument();
  userEvent.click(form.getByLabelText(/^Third/));
  userEvent.click(form.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(platformApi.setZoneTargets).toHaveBeenCalledWith('a', ['c']));
});

test('does not offer a zone that files may leave to one that they may not leave', async () => {
  platformApi.zones.mockResolvedValue(answer([zone('a', 'Secret', { confined: true }), zone('b', 'Cloud'), zone('c', 'Safe', { confined: true })]));
  render(<StorageZones />);
  userEvent.click(await screen.findByRole('button', { name: 'Copies of Secret' }));
  const form = within(screen.getByRole('dialog'));
  expect(form.getByLabelText(/^Cloud/)).toBeDisabled();
  expect(form.getByLabelText(/^Safe/)).toBeEnabled();
});

test('without the plan existing copies can only be turned off', async () => {
  platformApi.zones.mockResolvedValue(answer([zone('a', 'Main', { copies: [COPY] }), zone('b', 'Backup site'), zone('c', 'Third')], { copies_allowed: false }));
  render(<StorageZones />);
  userEvent.click(await screen.findByRole('button', { name: 'Copies of Main' }));
  const form = within(screen.getByRole('dialog'));
  expect(form.getByLabelText(/^Backup site/)).toBeEnabled();
  expect(form.getByLabelText(/^Third/)).toBeDisabled();
  expect(form.getByText(/part of the Enterprise plan/)).toBeInTheDocument();
});

test('lists files without a copy before the main zone changes', async () => {
  platformApi.zones.mockResolvedValue(answer([zone('a', 'Main', { copies: [COPY], state: 'unavailable', message: 'No answer.', read_from_copies_at: new Date().toISOString() }), zone('b', 'Backup site')]));
  platformApi.zoneSwitch.mockResolvedValue({ from: 'Main', to: 'Backup site', repositories: 2, files: 1240, files_without_copy: 40, not_allowed: 1, examples: [{ repository: 'releases', file: 'abc', size: 10, stored_at: '2027-01-02T08:00:00Z' }] });
  platformApi.makeZoneMain.mockResolvedValue({ to: 'Backup site', repositories: 2 });
  render(<StorageZones />);
  expect(await screen.findByText(/downloads are served from copies/)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Check the files in Main' })).not.toBeInTheDocument();
  userEvent.click(screen.getByRole('button', { name: 'Change the main zone of Main' }));
  const form = within(screen.getByRole('dialog'));
  expect(await form.findByText(/40 files have no copy in Backup site/)).toBeInTheDocument();
  expect(form.getByText('releases')).toBeInTheDocument();
  expect(form.getByText(/1 repositories stay/)).toBeInTheDocument();
  userEvent.click(form.getByRole('button', { name: 'Change the main zone' }));
  await waitFor(() => expect(platformApi.makeZoneMain).toHaveBeenCalledWith('b', { from: 'a', copy_back: true, reason: '' }));
  expect(platformApi.zoneSwitch).toHaveBeenCalledWith('b', 'a');
});

test('checks the files of a zone after a question, and says what is lost', async () => {
  platformApi.zones.mockResolvedValue(answer([zone('a', 'Main', { check: { state: 'done', files_checked: 50, files_repaired: 2, files_lost: 1, finished_at: '2027-01-02T08:00:00Z' } })]));
  confirmAction.mockResolvedValueOnce(false).mockResolvedValueOnce(true);
  render(<StorageZones />);
  expect(await screen.findByText(/1 damaged or missing without a good copy/)).toBeInTheDocument();
  userEvent.click(screen.getByRole('button', { name: 'Check the files in Main' }));
  await waitFor(() => expect(confirmAction).toHaveBeenCalledTimes(1));
  expect(platformApi.checkZoneFiles).not.toHaveBeenCalled();
  userEvent.click(screen.getByRole('button', { name: 'Check the files in Main' }));
  await waitFor(() => expect(platformApi.checkZoneFiles).toHaveBeenCalledWith('a'));
});

test('names what a check found', async () => {
  const check = { state: 'done', listed: true, files_checked: 50, files_repaired: 0, files_lost: 1, files_unknown: 1, finished_at: '2027-01-02T08:00:00Z', findings: [
    { problem: 'lost', storage_id: 'app', key: 'files/ab/1', repository_id: 'r1' }, { problem: 'unknown', key: 'files/cd/2' }] };
  platformApi.zones.mockResolvedValue(answer([zone('a', 'Main', { check }), zone('b', 'Old', { check: { ...check, listed: false, files_lost: 0, files_unknown: 0, findings: undefined } })]));
  render(<StorageZones />);
  expect(await screen.findByText(/1 file that nothing mentions/)).toBeInTheDocument();
  expect(screen.getByText('files/cd/2')).toBeInTheDocument();
  expect(screen.getByText(/Damaged or missing: app/)).toBeInTheDocument();
  expect(screen.getByText(/Nothing was removed/)).toBeInTheDocument();
  expect(screen.getAllByText(/did not look for unknown files/)).toHaveLength(1);
});

test('replaces a storage node by a zone, or says why not', async () => {
  const node = { id: 'n1', name: 'nas', tenant: 'Acme', location: '/mnt/nas', active: true };
  platformApi.zones.mockResolvedValue(answer([zone('a', 'Main')], { nodes: [node, { ...node, id: 'n2', name: 'old', problem: 'Approve the folder first.' }, { ...node, id: 'n3', name: 'busy', zone_id: 'a', converting_since: '2027-01-02T08:00:00Z', files_left: 7 }] }));
  platformApi.convertNode.mockResolvedValue({ result: { ok: false, steps: [{ name: 'write', ok: false, message: 'Access is denied.' }] } });
  render(<StorageZones />);
  expect(await screen.findByText('Approve the folder first.')).toBeInTheDocument();
  expect(screen.getByText(/7 files left to copy/)).toBeInTheDocument();
  userEvent.click(screen.getByRole('button', { name: 'Replace nas of Acme by a zone' }));
  await waitFor(() => expect(toast.showError).toHaveBeenCalledWith('Access is denied.'));
  expect(platformApi.convertNode).toHaveBeenCalledWith('n1');
});
