import '@testing-library/jest-dom';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { api } from '../../services/api';
import { EncryptionPolicyManagement } from './EncryptionPolicyManagement';

vi.mock('../../services/api', () => ({ api: { get: vi.fn(), post: vi.fn() } }));
const toast = { showSuccess: vi.fn(), showError: vi.fn() };
vi.mock('../../context/ToastContext', () => ({ useToast: () => toast }));

const on = { configured: true, interval_hours: 24, retention_days: 30, keep_min: 3, contents: ['database', 'blobs'] };
const one = { backup_id: 'b1', timestamp: '2026-12-24T10:00:00Z', encrypted_size: 2048, contents: ['database', 'blobs'], files: 8 };
const serve = (status, backups = []) => api.get.mockImplementation(async (path) => (
  path === '/encryption/status'
    ? { algorithm: 'AES-256-GCM', files: 10, encrypted_files: 8, unknown_files: 0, encrypt_new_files: true, mode: 'local', backups: on, ...status }
    : { backups }));

test('shows what is encrypted and what a backup holds', async () => {
  serve({ unknown_files: 1 }, [{ ...one, check: { status: 'succeeded', finished_at: '2026-12-24T11:00:00Z', db_objects: 40, blob_files: 8 } }]);
  render(<EncryptionPolicyManagement />);
  expect(await screen.findByText('Local master key')).toBeInTheDocument();
  expect(screen.getByText('8 of 10')).toBeInTheDocument();
  expect(screen.getByText(/Not known yet for 1 version /)).toBeInTheDocument();
  expect(screen.getByText(/every 24 hours and kept for 30 days; the newest 3/)).toBeInTheDocument();
  expect(screen.getByText(/Complete and readable.*40 database objects, 8 files/)).toBeInTheDocument();
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

test('a check runs in the background and its result appears', async () => {
  serve({}, [one]);
  api.post.mockResolvedValue({ run_id: 'r1' });
  render(<EncryptionPolicyManagement />);
  const check = await screen.findByRole('button', { name: /Check the backup/ });
  vi.useFakeTimers();
  try {
    serve({ backups: { ...on, running: { kind: 'check', backup_id: 'b1', started_at: '2026-12-24T11:00:00Z' } } }, [one]);
    await act(async () => { fireEvent.click(check); });
    expect(api.post).toHaveBeenCalledWith('/encryption/backups/b1/verify', {});
    expect(screen.getByRole('status')).toHaveTextContent('Checking a backup');
    expect(check).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Create backup' })).toBeDisabled();
    serve({}, [{ ...one, check: { status: 'failed', finished_at: '2026-12-24T11:00:00Z', error: 'blobs: checksum mismatch' } }]);
    await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
    expect(screen.getByText(/Check failed.*checksum mismatch/)).toBeInTheDocument();
    expect(check).toBeEnabled();
    const calls = api.get.mock.calls.length;
    await act(async () => { await vi.advanceTimersByTimeAsync(20000); });
    expect(api.get.mock.calls.length).toBe(calls); // nothing runs, so it stops asking
  } finally {
    vi.useRealTimers();
  }
});

test('says that the last backup failed, and when one cannot be started', async () => {
  serve({ backups: { ...on, last: { status: 'failed', finished_at: '2026-12-24T11:00:00Z', error: 'disk full' } } });
  api.post.mockRejectedValue(new Error('A backup or a check is already running'));
  render(<EncryptionPolicyManagement />);
  expect(await screen.findByRole('alert')).toHaveTextContent('disk full');
  fireEvent.click(screen.getByRole('button', { name: 'Create backup' }));
  await waitFor(() => expect(toast.showError).toHaveBeenCalledWith(expect.stringContaining('already running')));
});

test('says why backups are off and that new files are not encrypted', async () => {
  serve({ mode: 'mock', encrypt_new_files: false, backups: { configured: false, off_reason: 'test_key' } });
  render(<EncryptionPolicyManagement />);
  expect(await screen.findByText(/Backups are off because this server uses the public test key/)).toBeInTheDocument();
  expect(screen.getByText(/protects nothing/)).toBeInTheDocument();
  expect(screen.getByText(/stored without encryption/)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Create backup' })).not.toBeInTheDocument();
});
