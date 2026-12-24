import '@testing-library/jest-dom';
import { fireEvent, render, screen } from '@testing-library/react';
import { api } from '../../services/api';
import { EncryptionPolicyManagement } from './EncryptionPolicyManagement';

jest.mock('../../services/api', () => ({ api: { get: jest.fn(), post: jest.fn() } }));
jest.mock('../../context/ToastContext', () => {
  const toast = { showSuccess: jest.fn(), showError: jest.fn() };
  return { useToast: () => toast };
});

const serve = (status, backups = []) => api.get.mockImplementation(async (path) => (
  path === '/encryption/status' ? { algorithm: 'AES-256-GCM', files: 10, encrypted_files: 8, ...status } : { backups }));

test('shows the real state and checks a backup', async () => {
  serve({ mode: 'local', backups_configured: true }, [{ backup_id: 'b1', timestamp: '2026-12-24T10:00:00Z', encrypted_size: 2048 }]);
  api.post.mockResolvedValue({ overall_pass: true, report: { db_objects: 40, blob_files: 8 } });
  render(<EncryptionPolicyManagement />);
  expect(await screen.findByText('Local master key')).toBeInTheDocument();
  expect(screen.getByText('8 of 10')).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Check' }));
  expect(await screen.findByRole('status')).toHaveTextContent('40 database objects, 8 files');
  expect(api.post).toHaveBeenCalledWith('/encryption/backups/b1/verify', {});
});

test('says when backups are not set up', async () => {
  serve({ mode: 'mock', backups_configured: false });
  render(<EncryptionPolicyManagement />);
  expect(await screen.findByText(/Backups are not set up/)).toBeInTheDocument();
  expect(screen.getByText(/protects nothing/)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Create backup' })).not.toBeInTheDocument();
});
