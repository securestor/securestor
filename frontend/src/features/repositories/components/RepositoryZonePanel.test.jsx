import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import RepositoryZonePanel from './RepositoryZonePanel';
import { api } from '../../../services/api';

const user = { can: () => true, isSuperAdmin: false };
vi.mock('../../../services/api', () => ({ api: { get: vi.fn(), post: vi.fn(), put: vi.fn() } }));
vi.mock('../../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: vi.fn(), showError: vi.fn() }) }));
vi.mock('../../../hooks/useTranslation', () => ({ useTranslation: () => ({ t: (key) => key }) }));
vi.mock('../../../hooks/useCurrentUser', () => ({ useCurrentUser: () => user }));

const DISK = { id: 'd', name: 'Default', kind: 'default', allowed: true, default: true };
const CLOUD = { id: 'c', name: 'Cloud', kind: 'object_store', remote: true, encrypted: true, allowed: true };
const loads = (ofRepository, zones = [DISK, CLOUD]) => api.get.mockImplementation(async (path) => (path === '/storage/zones' ? { zones } : ofRepository));
const show = () => render(<RepositoryZonePanel repository={{ id: 'r1', repository_type: 'local' }} />);

beforeEach(() => { vi.clearAllMocks(); user.can = () => true; user.isSuperAdmin = false; });

test('moves a repository to another zone and shows the progress', async () => {
  loads({ zone: DISK });
  api.post.mockResolvedValue({ zone: CLOUD, move: { state: 'open', files_moved: 1, files_left: 3, bytes_moved: 5, waiting_for: 'uploads', from_name: 'Default', to_name: 'Cloud' } });
  show();
  userEvent.click(await screen.findByRole('radio', { name: /Cloud/ }));
  expect(screen.getByText('zones.toCloud')).toBeInTheDocument();
  userEvent.click(screen.getByRole('button', { name: 'zones.move' }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith('/repositories/r1/zone', { zone_id: 'c' }));
  expect(await screen.findByRole('progressbar')).toHaveAttribute('aria-valuenow', '25');
  expect(screen.getByText('zones.waiting.uploads')).toBeInTheDocument();
});

test('only a platform administrator may take a repository out of a confined zone, with a reason', async () => {
  loads({ zone: { ...DISK, confined: true } });
  const { unmount } = show();
  expect(await screen.findByText('zones.locked')).toBeInTheDocument();
  expect(screen.queryByRole('radio')).not.toBeInTheDocument();
  unmount();

  user.isSuperAdmin = true;
  api.post.mockResolvedValue({ zone: CLOUD });
  show();
  userEvent.click(await screen.findByRole('radio', { name: /Cloud/ }));
  userEvent.type(screen.getByLabelText('zones.reason'), 'Approved');
  userEvent.click(screen.getByRole('button', { name: 'zones.move' }));
  await waitFor(() => expect(api.post).toHaveBeenCalledWith('/repositories/r1/zone', { zone_id: 'c', reason: 'Approved' }));
});

test('a reader sees the zone, and a failure is not shown as nothing', async () => {
  user.can = () => false;
  loads({ zone: CLOUD });
  const { unmount } = show();
  expect(await screen.findByText('Cloud')).toBeInTheDocument();
  expect(screen.queryByRole('radio')).not.toBeInTheDocument();
  unmount();
  api.get.mockRejectedValue(new Error('offline'));
  show();
  expect(await screen.findByRole('alert')).toHaveTextContent('zones.loadFailed');
});
