import React from 'react';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import CacheManagement from './CacheManagement';
import { api } from '../../services/api';
import { useCurrentUser } from '../../hooks/useCurrentUser';
import { confirmAction } from '../../components/common/ConfirmDialog/confirmAction';

const mockToast = { showDeleted: vi.fn(), showError: vi.fn(), showWarning: vi.fn() };
vi.mock('../../context/ToastContext', () => ({ useToast: () => mockToast }));
vi.mock('../../components/common/ConfirmDialog/confirmAction', () => ({ confirmAction: vi.fn(async () => true) }));

vi.mock('../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key) => key }),
}));
vi.mock('../../hooks/useCurrentUser', () => ({ useCurrentUser: vi.fn() }));
vi.mock('../../services/api', () => ({
  api: {
    get: vi.fn(),
    post: vi.fn(),
    delete: vi.fn(),
    getCurrentTenantSlug: () => 'acme',
    getCurrentTenantId: () => null,
    baseURL: '/api/v1',
  },
}));

const items = [
  { id: 'a', artifact_path: 'lodash/-/lodash-4.17.21.tgz', artifact_type: 'npm', size_bytes: 10, hit_count: 3,
    scan_status: 'completed', in_cache: true },
  { id: 'b', artifact_path: 'junit/junit/4.13/junit-4.13.jar', artifact_type: 'maven', size_bytes: 20, hit_count: 1,
    scan_status: 'quarantined', in_cache: false },
];

const stats = { total_items: 2, total_size_bytes: 30, pending_scans: 0, quarantined_items: 1, avg_hit_count: 2 };

const mockApi = ({ withStore = false, totalPages = 1 } = {}) => {
  api.get.mockImplementation((url) => {
    if (url.startsWith('/cache/items')) {
      return Promise.resolve({ items, total: 2, total_pages: totalPages });
    }
    return Promise.resolve(withStore
      ? { ...stats, proxy_store: { entries: 5, size_bytes: 2048, max_bytes: 0,
        shared: { store: 's3://bucket/', entries: 9, size_bytes: 4096, measured_at: '2026-12-18T10:00:00Z' } } }
      : stats);
  });
};

beforeEach(() => {
  vi.clearAllMocks();
  confirmAction.mockResolvedValue(true);
});

describe('CacheManagement', () => {
  it('shows tenant stats and cache presence, without platform controls for tenant admins', async () => {
    useCurrentUser.mockReturnValue({ isSuperAdmin: false });
    mockApi();
    render(<CacheManagement />);

    expect(await screen.findByText('lodash/-/lodash-4.17.21.tgz')).toBeInTheDocument();
    expect(screen.getByText('table.cached')).toBeInTheDocument();
    expect(screen.getByText('table.notCached')).toBeInTheDocument();
    expect(screen.getByText('status.quarantined')).toBeInTheDocument();
    expect(screen.queryByText('stats.proxyStore')).not.toBeInTheDocument();
    expect(screen.queryByText('buttons.flush')).not.toBeInTheDocument();
    expect(screen.queryAllByLabelText('actions.remove')).toHaveLength(0);
    // No more cache tiers on the screen.
    expect(screen.queryByText(/L1|L2|L3/)).not.toBeInTheDocument();

    // Items no longer in the cache can be neither scanned nor downloaded.
    const scans = screen.getAllByLabelText('actions.scan');
    const downloads = screen.getAllByLabelText('actions.download');
    expect(scans[0]).toBeEnabled();
    expect(downloads[0]).toBeEnabled();
    expect(scans[1]).toBeDisabled();
    expect(downloads[1]).toBeDisabled();
  });

  it('requests items with sort and paging, and pages using total_pages', async () => {
    useCurrentUser.mockReturnValue({ isSuperAdmin: false });
    mockApi({ totalPages: 3 });
    render(<CacheManagement />);

    await screen.findByText('lodash/-/lodash-4.17.21.tgz');
    expect(api.get).toHaveBeenCalledWith(expect.stringMatching(/^\/cache\/items\?page=1&limit=50&sort=last_accessed&order=desc$/));
    await userEvent.click(screen.getByText('buttons.next'));
    await waitFor(() => expect(api.get).toHaveBeenCalledWith(expect.stringContaining('page=2')));
  });

  it('marks items no scanner reads as not applicable and filters by kind', async () => {
    useCurrentUser.mockReturnValue({ isSuperAdmin: false });
    api.get.mockImplementation((url) => {
      if (url.startsWith('/cache/items')) {
        return Promise.resolve({ total: 1, total_pages: 1, items: [
          { id: 'p', artifact_path: 'lodash', artifact_type: 'npm', size_bytes: 5, hit_count: 1,
            scan_status: 'not_applicable', content_kind: 'metadata', in_cache: true },
        ] });
      }
      return Promise.resolve({ ...stats, package_items: 0, not_scannable: 1 });
    });
    render(<CacheManagement />);

    expect(await screen.findByText('status.not_applicable')).toBeInTheDocument();
    expect(within(screen.getByRole('table')).getByText('kind.metadata')).toBeInTheDocument();
    expect(screen.getByLabelText('actions.scan')).toBeDisabled();
    expect(screen.getByLabelText('actions.scan')).toHaveAttribute('title', 'actions.scanNotApplicable');

    await userEvent.selectOptions(screen.getByLabelText('filters.kind'), 'package');
    await waitFor(() => expect(api.get).toHaveBeenCalledWith(expect.stringContaining('kind=package')));
  });

  it('refreshes the list while a scan is in progress', async () => {
    vi.useFakeTimers();
    try {
      useCurrentUser.mockReturnValue({ isSuperAdmin: false });
      let status = 'scanning';
      api.get.mockImplementation((url) => {
        if (url.startsWith('/cache/items')) {
          return Promise.resolve({ total: 1, total_pages: 1, items: [
            { id: 'a', artifact_path: 'lib-1.0.jar', artifact_type: 'maven', size_bytes: 5, hit_count: 1,
              scan_status: status, content_kind: 'package', in_cache: true },
          ] });
        }
        return Promise.resolve(stats);
      });
      render(<CacheManagement />);
      expect(await screen.findByText('status.scanning')).toBeInTheDocument();

      status = 'completed';
      await act(async () => { vi.advanceTimersByTime(5000); });
      expect(await screen.findByText('status.completed')).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it('gives platform admins the store size, flush and delete', async () => {
    useCurrentUser.mockReturnValue({ isSuperAdmin: true });
    mockApi({ withStore: true });
    api.post.mockResolvedValue({});
    api.delete.mockResolvedValue({ record_deleted: false });
    render(<CacheManagement />);

    expect(await screen.findByText('stats.proxyStore')).toBeInTheDocument();
    expect(screen.getByText('stats.sharedStore')).toBeInTheDocument();

    await userEvent.click(screen.getByText('buttons.flush'));
    expect(api.post).toHaveBeenCalledWith('/cache/flush');

    await userEvent.click(screen.getAllByLabelText('actions.remove')[1]);
    expect(api.delete).toHaveBeenCalledWith('/cache/items/b');
    // A quarantined item's record is kept; the admin is told why it stays listed.
    await waitFor(() => expect(mockToast.showWarning).toHaveBeenCalledWith('messages.quarantineKept'));
  });
});
