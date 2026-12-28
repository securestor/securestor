import React from 'react';
import { act, render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { SecurityScanPage, sinceOf } from './SecurityScanPage';
import { api } from '../../../../services/api';
import { SCAN_POLL_MS } from '../../../../hooks/useScanPolling';

vi.mock('../../../../services/api', () => ({ api: { get: vi.fn() } }));
vi.mock('../../../../hooks/useTranslation', () => ({ useTranslation: () => ({ t: (key, v) => (v ? `${key} ${Object.values(v).join(' ')}` : key) }) }));
vi.mock('../../../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: vi.fn(), showError: vi.fn() }) }));
vi.mock('../../../../context/DashboardContext/useDashboard', () => ({ useDashboard: () => ({ openArtifact: vi.fn() }) }));

const scans = (n) => Array.from({ length: n }, (_, i) => ({ id: `s${i}`, status: 'completed', scan_type: 'full', priority: 'normal', started_at: '2026-12-22T10:00:00Z' }));
const lastQuery = () => new URLSearchParams(api.get.mock.calls[api.get.mock.calls.length - 1][0].split('?')[1]);

beforeEach(() => { api.get.mockReset().mockResolvedValue({ scans: scans(25), total_count: 60 }); });

test('a date filter becomes a start time', () => {
  const now = new Date(2026, 11, 17, 15, 0, 0);
  expect(sinceOf('all', now)).toBeUndefined();
  expect(sinceOf('today', now)).toBe(new Date(2026, 11, 17).toISOString());
  expect(sinceOf('week', now)).toBe(new Date(now.getTime() - 7 * 86400000).toISOString());
  expect(sinceOf('month', now)).toBe(new Date(now.getTime() - 30 * 86400000).toISOString());
});

test('every filter asks the server and starts at the first page', async () => {
  render(<SecurityScanPage />);
  await screen.findByText('paging.range 1 25 60');
  expect(lastQuery().toString()).toBe('limit=25');
  fireEvent.click(screen.getByText('paging.next'));
  await screen.findByText('paging.range 26 50 60');
  expect(lastQuery().get('offset')).toBe('25');

  const choose = async (label, value, key) => {
    fireEvent.change(screen.getByLabelText(label), { target: { value } });
    await waitFor(() => expect(lastQuery().get(key)).toBeTruthy());
    return lastQuery().get(key);
  };
  expect(await choose('filters.status', 'superseded', 'status')).toBe('superseded');
  expect(lastQuery().get('offset')).toBeNull();
  expect(await choose('filters.type', 'cache', 'type')).toBe('cache');
  expect(await choose('filters.priority', 'high', 'priority')).toBe('high');
  expect(await choose('filters.date', 'week', 'since')).toMatch(/Z$/);
  expect(lastQuery().get('status')).toBe('superseded');
  fireEvent.click(screen.getByText('filters.clearAll'));
  await waitFor(() => expect(lastQuery().toString()).toBe('limit=25'));
  await screen.findByText('paging.range 1 25 60');
}, 20000);

test('says when no scan matches the filters', async () => {
  render(<SecurityScanPage />);
  await screen.findByText('paging.range 1 25 60');
  api.get.mockResolvedValue({ scans: [], total_count: 0 });
  fireEvent.change(screen.getByLabelText('filters.status'), { target: { value: 'failed' } });
  expect(await screen.findByText('table.noMatch')).toBeInTheDocument();
});

test('a scan that fails shows so by itself, in the list and in its details', async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  try {
    let scan = { ...scans(1)[0], status: 'initiated' };
    api.get.mockImplementation(async (url) => (url.startsWith('/scanning?') ? { scans: [scan], total_count: 1 } : scan));
    render(<SecurityScanPage />);
    fireEvent.click((await screen.findAllByText('table.view'))[0]);
    const details = await screen.findByRole('dialog');
    expect(details).toHaveTextContent('initiated');

    scan = { ...scan, status: 'failed', error_message: 'no scan worker is connected' };
    await act(() => vi.advanceTimersByTimeAsync(SCAN_POLL_MS + 100));
    expect(details).toHaveTextContent('failed');
    expect(details).toHaveTextContent('no scan worker is connected');
    expect(screen.queryByText(/initiated/, { selector: 'table *' })).not.toBeInTheDocument();
    expect(screen.queryByText('table.loading')).not.toBeInTheDocument();

    const asked = api.get.mock.calls.length;
    await act(() => vi.advanceTimersByTimeAsync(SCAN_POLL_MS * 3));
    expect(api.get.mock.calls.length).toBe(asked);
  } finally {
    vi.useRealTimers();
  }
});

test('details that are newer than the list bring the list up to date', async () => {
  let row = { ...scans(1)[0], status: 'initiated' };
  api.get.mockImplementation(async (url) => {
    if (url.startsWith('/scanning?')) return { scans: [row], total_count: 1 };
    row = { ...row, status: 'failed', error_message: 'stopped' };
    return row;
  });
  render(<SecurityScanPage />);
  fireEvent.click((await screen.findAllByText('table.view'))[0]);
  await waitFor(() => expect(screen.queryByText(/initiated/, { selector: 'table *' })).not.toBeInTheDocument());
});
