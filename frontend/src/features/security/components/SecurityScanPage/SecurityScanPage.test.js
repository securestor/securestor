import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { SecurityScanPage, sinceOf } from './SecurityScanPage';
import { api } from '../../../../services/api';

jest.mock('../../../../services/api', () => ({ api: { get: jest.fn() } }));
jest.mock('../../../../hooks/useTranslation', () => ({ useTranslation: () => ({ t: (key, v) => (v ? `${key} ${Object.values(v).join(' ')}` : key) }) }));
jest.mock('../../../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: jest.fn(), showError: jest.fn() }) }));
jest.mock('../../../../context/DashboardContext/useDashboard', () => ({ useDashboard: () => ({ openArtifact: jest.fn() }) }));

const scans = (n) => Array.from({ length: n }, (_, i) => ({ id: `s${i}`, status: 'completed', scan_type: 'full', priority: 'normal', started_at: '2026-12-22T10:00:00Z' }));
const lastQuery = () => new URLSearchParams(api.get.mock.calls[api.get.mock.calls.length - 1][0].split('?')[1]);

beforeEach(() => api.get.mockReset().mockResolvedValue({ scans: scans(25), total_count: 60 }));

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
});

test('says when no scan matches the filters', async () => {
  render(<SecurityScanPage />);
  await screen.findByText('paging.range 1 25 60');
  api.get.mockResolvedValue({ scans: [], total_count: 0 });
  fireEvent.change(screen.getByLabelText('filters.status'), { target: { value: 'failed' } });
  expect(await screen.findByText('table.noMatch')).toBeInTheDocument();
});
