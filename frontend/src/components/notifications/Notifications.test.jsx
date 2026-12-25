import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import { NotificationsCenter } from './NotificationsCenter';
import { NotificationPreferences } from './NotificationPreferences';
import { relativeTime } from './notificationUi';
import * as api from '../../services/api/notificationsAPI';

vi.mock('../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key, opts) => (opts && opts.n !== undefined ? `${key}|${opts.n}` : key) }),
}));
const mockOpenArtifact = vi.fn();
const mockSetActiveTab = vi.fn();
vi.mock('../../context/DashboardContext', () => ({
  useDashboard: () => ({ openArtifact: mockOpenArtifact, setActiveTab: mockSetActiveTab }),
}));
const mockShowSuccess = vi.fn();
vi.mock('../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: mockShowSuccess, showError: vi.fn() }) }));
vi.mock('../../services/api/notificationsAPI', async () => {
  const actual = await vi.importActual('../../services/api/notificationsAPI');
  return {
    ...actual,
    listNotifications: vi.fn(),
    markRead: vi.fn(() => Promise.resolve({ updated: 1 })),
    markAllRead: vi.fn(() => Promise.resolve({ updated: 2 })),
    deleteNotification: vi.fn(() => Promise.resolve(null)),
    getPreferences: vi.fn(),
    savePreferences: vi.fn(),
  };
});

const item = (over) => ({
  id: 'n1', category: 'exploited', severity: 'critical', title: 'CVE-2026-1 in app 1.0', message: 'Report within 24 hours',
  link: 'artifact:a-1', created_at: new Date().toISOString(), read_at: null, ...over,
});

beforeEach(() => {
  vi.clearAllMocks();
  api.listNotifications.mockResolvedValue({
    items: [item(), item({ id: 'n2', category: 'account', severity: 'high', title: 'Password changed', link: 'tab:profile', read_at: '2026-01-01T00:00:00Z' })],
    next_cursor: 'c2',
  });
});

test('parseLink accepts only artifact and tab links', () => {
  expect(api.parseLink('artifact:abc')).toEqual({ kind: 'artifact', target: 'abc' });
  expect(api.parseLink('tab:cra-reporting')).toEqual({ kind: 'tab', target: 'cra-reporting' });
  expect(api.parseLink('tab:lifecycles?lifecycle=standard&stage=qa')).toEqual({ kind: 'tab', target: 'lifecycles', search: '?lifecycle=standard&stage=qa' });
  expect(api.parseLink('tab:?x=1')).toBeNull();
  expect(api.parseLink('javascript:alert(1)')).toBeNull();
  expect(api.parseLink('artifact:')).toBeNull();
  expect(api.parseLink('')).toBeNull();
});

test('relativeTime', () => {
  const now = Date.parse('2026-06-01T12:00:00Z');
  const t = (k, o) => (o ? `${k}|${o.n}` : k);
  expect(relativeTime('2026-06-01T11:59:40Z', t, now)).toBe('notifications:time.justNow');
  expect(relativeTime('2026-06-01T11:15:00Z', t, now)).toBe('notifications:time.minutes|45');
  expect(relativeTime('2026-06-01T07:00:00Z', t, now)).toBe('notifications:time.hours|5');
  expect(relativeTime('2026-05-29T12:00:00Z', t, now)).toBe('notifications:time.days|3');
});

test('lists, filters and pages the inbox', async () => {
  render(<NotificationsCenter isOpen onClose={vi.fn()} />);
  expect(await screen.findByText('CVE-2026-1 in app 1.0')).toBeInTheDocument();
  expect(api.listNotifications).toHaveBeenLastCalledWith({ limit: 25, cursor: undefined, category: undefined, unread: false });

  api.listNotifications.mockResolvedValueOnce({ items: [item({ id: 'n3', title: 'Older' })], next_cursor: null });
  userEvent.click(screen.getByRole('button', { name: 'center.loadMore' }));
  expect(await screen.findByText('Older')).toBeInTheDocument();
  expect(api.listNotifications).toHaveBeenLastCalledWith(expect.objectContaining({ cursor: 'c2' }));
  expect(screen.queryByRole('button', { name: 'center.loadMore' })).not.toBeInTheDocument();

  userEvent.selectOptions(screen.getByRole('combobox'), 'signatures');
  await waitFor(() => expect(api.listNotifications).toHaveBeenLastCalledWith(expect.objectContaining({ category: 'signatures', cursor: undefined })));
  userEvent.click(screen.getByRole('checkbox', { name: 'center.unreadOnly' }));
  await waitFor(() => expect(api.listNotifications).toHaveBeenLastCalledWith(expect.objectContaining({ unread: true })));
});

test('opening a notification marks it read and goes to the artifact', async () => {
  const onClose = vi.fn();
  const onChanged = vi.fn();
  render(<NotificationsCenter isOpen onClose={onClose} onChanged={onChanged} />);
  await screen.findByText('CVE-2026-1 in app 1.0');
  userEvent.click(screen.getAllByRole('button', { name: 'center.open' })[0]);
  await waitFor(() => expect(mockOpenArtifact).toHaveBeenCalledWith('a-1'));
  expect(api.markRead).toHaveBeenCalledWith(['n1']);
  expect(onChanged).toHaveBeenCalled();
  expect(onClose).toHaveBeenCalled();
});

test('mark all read, delete, and a failed action is reported', async () => {
  render(<NotificationsCenter isOpen onClose={vi.fn()} />);
  await screen.findByText('CVE-2026-1 in app 1.0');
  userEvent.click(screen.getByRole('button', { name: 'center.markAllRead' }));
  await waitFor(() => expect(api.markAllRead).toHaveBeenCalled());
  await waitFor(() => expect(screen.getByRole('button', { name: 'center.markAllRead' })).toBeDisabled());

  const row = screen.getByText('Password changed').closest('li');
  userEvent.click(within(row).getByRole('button', { name: 'center.delete' }));
  await waitFor(() => expect(screen.queryByText('Password changed')).not.toBeInTheDocument());
  expect(api.deleteNotification).toHaveBeenCalledWith('n2');

  api.deleteNotification.mockRejectedValueOnce(new Error('boom'));
  userEvent.click(screen.getByRole('button', { name: 'center.delete' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('center.actionFailed');
  expect(screen.getByText('CVE-2026-1 in app 1.0')).toBeInTheDocument();
});

test('a load failure offers a retry', async () => {
  api.listNotifications.mockRejectedValueOnce(new Error('down'));
  render(<NotificationsCenter isOpen onClose={vi.fn()} />);
  userEvent.click(await screen.findByRole('button', { name: 'center.retry' }));
  expect(await screen.findByText('CVE-2026-1 in app 1.0')).toBeInTheDocument();
});

const prefs = {
  preferences: {
    vulnerabilities: { in_app: true, email: false, min_severity: 'high' },
    account: { in_app: true, email: false, min_severity: 'info' },
  },
  categories: ['vulnerabilities', 'account'],
};

test('preferences load, save what was changed, and only then report success', async () => {
  api.getPreferences.mockResolvedValue(prefs);
  api.savePreferences.mockImplementation(async (p) => ({ preferences: p }));
  const onClose = vi.fn();
  render(<NotificationPreferences isOpen onClose={onClose} />);
  const email = await screen.findByRole('checkbox', { name: 'categories.vulnerabilities: preferences.email' });
  userEvent.click(email);
  userEvent.selectOptions(screen.getByRole('combobox', { name: 'categories.vulnerabilities: preferences.minSeverity' }), 'critical');
  // Turning the inbox off for a category also turns its e-mail off.
  userEvent.click(screen.getByRole('checkbox', { name: 'categories.vulnerabilities: preferences.inApp' }));
  expect(email).not.toBeChecked();
  expect(email).toBeDisabled();
  // Account events cannot be hidden from the app.
  expect(screen.queryByRole('checkbox', { name: 'categories.account: preferences.inApp' })).not.toBeInTheDocument();

  userEvent.click(screen.getByRole('button', { name: 'preferences.save' }));
  await waitFor(() => expect(mockShowSuccess).toHaveBeenCalledWith('preferences.saved'));
  expect(api.savePreferences).toHaveBeenCalledWith({
    vulnerabilities: { in_app: false, email: false, min_severity: 'critical' },
    account: { in_app: true, email: false, min_severity: 'info' },
  });
  expect(onClose).toHaveBeenCalled();
});

test('a failed save says so and keeps the dialog open', async () => {
  api.getPreferences.mockResolvedValue(prefs);
  api.savePreferences.mockRejectedValue(new Error('500'));
  const onClose = vi.fn();
  render(<NotificationPreferences isOpen onClose={onClose} />);
  await screen.findByRole('checkbox', { name: 'categories.vulnerabilities: preferences.email' });
  userEvent.click(screen.getByRole('button', { name: 'preferences.save' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('preferences.saveFailed');
  expect(mockShowSuccess).not.toHaveBeenCalled();
  expect(onClose).not.toHaveBeenCalled();
});
