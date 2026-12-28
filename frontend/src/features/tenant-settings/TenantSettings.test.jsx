import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import TenantSettings, { changesFrom, ipv4InRange } from './TenantSettings';
import { tenantAdminApi } from '../../services/tenantAdminApi';
import { confirmAction } from '../../components/common/ConfirmDialog/confirmAction';

vi.mock('../../components/common/ConfirmDialog/confirmAction', () => ({ confirmAction: vi.fn(async () => true) }));

// Like the real hook, t is a new function on every render
vi.mock('../../hooks/useTranslation', () => ({
  useTranslation: () => ({
    t: (key, opts) => (opts && opts.count !== undefined ? `${key}:${opts.count}` : opts && opts.ip ? `${key}:${opts.ip}` : key),
  }),
}));
const mockShowSuccess = vi.fn();
const mockShowError = vi.fn();
vi.mock('../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: mockShowSuccess, showError: mockShowError }) }));
vi.mock('../../components/SMTPConfiguration', () => ({ default: () => <div>smtp</div> }));
vi.mock('../../services/tenantAdminApi', () => ({
  tenantAdminApi: {
    getSettings: vi.fn(),
    patchSettings: vi.fn(),
    getHistory: vi.fn(),
    restoreSettings: vi.fn(),
    getLifecycle: vi.fn(),
    getMfaPolicy: vi.fn(),
    setMfaPolicy: vi.fn(),
    exportOwnData: vi.fn(),
  },
  downloadJson: vi.fn(),
}));

const schema = [
  { key: 'password.min_length', group: 'authentication', kind: 'int', default: 8, min: 8, max: 128, unit: 'characters', applies_to: 'new_passwords' },
  { key: 'session.max_hours', group: 'authentication', kind: 'int', default: 24, min: 1, max: 24, unit: 'hours', applies_to: 'new_sign_ins' },
  { key: 'network.allowed_ip_ranges', group: 'network', kind: 'cidr_list', default: [], max_items: 200, applies_to: 'immediately' },
  { key: 'api_keys.enabled', group: 'api_keys', kind: 'bool', default: true, applies_to: 'immediately' },
  { key: 'api_keys.max_lifetime_days', group: 'api_keys', kind: 'int', default: 0, min: 0, max: 3650, unit: 'days', applies_to: 'new_api_keys' },
];

const doc = (values = {}, overridden = [], version = 3) => ({
  tenant_id: 't1',
  version,
  updated_at: '2026-12-18T10:00:00Z',
  values: {
    'password.min_length': 8,
    'session.max_hours': 24,
    'network.allowed_ip_ranges': [],
    'api_keys.enabled': true,
    'api_keys.max_lifetime_days': 0,
    ...values,
  },
  overridden,
  schema,
  client_ip: '198.51.100.7',
});

beforeEach(() => {
  vi.clearAllMocks();
  tenantAdminApi.getSettings.mockResolvedValue(doc());
  tenantAdminApi.getLifecycle.mockResolvedValue({ status: 'active' });
  tenantAdminApi.getMfaPolicy.mockResolvedValue({ policy: 'admins', effective: 'admins', minimum: 'off' });
  tenantAdminApi.getHistory.mockResolvedValue({ entries: [], nextBefore: null });
  confirmAction.mockResolvedValue(true);
});

describe('helpers', () => {
  it('ipv4InRange', () => {
    expect(ipv4InRange('10.1.2.3', '10.0.0.0/8')).toBe(true);
    expect(ipv4InRange('11.1.2.3', '10.0.0.0/8')).toBe(false);
    expect(ipv4InRange('198.51.100.7', '198.51.100.7')).toBe(true);
    expect(ipv4InRange('2001:db8::1', '2001:db8::/32')).toBeNull();
  });

  it('changesFrom sends only changes, and null for a reset of a stored value', () => {
    const saved = doc({ 'session.max_hours': 8 }, ['session.max_hours']);
    const draft = { ...saved.values, 'password.min_length': 12, 'session.max_hours': 24 };
    expect(changesFrom(saved, draft, new Set(['session.max_hours']))).toEqual({
      'password.min_length': 12,
      'session.max_hours': null,
    });
    expect(changesFrom(saved, { ...saved.values }, new Set())).toEqual({});
  });
});

describe('TenantSettings', () => {
  it('renders the enforced policies by group with the MFA policy', async () => {
    render(<TenantSettings />);
    expect(await screen.findByText('policies.groups.authentication.title')).toBeInTheDocument();
    expect(screen.getByText('policies.groups.network.title')).toBeInTheDocument();
    expect(screen.getByText('policies.groups.api_keys.title')).toBeInTheDocument();
    expect(screen.getByLabelText('policies.fields.password_min_length.label')).toHaveValue(8);
    expect(screen.getByRole('switch', { name: 'policies.fields.api_keys_enabled.label' })).toHaveAttribute('aria-checked', 'true');
    expect(screen.getByLabelText('policies.mfa.label')).toHaveValue('admins');
    expect(screen.getByText('policies.network.anyAddress')).toBeInTheDocument();
    // nothing changed yet
    expect(screen.getByRole('button', { name: /policies.save/ })).toBeDisabled();
  });

  it('saves only the changed setting with the version that was read', async () => {
    const user = userEvent; // user-event 13: no setup()
    tenantAdminApi.patchSettings.mockResolvedValue(doc({ 'password.min_length': 14 }, ['password.min_length'], 4));
    render(<TenantSettings />);
    const input = await screen.findByLabelText('policies.fields.password_min_length.label');
    await user.clear(input);
    await user.type(input, '14');
    await user.type(screen.getByLabelText('policies.reasonPlaceholder'), 'ISO audit');
    await user.click(screen.getByRole('button', { name: 'policies.save:1' }));

    await waitFor(() => expect(tenantAdminApi.patchSettings).toHaveBeenCalledWith(3, { 'password.min_length': 14 }, 'ISO audit'));
    expect(mockShowSuccess).toHaveBeenCalled();
  });

  it('warns before an allowlist that excludes the admin, and offers their address', async () => {
    const user = userEvent; // user-event 13: no setup()
    render(<TenantSettings />);
    const entry = await screen.findByLabelText('policies.network.placeholder');
    await user.type(entry, '10.0.0.0/8{enter}');
    expect(screen.getByText('10.0.0.0/8')).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('policies.network.lockoutWarning:198.51.100.7');

    await user.click(screen.getByRole('button', { name: 'policies.network.addMine:198.51.100.7' }));
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('shows server validation problems and reloads on a version conflict', async () => {
    const user = userEvent; // user-event 13: no setup()
    render(<TenantSettings />);
    const toggle = await screen.findByRole('switch', { name: 'policies.fields.api_keys_enabled.label' });
    await user.click(toggle);

    tenantAdminApi.patchSettings.mockRejectedValueOnce(Object.assign(new Error('invalid'), { status: 422, details: ['api_keys.enabled must be true or false'] }));
    await user.click(screen.getByRole('button', { name: 'policies.save:1' }));
    expect(await screen.findByText('api_keys.enabled must be true or false')).toBeInTheDocument();

    tenantAdminApi.patchSettings.mockRejectedValueOnce(Object.assign(new Error('conflict'), { status: 409, details: [] }));
    await user.click(screen.getByRole('button', { name: 'policies.save:1' }));
    await waitFor(() => expect(tenantAdminApi.getSettings).toHaveBeenCalledTimes(2));
    expect(mockShowError).toHaveBeenCalledWith('policies.messages.conflict');
  });

  it('resets a stored value to its default', async () => {
    const user = userEvent; // user-event 13: no setup()
    tenantAdminApi.getSettings.mockResolvedValue(doc({ 'session.max_hours': 8 }, ['session.max_hours']));
    tenantAdminApi.patchSettings.mockResolvedValue(doc({}, [], 4));
    render(<TenantSettings />);
    await screen.findByLabelText('policies.fields.session_max_hours.label');
    await user.click(screen.getByRole('button', { name: 'policies.resetToDefault' }));
    await user.click(screen.getByRole('button', { name: 'policies.save:1' }));
    await waitFor(() => expect(tenantAdminApi.patchSettings).toHaveBeenCalledWith(3, { 'session.max_hours': null }, ''));
  });

  it('lists history with old and new values, pages, and restores', async () => {
    const user = userEvent; // user-event 13: no setup()
    tenantAdminApi.getHistory
      .mockResolvedValueOnce({
        entries: [
          { id: 9, version: 3, change_type: 'update', changed_by_name: 'alice', reason: 'audit', created_at: '2026-12-18T10:00:00Z', restorable: true,
            changes: [{ key: 'session.max_hours', old: 24, new: 8 }] },
        ],
        nextBefore: 9,
      })
      .mockResolvedValueOnce({
        entries: [{ id: 2, change_type: 'update', created_at: '2026-01-01T10:00:00Z', restorable: false, changes: [{ key: 'legacy.security' }] }],
        nextBefore: null,
      });
    tenantAdminApi.restoreSettings.mockResolvedValue(doc({ 'session.max_hours': 8 }, ['session.max_hours'], 4));
    render(<TenantSettings />);
    await user.click(await screen.findByRole('tab', { name: /policies.tabs.history/ }));

    await screen.findByText('alice');
    const row = screen.getAllByRole('row').find((r) => within(r).queryByText('alice'));
    expect(within(row).getByText(/policies.units.hours:24 → policies.units.hours:8/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'policies.history.more' }));
    expect(await screen.findByText('policies.history.legacySection')).toBeInTheDocument();
    expect(tenantAdminApi.getHistory).toHaveBeenLastCalledWith({ before: 9 });
    // the legacy entry has no restore button
    expect(screen.getAllByRole('button', { name: 'policies.history.restore' })).toHaveLength(1);

    await user.click(within(row).getByRole('button', { name: 'policies.history.restore' }));
    await waitFor(() => expect(tenantAdminApi.restoreSettings).toHaveBeenCalledWith(3, 9));
  });

  it('is read-only while the organization is not active', async () => {
    tenantAdminApi.getLifecycle.mockResolvedValue({ status: 'pending_deletion', purge_after: '2027-01-01T00:00:00Z' });
    render(<TenantSettings />);
    expect(await screen.findByLabelText('policies.fields.password_min_length.label')).toBeDisabled();
    expect(screen.getByText('policies.lifecycle.pendingBanner')).toBeInTheDocument();
    expect(screen.queryByLabelText('policies.network.placeholder')).not.toBeInTheDocument();
  });

  it('tells non-admins they cannot manage settings', async () => {
    tenantAdminApi.getSettings.mockRejectedValue(Object.assign(new Error('forbidden'), { status: 403 }));
    render(<TenantSettings />);
    expect(await screen.findByText('policies.errors.adminOnly')).toBeInTheDocument();
  });
});
