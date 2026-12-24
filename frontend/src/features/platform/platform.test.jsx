import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import userEvent from '@testing-library/user-event';
import LicensePage, { keyFrom, licenseState } from './LicensePage';
import { actionText, actorText } from './PlatformAudit';
import PlatformOverview from './PlatformOverview';
import PlatformSecurity from './PlatformSecurity';
import PlatformTenants, { tenantErrors } from './PlatformTenants';
import UsagePage, { metricText } from './UsagePage';
import { licenseApi, platformApi, tenantAdminApi } from './platformApi';
import { UsageRow } from './ui';

const mockSuccess = jest.fn();
const mockError = jest.fn();
jest.mock('../../context/ToastContext', () => ({ useToast: () => ({ showSuccess: mockSuccess, showError: mockError }) }));
jest.mock('../../hooks/useCurrentUser', () => ({ useCurrentUser: () => ({ user: { id: 'me', username: 'root' } }) }));
const mockChanged = jest.fn();
jest.mock('../../context/LicenseContext', () => ({ notifyLicenseChanged: () => mockChanged() }));
jest.mock('./platformApi', () => {
  const fns = (...names) => Object.fromEntries(names.map((n) => [n, jest.fn()]));
  return {
    platformApi: fns('overview', 'security', 'auditIntegrity', 'users', 'grantAdministrator', 'revokeAdministrator', 'tenants', 'exportTenants', 'createTenant', 'updateTenant'),
    licenseApi: fns('current', 'entitlements', 'features', 'preview', 'activate', 'remove', 'history', 'audit', 'usage', 'usageHistory', 'notifications', 'dismissNotification', 'downloadOfflineFile', 'downloadReport'),
    tenantAdminApi: fns('getTenantLifecycle', 'suspendTenant', 'reactivateTenant', 'requestDeletion', 'cancelDeletion', 'exportTenant'),
  };
});

const COMMUNITY = { plan: 'Community', community: true, status: 'active', can_verify: true };
const TEAM = {
  plan: 'Team', community: false, status: 'active', can_verify: true, customer_name: 'Acme', issuer: 'SecureStor', license_id: 'l1', grace_period_days: 14,
  issued_at: '2026-01-01T00:00:00Z', expires_at: '2027-12-31T00:00:00Z', days_until_expiry: 300, activated_by: 'root', activated_at: '2026-02-01T00:00:00Z',
};
const ITEMS = [
  { resource: 'users', current: 9, peak: 12, limit: 10, percent: 90, state: 'near', enforced: true },
  { resource: 'storage_gb', current: 1, peak: 1, limit: null, percent: null, state: 'ok', enforced: false },
];
const PREVIEW = {
  license: { ...TEAM, plan: 'Enterprise' }, current_plan: 'Team', already_active: false, features_gained: ['legal_hold'], features_lost: [], warnings: ['The user limit is below what is in use.'],
  limits: [{ resource: 'users', from: 10, to: 5, used: 9, exceeded: true, enforced: true }],
};
const TENANT = { id: 't1', name: 'Acme', slug: 'acme', plan: 'basic', status: 'active', contact_email: 'a@acme.test', max_users: 10, max_repositories: 5, users: 2, repositories: 1, artifacts: 3, storage_bytes: 2048 };

const licensePage = (license) => {
  licenseApi.current.mockResolvedValue(license);
  render(<LicensePage open={jest.fn()} />);
};

beforeEach(() => {
  jest.resetAllMocks();
  licenseApi.entitlements.mockResolvedValue({ features: { legal_hold: { available: false, required_plan: 'Enterprise', required_tier: 'enterprise' } } });
  licenseApi.features.mockResolvedValue({ features: [{ feature_code: 'legal_hold', feature_name: 'Legal hold' }] });
  licenseApi.usage.mockResolvedValue({ items: ITEMS, current_storage_bytes: 1024, peak_storage_bytes: 4096, current_artifacts: 3 });
  licenseApi.history.mockResolvedValue({ licenses: [] });
  licenseApi.audit.mockResolvedValue({ logs: [] });
  licenseApi.notifications.mockResolvedValue({ notifications: [] });
  platformApi.tenants.mockResolvedValue({ tenants: [TENANT], total: 1, counts: { total: 1, active: 1, suspended: 0, pending_deletion: 0 } });
  tenantAdminApi.getTenantLifecycle.mockResolvedValue({ status: 'active' });
});

describe('license', () => {
  it('describes every state', () => {
    expect(licenseState(COMMUNITY).label).toBe('Free edition');
    expect(licenseState(TEAM).label).toBe('Active');
    expect(licenseState({ ...TEAM, days_until_expiry: 3 }).text).toMatch('3 days');
    expect(licenseState({ ...TEAM, in_grace_period: true }).label).toBe('Grace period');
    expect(licenseState({ ...TEAM, status: 'expired', read_only: true }).label).toBe('Expired');
    expect(licenseState({ ...TEAM, status: 'revoked', read_only: true }).label).toBe('Cannot be verified');
  });

  it('takes a key or an offline license file', () => {
    expect(keyFrom('  abc.def ')).toBe('abc.def');
    expect(keyFrom('{"license_key":"k1"}')).toBe('k1');
    expect(keyFrom('{"x":1}')).toBe('');
    expect(keyFrom('{broken')).toBe('');
  });

  it('shows what changes and activates only after confirmation', async () => {
    licenseApi.preview.mockResolvedValue(PREVIEW);
    licenseApi.activate.mockResolvedValue({ plan: 'Enterprise' });
    licensePage(TEAM);
    await userEvent.type(await screen.findByLabelText('License key'), 'key1');
    await userEvent.click(screen.getByRole('button', { name: 'Check key' }));
    expect(await screen.findByText('The user limit is below what is in use.')).toBeInTheDocument();
    expect(screen.getByText('Too low: new ones are refused')).toBeInTheDocument();
    expect(licenseApi.activate).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole('button', { name: 'Activate license' }));
    await waitFor(() => expect(licenseApi.activate).toHaveBeenCalledWith('key1'));
    await waitFor(() => expect(mockChanged).toHaveBeenCalled());
  });

  it('says why a key is refused', async () => {
    licenseApi.preview.mockRejectedValue(new Error('This license key is not valid'));
    licensePage(TEAM);
    await userEvent.type(await screen.findByLabelText('License key'), 'bad');
    await userEvent.click(screen.getByRole('button', { name: 'Check key' }));
    expect(await screen.findByText('This license key is not valid')).toBeInTheDocument();
  });

  it('removes a license only with a reason', async () => {
    licenseApi.remove.mockResolvedValue({});
    licensePage(TEAM);
    await userEvent.click(await screen.findByRole('button', { name: 'Remove' }));
    const confirm = screen.getByRole('button', { name: 'Remove license' });
    expect(confirm).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/Reason/), 'moving to another server');
    await userEvent.click(confirm);
    await waitFor(() => expect(licenseApi.remove).toHaveBeenCalledWith('moving to another server'));
  });

  it('offers no removal on the free edition and warns when no key can be verified', async () => {
    licensePage({ ...COMMUNITY, can_verify: false });
    expect(await screen.findByText(/no trusted license key/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Remove' })).not.toBeInTheDocument();
  });

  it('shows an error instead of an empty page', async () => {
    licenseApi.history.mockRejectedValue(new Error('database down'));
    licensePage(TEAM);
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load: database down');
  });
});

describe('activity', () => {
  it('names who acted, also for the command line tool', () => {
    expect(actorText({ actor: 'root', action: 'license.removed' })).toBe('root');
    expect(actorText({ actor: '', action: 'cli.grant_super_admin' })).toBe('Command line on the server');
    expect(actorText({ actor: '', action: 'license.activated' })).toBe('System or deleted account');
    expect(actionText('cli.grant_super_admin')).toBe('Gave platform access');
  });
});

describe('usage', () => {
  it('explains a limit that is used up', () => {
    const { rerender } = render(<UsageRow item={{ ...ITEMS[0], current: 10, percent: 100, state: 'reached' }} />);
    expect(screen.getByText('New ones are refused.')).toBeInTheDocument();
    rerender(<UsageRow item={{ ...ITEMS[0], current: 30, percent: 300, state: 'exceeded', enforced: false }} />);
    expect(screen.getByText(/Nothing is blocked/)).toBeInTheDocument();
    expect(screen.getByRole('meter')).toHaveAttribute('aria-valuenow', '100');
  });

  it('downloads the report for the period shown', async () => {
    licenseApi.usageHistory.mockResolvedValue({ history: [{ day: '2026-12-23', tenants: 1, users: 2, repositories: 3, artifacts: 4, storage_bytes: 0, nodes: 1 }] });
    licenseApi.downloadReport.mockResolvedValue();
    render(<UsagePage />);
    expect(await screen.findByText(/chart appears after the second day/)).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText('Period'), '365');
    await userEvent.click(screen.getByRole('button', { name: /CSV/ }));
    expect(licenseApi.downloadReport).toHaveBeenCalledWith('csv', 365);
    expect(licenseApi.usageHistory).toHaveBeenLastCalledWith(365);
    expect(metricText('storage_bytes', 0)).toBe('0 B');
  });
});

describe('platform overview', () => {
  const overview = {
    tenants: { total: 2, active: 1, suspended: 1, pending_deletion: 0 }, health: 'unhealthy', license: TEAM, usage: ITEMS, storage_bytes: 1024,
    administrators: { active: 1, without_mfa: 1 }, attention: [{ severity: 'critical', code: 'cache', message: 'Cache is not working.', screen: 'super-admin-infrastructure' }],
  };

  it('lists what needs attention and links to it', async () => {
    platformApi.overview.mockResolvedValue(overview);
    const open = jest.fn();
    render(<PlatformOverview open={open} />);
    const item = (await screen.findByText('Cache is not working.')).closest('li');
    await userEvent.click(within(item).getByRole('button', { name: 'Open' }));
    expect(open).toHaveBeenCalledWith('super-admin-infrastructure');
    expect(screen.getByText('Not working')).toBeInTheDocument();
  });

  it('never claims health it could not read', async () => {
    platformApi.overview.mockRejectedValue(new Error('HTTP 500'));
    render(<PlatformOverview open={jest.fn()} />);
    expect(await screen.findByRole('alert')).toHaveTextContent('HTTP 500');
    expect(screen.queryByText(/Healthy/)).not.toBeInTheDocument();
  });
});

describe('administrators', () => {
  const admin = (id, username) => ({ id, username, email: `${username}@x.test`, tenant_name: 'Default', is_active: true, mfa_enabled: false });
  beforeEach(() => platformApi.security.mockResolvedValue({ administrators: [admin('me', 'root'), admin('o', 'dana')], mfa_minimum: 'off', tenant_isolation: null }));

  it('cannot remove yourself, and removing another needs a reason', async () => {
    platformApi.revokeAdministrator.mockResolvedValue({});
    render(<PlatformSecurity />);
    await userEvent.click(await screen.findByRole('button', { name: 'Remove dana' }));
    expect(screen.queryByRole('button', { name: 'Remove root' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Remove access' })).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/Reason/), 'left the operations team');
    await userEvent.click(screen.getByRole('button', { name: 'Remove access' }));
    await waitFor(() => expect(platformApi.revokeAdministrator).toHaveBeenCalledWith('o', 'left the operations team'));
  });

  it('gives access to a person found by search', async () => {
    platformApi.users.mockResolvedValue({ users: [{ id: 'n', username: 'newbie', email: 'n@x.test', tenant_name: 'Acme', mfa_enabled: false }] });
    platformApi.grantAdministrator.mockResolvedValue({});
    render(<PlatformSecurity />);
    await userEvent.click(await screen.findByRole('button', { name: 'Add administrator' }));
    await userEvent.type(screen.getByLabelText(/Person/), 'new');
    await userEvent.click(await screen.findByText('newbie'));
    expect(screen.getByText(/does not use two-step sign-in/)).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText(/Reason/), 'joins the operations team');
    await userEvent.click(screen.getByRole('button', { name: 'Give access' }));
    await waitFor(() => expect(platformApi.grantAdministrator).toHaveBeenCalledWith('n', 'joins the operations team'));
  });
});

describe('tenants', () => {
  it('checks the form', () => {
    const ok = { name: 'A', slug: 'a-b', contact_email: 'a@b.co', max_users: 1, max_repositories: 1 };
    expect(tenantErrors(ok, true)).toEqual({});
    expect(Object.keys(tenantErrors({ name: ' ', slug: 'A_', contact_email: 'x', max_users: 0, max_repositories: '' }, true)))
      .toEqual(['name', 'slug', 'contact_email', 'max_users', 'max_repositories']);
    expect(tenantErrors({ ...ok, contact_email: '', max_users: 0, max_repositories: 0 }, false)).toEqual({}); // unlimited
    expect(tenantErrors({ ...ok, max_users: 1.5 }, false)).toHaveProperty('max_users');
  });

  it('edits a tenant without touching whether it is active', async () => {
    platformApi.updateTenant.mockResolvedValue({});
    render(<PlatformTenants />);
    await userEvent.click(await screen.findByRole('button', { name: 'Edit Acme' }));
    await userEvent.clear(screen.getByLabelText('User limit'));
    await userEvent.type(screen.getByLabelText('User limit'), '25');
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(platformApi.updateTenant).toHaveBeenCalled());
    const [id, body] = platformApi.updateTenant.mock.calls[0];
    expect(id).toBe('t1');
    expect(body.max_users).toBe(25);
    expect(body).not.toHaveProperty('is_active');
  });

  it('schedules a deletion only with a reason and the tenant name', async () => {
    tenantAdminApi.requestDeletion.mockResolvedValue({});
    render(<PlatformTenants />);
    await userEvent.click(await screen.findByRole('button', { name: 'Manage Acme' }));
    const del = await screen.findByRole('button', { name: 'Schedule deletion' });
    await userEvent.type(screen.getByLabelText(/Reason/), 'contract has ended');
    expect(del).toBeDisabled();
    await userEvent.type(screen.getByLabelText('Type Acme to confirm'), 'Acme');
    await userEvent.click(del);
    await waitFor(() => expect(tenantAdminApi.requestDeletion).toHaveBeenCalledWith('t1', 'contract has ended', 30));
  });

  it('shows the first password once', async () => {
    platformApi.createTenant.mockResolvedValue({ admin: { username: 'boss', temporary_password: 'pw-1' } });
    render(<PlatformTenants />);
    await userEvent.click(await screen.findByRole('button', { name: 'New tenant' }));
    await userEvent.type(screen.getByLabelText('Name'), 'Beta');
    await userEvent.type(screen.getByLabelText(/Slug/), 'beta');
    await userEvent.type(screen.getByLabelText(/Contact email/), 'boss@beta.test');
    await userEvent.click(screen.getByRole('button', { name: 'Create tenant' }));
    expect(await screen.findByText('pw-1')).toBeInTheDocument();
    expect(platformApi.createTenant.mock.calls[0][0].admin_email).toBe('boss@beta.test');
  });
});
