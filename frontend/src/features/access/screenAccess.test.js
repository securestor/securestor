import { NAV_ITEMS } from '../../constants/navigation';
import { ACCESS, canOpenScreen, meets, screenRequirement, visibleNavItems } from './screenAccess';
import { ROLE_CAPABILITIES } from '../../testUtils/currentUser';

const navIds = (role, isSuperAdmin = false) =>
  visibleNavItems(NAV_ITEMS, ROLE_CAPABILITIES[role], isSuperAdmin)
    .flatMap((item) => (item.isParent ? [item.id, ...item.children.map((c) => c.id)] : [item.id]));

describe('screen access by role', () => {
  it('shows a viewer only the screens everyone can use', () => {
    const ids = navIds('viewer');
    expect(ids).toEqual(expect.arrayContaining([
      'overview', 'repositories', 'artifacts', 'lifecycles',
      'security', 'findings', 'security-scan', 'access', 'api-keys',
    ]));
    for (const hidden of ['governance', 'users', 'roles', 'settings', 'audit-logs', 'cache', 'policy-editor',
      'tenant-settings', 'legal-holds', 'super-admin', 'license-management', 'encryption-policies']) {
      expect(ids).not.toContain(hidden);
    }
  });

  it('gives developers the cache but no compliance or administration of people', () => {
    const ids = navIds('developer');
    expect(ids).toContain('cache');
    expect(ids).toContain('settings'); // Administration, for the cache alone
    expect(ids).not.toContain('audit-logs');
    expect(ids).not.toContain('governance');
    expect(ids).not.toContain('users');
  });

  it('gives auditors the compliance records and audit logs, read-only', () => {
    const ids = navIds('auditor');
    expect(ids).toEqual(expect.arrayContaining(['governance', 'compliance-dashboard', 'legal-holds', 'compliance-audit', 'audit-logs', 'storage-report']));
    expect(ids).not.toContain('automation-scheduler');
    expect(ids).not.toContain('policy-editor');
    expect(ids).not.toContain('cache');
  });

  it('gives security admins policies and compliance but not people or tenant settings', () => {
    const ids = navIds('security_admin');
    expect(ids).toEqual(expect.arrayContaining(['policy-editor', 'artifact-signing', 'security-tools', 'legal-holds', 'audit-logs']));
    expect(ids).not.toContain('users');
    expect(ids).not.toContain('tenant-settings');
    expect(ids).not.toContain('external-kms');
  });

  it('gives tenant admins everything but the platform screens', () => {
    const ids = navIds('admin');
    expect(ids).toEqual(expect.arrayContaining(['users', 'roles', 'tenant-settings', 'sso-config', 'replication', 'automation-scheduler']));
    expect(ids).not.toContain('super-admin');
    expect(ids).not.toContain('license-management');
    expect(ids).not.toContain('encryption-policies');
  });

  it('gives platform operators every screen', () => {
    const all = NAV_ITEMS.flatMap((item) => (item.isParent ? [item.id, ...item.children.map((c) => c.id)] : [item.id]));
    expect(navIds('viewer', true).sort()).toEqual(all.sort());
  });

  it('keeps the license and usage with the platform screens', () => {
    const group = (id) => NAV_ITEMS.find((i) => i.id === id).children.map((c) => c.id);
    expect(group('super-admin')).toEqual(expect.arrayContaining(['license-management', 'usage-dashboard']));
    expect(group('settings')).not.toContain('license-management');
  });

  it('hides a group with no screen left', () => {
    expect(navIds('viewer')).not.toContain('governance');
  });

  it('allows only reading while capabilities are unknown', () => {
    expect(meets(ACCESS.READ, null)).toBe(true);
    expect(meets(ACCESS.CONTRIBUTE, null)).toBe(false);
    expect(canOpenScreen('users', undefined)).toBe(false);
    expect(canOpenScreen('artifacts', undefined)).toBe(true);
  });

  it('treats every platform admin screen and old enterprise link as restricted', () => {
    expect(screenRequirement('super-admin-billing')).toBe(ACCESS.PLATFORM_ADMIN);
    expect(screenRequirement('enterprise-scim')).toBe(ACCESS.TENANT_ADMIN);
    expect(screenRequirement('enterprise-erasure')).toBe(ACCESS.VIEW_AUDIT);
  });
});
