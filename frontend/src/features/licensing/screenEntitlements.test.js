import { evaluateScreen, resolveScreen } from './screenEntitlements';

const entitlements = (features, extra = {}) => ({ tier: 'community', plan: 'Community', status: 'active', features, ...extra });
const paid = (available, plan = 'Enterprise', licensed = available) => ({
  available,
  licensed,
  required_plan: plan,
  required_tier: plan === 'Team' ? 'professional' : 'enterprise',
});

describe('evaluateScreen', () => {
  test('free screens are always available', () => {
    expect(evaluateScreen('repositories', null).state).toBe('available');
    expect(evaluateScreen('artifact-signing', entitlements({})).state).toBe('available');
  });

  test('a locked screen without its feature shows the upgrade notice with the plan', () => {
    const r = evaluateScreen('air-gapped-mode', entitlements({ air_gapped_mode: paid(false) }));
    expect(r).toMatchObject({ visible: true, state: 'locked', requiredPlan: 'Enterprise', feature: 'air_gapped_mode' });
  });

  test('aliases resolve to the same rule', () => {
    expect(resolveScreen('enterprise-air-gapped')).toBe('air-gapped-mode');
    expect(evaluateScreen('enterprise-air-gapped', entitlements({ air_gapped_mode: paid(false) })).state).toBe('locked');
  });

  test('view-only screens stay readable without the plan', () => {
    const r = evaluateScreen('policy-editor', entitlements({ policy_gates: paid(false, 'Team') }));
    expect(r).toMatchObject({ state: 'view-only', requiredPlan: 'Team' });
  });

  test('a licensed feature of an expired license stays readable', () => {
    const r = evaluateScreen('cra-reporting', entitlements({ compliance_reports: paid(false, 'Enterprise', true) }, { read_only: true }));
    expect(r).toMatchObject({ state: 'view-only', readOnlyLicense: true });
  });

  test('a licensed feature this image does not contain says so', () => {
    const missing = (licensed) => evaluateScreen('air-gapped-mode',
      entitlements({ air_gapped_mode: { ...paid(false, 'Enterprise', licensed), not_installed: true } }));
    expect(missing(true)).toMatchObject({ state: 'locked', notInstalled: true });
    expect(missing(false)).toMatchObject({ state: 'locked', notInstalled: false, requiredPlan: 'Enterprise' });
  });

  test('a paid screen this frontend does not contain is locked', () => {
    const missing = (e) => evaluateScreen('policy-editor', e, { installed: false });
    expect(missing(entitlements({ policy_gates: paid(true, 'Team') }))).toMatchObject({ state: 'locked', notInstalled: true });
    expect(missing(entitlements({ policy_gates: paid(false, 'Team') })))
      .toMatchObject({ state: 'locked', notInstalled: false, requiredPlan: 'Team' });
    expect(missing(null).state).toBe('locked');
    // Core screens do not depend on it
    expect(evaluateScreen('replication', entitlements({ geo_replication: paid(true) }), { installed: false }).state).toBe('available');
    expect(evaluateScreen('artifacts', null, { installed: false }).state).toBe('available');
  });

  test('available features are available', () => {
    expect(evaluateScreen('air-gapped-mode', entitlements({ air_gapped_mode: paid(true) })).state).toBe('available');
  });

  test('preview screens are hidden unless switched on', () => {
    expect(evaluateScreen('scim-provisioning', entitlements({})).visible).toBe(false);
    expect(evaluateScreen('scim-provisioning', entitlements({}), { showPreview: true }).visible).toBe(true);
  });

  test('while loading the screen waits; if loading failed the API decides', () => {
    expect(evaluateScreen('air-gapped-mode', null, { loading: true }).state).toBe('loading');
    expect(evaluateScreen('air-gapped-mode', null, { loading: false }).state).toBe('available');
  });
});
