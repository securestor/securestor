// Which screens depend on the license, and how.
//
// The server decides what each plan includes (internal/license/entitlements.go)
// and reports it at GET /api/v1/license/entitlements. This file only says which
// paid feature a screen belongs to; it never decides plans or tiers itself, so
// the UI cannot drift from what the API enforces.
//
// mode:
//   'locked'    the whole screen is the paid feature: without it the screen
//               shows an upgrade notice instead of content.
//   'view-only' the screen stays usable for reading; changes need the plan
//               (the API refuses them), so a banner explains that.
// preview: true marks screens whose backend is not finished. They are hidden
//   unless preview features are switched on (see showPreviewFeatures).
// enterpriseImage: true marks screens whose code is in src/ee, which the
//   Community image does not contain (see src/extension).

export const SCREEN_ENTITLEMENTS = {
  'air-gapped-mode': { feature: 'air_gapped_mode', mode: 'locked', enterpriseImage: true },
  'cra-reporting': { feature: 'compliance_reports', mode: 'locked', enterpriseImage: true },
  'evidence-export': { feature: 'compliance_reports', mode: 'locked', enterpriseImage: true },
  replication: { feature: 'geo_replication', mode: 'view-only' },
  'policy-editor': { feature: 'policy_gates', mode: 'view-only', enterpriseImage: true },
  'scim-provisioning': { feature: 'scim_provisioning', mode: 'locked', preview: true, enterpriseImage: true },
  'sovereign-deployment': { feature: 'federation', mode: 'locked', preview: true },
};

// Older tab IDs that open the same screens.
export const SCREEN_ALIASES = {
  'enterprise-air-gapped': 'air-gapped-mode',
  'compliance-reports': 'evidence-export',
  'enterprise-compliance': 'evidence-export',
  'enterprise-evidence': 'evidence-export',
  'enterprise-scim': 'scim-provisioning',
  'enterprise-sovereign': 'sovereign-deployment',
};

// Human names for paid features, for upgrade notices.
export const FEATURE_NAMES = {
  external_kms: 'Bring-your-own KMS',
  air_gapped_mode: 'Air-gapped transfer bundles',
  compliance_reports: 'Compliance reports (CRA, SOC 2, EO 14028)',
  geo_replication: 'Multi-region replication',
  policy_gates: 'Compliance policies',
  saml_sso: 'SAML single sign-on',
  scim_provisioning: 'SCIM provisioning',
  federation: 'Sovereign cloud federation',
  ha_replication: 'High availability',
  evidence_export: 'Evidence export',
};

export const showPreviewFeatures = () =>
  Boolean(
    (typeof window !== 'undefined' && window.__SECURESTOR_CONFIG__?.showPreviewFeatures) ||
      process.env.REACT_APP_SHOW_PREVIEW_FEATURES === 'true'
  );

export const resolveScreen = (tabId) => SCREEN_ALIASES[tabId] || tabId;

/**
 * Decides how a screen is presented.
 * @param {string} tabId
 * @param {object|null} entitlements  response of /license/entitlements, or null if not loaded
 * @param {{showPreview?: boolean, loading?: boolean, installed?: boolean}} options
 *            installed: false if this frontend does not contain the screen
 * @returns {{visible: boolean, state: 'available'|'locked'|'view-only'|'loading',
 *            feature: string|null, featureName: string|null, requiredPlan: string|null,
 *            readOnlyLicense: boolean, unverifiedLicense: boolean, notInstalled: boolean}}
 *            notInstalled: the license includes it, but this image does not contain it
 */
export const evaluateScreen = (tabId, entitlements, { showPreview = false, loading = false, installed = true } = {}) => {
  const config = SCREEN_ENTITLEMENTS[resolveScreen(tabId)];
  const readOnlyLicense = Boolean(entitlements?.read_only);
  const result = {
    visible: true,
    state: 'available',
    feature: null,
    featureName: null,
    requiredPlan: null,
    readOnlyLicense,
    unverifiedLicense: Boolean(entitlements?.unverified),
    notInstalled: false,
  };
  if (!config) return result;

  result.feature = config.feature;
  result.featureName = FEATURE_NAMES[config.feature] || config.feature;
  if (config.preview && !showPreview) {
    return { ...result, visible: false };
  }

  const missing = Boolean(config.enterpriseImage) && !installed;
  if (!entitlements) {
    // Still loading: wait. Failed to load: show the screen and let the API
    // decide, rather than locking customers out of what they paid for.
    if (loading) return { ...result, state: 'loading' };
    return { ...result, state: missing ? 'locked' : 'available' };
  }

  const entitlement = entitlements.features?.[config.feature];
  if (missing) {
    // Only this frontend lacks it, if the server is an Enterprise image
    return {
      ...result,
      state: 'locked',
      requiredPlan: entitlement?.required_plan || null,
      notInstalled: Boolean(entitlement?.licensed),
    };
  }
  if (!entitlement) {
    // Not a paid feature as far as the server knows
    return result;
  }
  result.requiredPlan = entitlement.required_plan || null;
  if (entitlement.available) return result;
  if (entitlement.not_installed) {
    return { ...result, state: 'locked', notInstalled: Boolean(entitlement.licensed) };
  }
  if (config.mode === 'view-only' || entitlement.licensed) {
    // Readable without the plan, or included in a license that has expired
    return { ...result, state: 'view-only' };
  }
  return { ...result, state: 'locked' };
};
