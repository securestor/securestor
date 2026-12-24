import { api } from '../../../services/api';

// Findings across all artifacts, grouped by vulnerability, and risk waivers
// (GET /security/findings, /security/waivers). Creating and revoking a waiver
// needs the security admin role; the server answers 403 otherwise.

const query = (params) => {
  const qs = new URLSearchParams();
  Object.entries(params || {}).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') qs.set(key, value);
  });
  const s = qs.toString();
  return s ? `?${s}` : '';
};

export const findingsService = {
  getFindings: (params) => api.get(`/security/findings${query(params)}`),
  listWaivers: (params) => api.get(`/security/waivers${query(params)}`),
  createWaiver: (waiver) => api.post('/security/waivers', waiver),
  revokeWaiver: (id, reason) => api.post(`/security/waivers/${encodeURIComponent(id)}/revoke`, { reason }),
};

export const WAIVER_DURATIONS = [30, 90, 180, 365];
export const MIN_REASON_LENGTH = 10;

// OpenVEX justifications for "not affected". A waiver without one accepts a
// risk that is there; with one it states the product is not affected, and the
// VEX and CSAF documents say so.
export const VEX_JUSTIFICATIONS = [
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist',
];

// waiverExpiry turns a duration in days into the ISO time the API expects.
export const waiverExpiry = (days, now = new Date()) =>
  new Date(now.getTime() + days * 24 * 60 * 60 * 1000).toISOString();

// waiverErrorKey maps an API failure to a translation key.
export const waiverErrorKey = (err) => {
  switch (err?.status) {
    case 403:
      return 'waivers.errors.forbidden';
    case 409:
      return 'waivers.errors.duplicate';
    case 400:
      return 'waivers.errors.invalid';
    case 404:
      return 'waivers.errors.notFound';
    default:
      return 'waivers.errors.generic';
  }
};

const normalizeId = (value) => String(value || '').trim().toUpperCase();

// waiverFor returns the active waiver that covers a finding of the artifact
// the waivers were listed for (GET /security/waivers?artifact_id=…), matching
// its CVE or scanner ID and preferring the narrowest scope, like the server.
// finding is in the shape of findingsFromScan: id (CVE when known) and scannerId.
export const waiverFor = (finding, waivers, now = new Date()) => {
  const keys = [normalizeId(finding?.id), normalizeId(finding?.scannerId)].filter(Boolean);
  if (keys.length === 0) return null;
  const rank = { artifact: 3, repository: 2, tenant: 1 };
  return (waivers || [])
    .filter((w) => !w.revoked_at && new Date(w.expires_at) > now)
    .filter((w) => keys.includes(normalizeId(w.vulnerability_id)))
    .sort((a, b) => (rank[b.scope] || 0) - (rank[a.scope] || 0))[0] || null;
};
