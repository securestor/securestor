import { getAPIBaseURL, getTenantAwareHeaders } from '../constants/apiConfig';

// Single client for the tenant APIs: versioned settings (/tenant/settings),
// lifecycle and export (/tenant/*), and platform operations (/admin/tenants/*).

export class TenantApiError extends Error {
  constructor(status, body) {
    super((body && (body.message || body.error)) || `HTTP ${status}`);
    this.status = status;
    this.body = body || {};
    this.details = this.body.details || [];
  }
}

const baseUrl = () => `${process.env.REACT_APP_API_URL || getAPIBaseURL()}/api/v1`;

export async function request(method, path, { body, headers } = {}) {
  const res = await fetch(`${baseUrl()}${path}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...getTenantAwareHeaders(),
      ...headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new TenantApiError(res.status, data);
  return { data, etag: res.headers.get('ETag') };
}

const unwrap = async (promise) => (await promise).data;

export const tenantAdminApi = {
  // Tenant settings: enforced policies, versioned. Writes need the version that
  // was read (optimistic concurrency); a null value resets a setting to its default.
  getSettings: () => unwrap(request('GET', '/tenant/settings')),

  patchSettings: (version, values, reason) =>
    unwrap(
      request('PATCH', '/tenant/settings', {
        body: { values, ...(reason ? { reason } : {}) },
        headers: { 'If-Match': `"${version}"` },
      })
    ),

  validateSettings: (version, values) =>
    unwrap(request('POST', '/tenant/settings/validate', { body: { values }, headers: { 'If-Match': `"${version}"` } })),

  // Newest first; pass the returned next_before to get older entries.
  getHistory: async ({ before, limit = 50 } = {}) => {
    const q = new URLSearchParams({ limit: String(limit), ...(before ? { before: String(before) } : {}) });
    const data = await unwrap(request('GET', `/tenant/settings/history?${q}`));
    return { entries: data.history || [], nextBefore: data.next_before || null };
  },

  restoreSettings: (version, historyId) =>
    unwrap(request('POST', `/tenant/settings/restore/${historyId}`, { headers: { 'If-Match': `"${version}"` } })),

  // Two-step verification policy (its own endpoint, saved immediately)
  getMfaPolicy: () => unwrap(request('GET', '/tenant/security/mfa-policy')),
  setMfaPolicy: (policy) => unwrap(request('PUT', '/tenant/security/mfa-policy', { body: { policy } })),

  // Tenant admin: own lifecycle and data export
  getLifecycle: () => unwrap(request('GET', '/tenant/lifecycle')),
  exportOwnData: () => unwrap(request('GET', '/tenant/export')),

  // Platform operator
  getTenantSettings: (id) => unwrap(request('GET', `/admin/tenants/${id}/settings`)),
  getTenantLifecycle: (id) => unwrap(request('GET', `/admin/tenants/${id}/lifecycle`)),
  suspendTenant: (id, reason) => unwrap(request('POST', `/admin/tenants/${id}/suspend`, { body: { reason } })),
  reactivateTenant: (id) => unwrap(request('POST', `/admin/tenants/${id}/reactivate`, { body: {} })),
  requestDeletion: (id, reason, graceDays) =>
    unwrap(request('POST', `/admin/tenants/${id}/deletion`, { body: { reason, grace_days: graceDays } })),
  cancelDeletion: (id) => unwrap(request('DELETE', `/admin/tenants/${id}/deletion`)),
  exportTenant: (id) => unwrap(request('GET', `/admin/tenants/${id}/export`)),
  purgeDue: () => unwrap(request('POST', '/admin/tenants/purge-due', { body: {} })),
  getRlsStatus: () => unwrap(request('GET', '/admin/tenants/rls')),
};

// Saves JSON data as a file download.
export function downloadJson(data, filename) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
