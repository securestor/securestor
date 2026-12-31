import { tenantAdminApi, request, TenantApiError } from '../../services/tenantAdminApi';
import { getAPIBaseURL, getTenantAwareHeaders } from '../../constants/apiConfig';

// Client for the platform administration screens. Every call throws on
// failure, so a screen never shows an error as "nothing found".

const get = async (path) => (await request('GET', path)).data;
const send = async (method, path, body) => (await request(method, path, { body })).data;

const query = (params) => {
  const q = new URLSearchParams();
  Object.entries(params || {}).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '') q.set(k, String(v));
  });
  const s = q.toString();
  return s ? `?${s}` : '';
};

// download saves a response under the name the server gives it.
export async function download(path, { method = 'GET', fallback = 'download' } = {}) {
  const res = await fetch(`${process.env.REACT_APP_API_URL || getAPIBaseURL()}/api/v1${path}`, { method, headers: getTenantAwareHeaders() });
  if (!res.ok) throw new TenantApiError(res.status, await res.json().catch(() => ({})));
  const name = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') || '')?.[1] || fallback;
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export const platformApi = {
  overview: () => get('/platform/overview'),
  infrastructure: () => get('/platform/infrastructure'),
  storage: () => get('/platform/storage'),
  testStorage: (settings) => send('POST', '/platform/storage/test', settings),
  connectStorage: (settings) => send('POST', '/platform/storage/connection', settings),
  storageCredentials: (settings) => send('PUT', '/platform/storage/connection/credentials', settings),
  disconnectStorage: () => send('DELETE', '/platform/storage/connection'),
  copyStorage: () => send('POST', '/platform/storage/connection/copy'),
  switchStorage: (acceptUnreadable) => send('POST', '/platform/storage/connection/switch', { accept_unreadable: acceptUnreadable }),
  cancelStorage: () => send('POST', '/platform/storage/connection/cancel'),
  security: () => get('/platform/security'),
  auditIntegrity: () => get('/platform/audit-integrity'),
  users: (search) => get(`/platform/users${query({ search })}`),
  grantAdministrator: (id, reason) => send('POST', `/platform/administrators/${id}`, { reason }),
  revokeAdministrator: (id, reason) => send('DELETE', `/platform/administrators/${id}`, { reason }),
  activity: (params) => get(`/platform/activity${query(params)}`),
  auditLogs: (params) => get(`/platform/audit-logs${query(params)}`),
  tenants: (params) => get(`/platform/tenants${query(params)}`),
  exportTenants: () => download('/platform/tenants/export', { fallback: 'tenant-usage.csv' }),
  createTenant: (tenant) => send('POST', '/tenants', tenant),
  updateTenant: (id, tenant) => send('PUT', `/tenants/${id}`, tenant),
};

export const licenseApi = {
  current: () => get('/license'),
  entitlements: () => get('/license/entitlements'),
  features: () => get('/license/features'),
  preview: (key) => send('POST', '/license/preview', { license_key: key }),
  activate: (key) => send('POST', '/license/activate', { license_key: key }),
  remove: (reason) => send('DELETE', '/license', { reason }),
  history: () => get('/license/history'),
  audit: () => get('/license/audit?limit=50'),
  usage: () => get('/license/usage'),
  usageHistory: (days) => get(`/license/usage/history${query({ days })}`),
  notifications: () => get('/license/notifications?status=pending'),
  dismissNotification: (id) => send('PUT', `/license/notifications/${id}/dismiss`),
  downloadOfflineFile: () => download('/license/export', { method: 'POST', fallback: 'license.json' }),
  downloadReport: (format, days) => download(`/license/usage/report${query({ format, days })}`, { fallback: `usage.${format}` }),
};

export { tenantAdminApi };
