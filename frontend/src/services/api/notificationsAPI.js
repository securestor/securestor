import { getAPIBaseURL, getTenantAwareHeaders } from '../../constants/apiConfig';

// The signed-in user's own notifications (GET/POST/DELETE /api/v1/notifications…).
// Every call acts on the caller's inbox only; the server filters by user.

export class NotificationsError extends Error {
  constructor(status, body) {
    super((body && (body.error || body.message)) || `HTTP ${status}`);
    this.status = status;
  }
}

const base = () => `${process.env.REACT_APP_API_URL || getAPIBaseURL()}/api/v1/notifications`;

async function call(path, { method = 'GET', body } = {}) {
  const res = await fetch(`${base()}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...getTenantAwareHeaders() },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204) return null;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new NotificationsError(res.status, data);
  return data;
}

// { items, next_cursor }
export function listNotifications({ limit = 20, cursor, category, unread } = {}) {
  const q = new URLSearchParams({ limit: String(limit) });
  if (cursor) q.set('cursor', cursor);
  if (category) q.set('category', category);
  if (unread) q.set('unread', 'true');
  return call(`?${q}`);
}

// { count, capped }
export const getUnreadCount = () => call('/unread-count');

export const markRead = (ids) => call('/read', { method: 'POST', body: { ids } });

export const markAllRead = () => call('/read', { method: 'POST', body: { all: true } });

export const deleteNotification = (id) => call(`/${encodeURIComponent(id)}`, { method: 'DELETE' });

// { preferences: {category: {in_app, email, min_severity}}, categories, severities }
export const getPreferences = () => call('/preferences');

export const savePreferences = (preferences) => call('/preferences', { method: 'PUT', body: { preferences } });

// A notification's link: "artifact:<id>" opens the artifact's page,
// "tab:<id>" a section of the app, "tab:<id>?<query>" one item in it.
export function parseLink(link) {
  if (!link) return null;
  const i = link.indexOf(':');
  if (i < 1) return null;
  const kind = link.slice(0, i);
  const target = link.slice(i + 1);
  if (!target || (kind !== 'artifact' && kind !== 'tab')) return null;
  const query = kind === 'tab' ? target.indexOf('?') : -1;
  if (query === 0) return null;
  return query > 0 ? { kind, target: target.slice(0, query), search: target.slice(query) } : { kind, target };
}
