// Pure helpers for users, groups and repository access.

export const LEVELS = [
  { id: 'read', label: 'Read', hint: 'Browse and download' },
  { id: 'write', label: 'Write', hint: 'Also upload and change artifacts (needs a role that can write)' },
  { id: 'manage', label: 'Manage', hint: 'Also change settings and who has access' },
];

export const userLabel = (u) => {
  if (!u) return '';
  const name = u.display_name || [u.first_name, u.last_name].filter(Boolean).join(' ');
  return name ? `${name} (${u.email || u.username})` : u.email || u.username || '';
};

// grantsToRows turns the server's grants into editable rows.
export const grantsToRows = (grants = []) =>
  grants.map((g) => ({
    key: `${g.subject_type}:${g.subject_id}`,
    subjectType: g.subject_type,
    subjectId: g.subject_id,
    name: g.subject_name || g.subject_id,
    level: g.level,
  }));

// rowsToGrants is the PUT payload.
export const rowsToGrants = (rows) =>
  rows.map((r) => ({ subject_type: r.subjectType, subject_id: r.subjectId, level: r.level }));

// addRow adds a subject, or raises the level if it is already listed.
export const addRow = (rows, subjectType, subjectId, name, level) => {
  const key = `${subjectType}:${subjectId}`;
  if (rows.some((r) => r.key === key)) {
    return rows.map((r) => (r.key === key ? { ...r, level } : r));
  }
  return [...rows, { key, subjectType, subjectId, name, level }];
};

// keepsOwnManage mirrors the server rule: a manager who is not a tenant admin
// must keep a direct manage grant for themselves.
export const keepsOwnManage = (rows, userId) =>
  rows.length === 0 || rows.some((r) => r.subjectType === 'user' && r.subjectId === userId && r.level === 'manage');

// inviteState summarises an invitation for the list.
export const inviteState = (inv, now = Date.now()) => {
  if (inv.accepted_at) return { label: 'Accepted', tone: 'green' };
  if (inv.invite_status === 'cancelled') return { label: 'Cancelled', tone: 'gray' };
  if (inv.is_expired || new Date(inv.expires_at).getTime() < now) return { label: 'Expired', tone: 'gray' };
  if (inv.email_status === 'failed') return { label: 'Email not sent', tone: 'red' };
  if (inv.email_status === 'sent') return { label: 'Email sent', tone: 'blue' };
  return { label: 'Pending', tone: 'yellow' };
};

export const canResend = (inv, now = Date.now()) =>
  !inv.accepted_at && inv.invite_status !== 'cancelled' && !(inv.is_expired || new Date(inv.expires_at).getTime() < now);
