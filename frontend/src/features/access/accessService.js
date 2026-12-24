import { api } from '../../services/api';

// Users, groups and repository access.
//   GET  /groups                          groups (any user: to choose grant subjects)
//   POST /groups, PATCH/DELETE /groups/:id, GET/PUT /groups/:id/members   tenant admins
//   GET/PUT /repositories/:id/permissions  repository managers
//   /users/invites*                        tenant admins

const enc = encodeURIComponent;

export const accessService = {
  groups: () => api.get('/groups').then((d) => d.groups || []),
  createGroup: (name, memberIds = []) => api.post('/groups', { display_name: name, member_ids: memberIds }),
  renameGroup: (id, name) => api.patch(`/groups/${enc(id)}`, { display_name: name }),
  deleteGroup: (id) => api.delete(`/groups/${enc(id)}`),
  groupMembers: (id) => api.get(`/groups/${enc(id)}/members`).then((d) => d.members || []),
  setGroupMembers: (id, userIds) => api.put(`/groups/${enc(id)}/members`, { user_ids: userIds }),
  groupSettings: () => api.get('/groups/settings'),
  setGroupSettings: (localGroups, ssoGroupSync) =>
    api.put('/groups/settings', { local_groups: localGroups, sso_group_sync: ssoGroupSync }),

  // Active users matching a search, for pickers (the list endpoint pages at 100).
  searchUsers: (query) => {
    const params = new URLSearchParams({ limit: '20', is_active: 'true' });
    if (query && query.trim()) params.set('search', query.trim());
    return api.get(`/users?${params}`).then((d) => d.users || []);
  },

  repoPermissions: (repoId) => api.get(`/repositories/${enc(repoId)}/permissions`),
  setRepoPermissions: (repoId, grants) => api.put(`/repositories/${enc(repoId)}/permissions`, { grants }),

  invites: () => api.get('/users/invites?include_expired=true').then((d) => d.invites || []),
  resendInvite: (id) => api.post(`/users/invites/${enc(id)}/resend`, {}),
  cancelInvite: (id) => api.post(`/users/invites/${enc(id)}/cancel`, {}),
};
