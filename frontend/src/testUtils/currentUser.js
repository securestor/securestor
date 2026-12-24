import { canOpenScreen, meets } from '../features/access/screenAccess';

// Capabilities per role, as GET /api/auth/me reports them (see
// internal/middleware/access_guard.go).
export const ROLE_CAPABILITIES = {
  viewer: {},
  auditor: { view_audit: true },
  developer: { contribute: true },
  artifact_admin: { contribute: true, manage_repositories: true },
  security_admin: { contribute: true, manage_security: true, view_audit: true },
  admin: {
    contribute: true, manage_repositories: true, manage_security: true, view_audit: true, tenant_admin: true,
  },
};

// currentUserAs is what useCurrentUser returns for a user with the role.
export const currentUserAs = (role = 'admin', { isSuperAdmin = false } = {}) => {
  const capabilities = { ...ROLE_CAPABILITIES[role], platform_admin: isSuperAdmin };
  return {
    user: { id: 'test-user', username: role, roles: [role], capabilities, is_super_admin: isSuperAdmin },
    loading: false,
    isSuperAdmin,
    roles: [role],
    capabilities,
    can: (requirement) => meets(requirement, capabilities, isSuperAdmin),
    canOpenScreen: (screenId) => canOpenScreen(screenId, capabilities, isSuperAdmin),
  };
};

// Screens under test render as a tenant admin unless a test says otherwise.
let current = currentUserAs('admin');
export const setTestUser = (value) => { current = value; };
export const getTestUser = () => current;
export const resetTestUser = () => { current = currentUserAs('admin'); };
