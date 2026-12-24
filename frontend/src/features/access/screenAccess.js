// Who may open which screen. The requirements are the capabilities that
// GET /api/auth/me returns, computed by the API from the same rules it
// enforces on every request (internal/middleware/access_guard.go):
//
//   read                 everyone signed in (viewer and up)
//   contribute           developer, artifact_admin, security_admin, admin
//   manage_repositories  artifact_admin, admin
//   manage_security      security_admin, admin
//   view_audit           auditor, security_admin, admin
//   tenant_admin         admin
//   platform_admin       platform operators
//
// Platform operators pass every requirement. Hiding a screen is for clarity
// only: the API still refuses what a role may not do.

export const ACCESS = Object.freeze({
  READ: 'read',
  CONTRIBUTE: 'contribute',
  MANAGE_REPOSITORIES: 'manage_repositories',
  MANAGE_SECURITY: 'manage_security',
  VIEW_AUDIT: 'view_audit',
  TENANT_ADMIN: 'tenant_admin',
  PLATFORM_ADMIN: 'platform_admin',
});

// Screens not listed here are open to everyone signed in: overview,
// repositories, artifacts, builds, lifecycles, findings, scan results, API
// keys (each user's own), profile and two-step verification.
export const SCREEN_ACCESS = Object.freeze({
  // Security: managing policies, signing keys and scanners
  'policy-editor': ACCESS.MANAGE_SECURITY,
  'artifact-signing': ACCESS.MANAGE_SECURITY,
  'enterprise-signing': ACCESS.MANAGE_SECURITY,
  'security-tools': ACCESS.MANAGE_SECURITY,
  'encryption-policies': ACCESS.PLATFORM_ADMIN,
  'enterprise-encryption': ACCESS.PLATFORM_ADMIN,

  // Compliance: records that name people and open findings (the API serves
  // them to auditors and security admins); security admins change them
  compliance: ACCESS.VIEW_AUDIT,
  'compliance-dashboard': ACCESS.VIEW_AUDIT,
  products: ACCESS.VIEW_AUDIT,
  'cra-reporting': ACCESS.VIEW_AUDIT,
  'compliance-reports': ACCESS.VIEW_AUDIT,
  'enterprise-compliance': ACCESS.VIEW_AUDIT,
  'evidence-export': ACCESS.VIEW_AUDIT,
  'enterprise-evidence': ACCESS.VIEW_AUDIT,
  'data-retention': ACCESS.VIEW_AUDIT,
  'legal-holds': ACCESS.VIEW_AUDIT,
  'data-erasure': ACCESS.VIEW_AUDIT,
  'enterprise-erasure': ACCESS.VIEW_AUDIT,
  'compliance-audit': ACCESS.VIEW_AUDIT,
  'automation-scheduler': ACCESS.TENANT_ADMIN,

  // Access: managing people, roles and sign-in
  users: ACCESS.TENANT_ADMIN,
  roles: ACCESS.TENANT_ADMIN,
  'ci-trust': ACCESS.TENANT_ADMIN,
  'sso-config': ACCESS.TENANT_ADMIN,
  'scim-provisioning': ACCESS.TENANT_ADMIN,
  'enterprise-scim': ACCESS.TENANT_ADMIN,

  // Administration
  'tenant-settings': ACCESS.TENANT_ADMIN,
  'audit-logs': ACCESS.VIEW_AUDIT,
  replication: ACCESS.TENANT_ADMIN,
  cache: ACCESS.CONTRIBUTE,
  'air-gapped-mode': ACCESS.TENANT_ADMIN,
  'enterprise-air-gapped': ACCESS.TENANT_ADMIN,
  'sovereign-deployment': ACCESS.TENANT_ADMIN,
  'enterprise-sovereign': ACCESS.TENANT_ADMIN,
  // The license covers the whole installation
  'license-management': ACCESS.PLATFORM_ADMIN,
  'usage-dashboard': ACCESS.PLATFORM_ADMIN,
});

export const screenRequirement = (screenId) => {
  if (screenId && screenId.startsWith('super-admin')) return ACCESS.PLATFORM_ADMIN;
  return SCREEN_ACCESS[screenId] || ACCESS.READ;
};

// meets reports whether capabilities satisfy a requirement. Without
// capabilities (not loaded, or the API could not read the roles) only
// "read" is met, unless the user is a platform operator.
export const meets = (requirement, capabilities, isSuperAdmin = false) => {
  if (!requirement || requirement === ACCESS.READ) return true;
  if (isSuperAdmin) return true;
  return Boolean(capabilities && capabilities[requirement]);
};

export const canOpenScreen = (screenId, capabilities, isSuperAdmin = false) =>
  meets(screenRequirement(screenId), capabilities, isSuperAdmin);

// visibleNavItems drops the screens the user cannot open, and groups left
// with no screen.
export const visibleNavItems = (items, capabilities, isSuperAdmin = false) =>
  items.reduce((out, item) => {
    if (item.isParent) {
      const children = (item.children || []).filter((child) => canOpenScreen(child.id, capabilities, isSuperAdmin));
      if (children.length > 0 && (!item.requiresSuperAdmin || isSuperAdmin)) {
        out.push({ ...item, children });
      }
    } else if (canOpenScreen(item.id, capabilities, isSuperAdmin)) {
      out.push(item);
    }
    return out;
  }, []);
