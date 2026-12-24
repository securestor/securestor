package bootstrap

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"
)

// seedVersion is bumped whenever the reference data below changes, so existing
// installations are re-seeded once on the next start.
const seedVersion = 1

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type roleDef struct {
	Name, DisplayName, Description string
}

type permissionDef struct {
	Name, Resource, Action, Description string
}

type scopeDef struct {
	Name, Resource, Description string
	Actions                     []string
	Default                     bool
}

// AdminRole receives every permission and is assigned to the initial tenant admin.
const AdminRole = "admin"

var defaultRoles = []roleDef{
	{"admin", "Administrator", "Full system administrator with all permissions"},
	{"developer", "Developer", "Developer with artifact management permissions"},
	{"viewer", "Viewer", "Read-only access to repositories and artifacts"},
	{"security_admin", "Security Administrator", "Security scanning and policy management"},
	{"auditor", "Auditor", "Audit log and compliance review access"},
	{"artifact_admin", "Artifact Administrator", "Full artifact and repository management"},
}

var defaultPermissions = []permissionDef{
	{"repositories:create", "repositories", "create", "Create repositories"},
	{"repositories:read", "repositories", "read", "View repositories"},
	{"repositories:write", "repositories", "write", "Modify repositories"},
	{"repositories:delete", "repositories", "delete", "Delete repositories"},
	{"repositories:admin", "repositories", "admin", "Full repository administration"},

	{"artifacts:read", "artifacts", "read", "View artifacts"},
	{"artifacts:write", "artifacts", "write", "Upload and modify artifacts"},
	{"artifacts:delete", "artifacts", "delete", "Delete artifacts"},
	{"artifacts:admin", "artifacts", "admin", "Full artifact administration"},

	{"scans:read", "scans", "read", "View security scan results"},
	{"scans:write", "scans", "write", "Execute security scans"},
	{"scans:delete", "scans", "delete", "Delete scan results"},
	{"scans:admin", "scans", "admin", "Full scan administration"},

	{"policies:read", "policies", "read", "View security policies"},
	{"policies:write", "policies", "write", "Create and modify policies"},
	{"policies:delete", "policies", "delete", "Delete policies"},
	{"policies:admin", "policies", "admin", "Full policy administration"},

	{"users:read", "users", "read", "View users"},
	{"users:write", "users", "write", "Create and modify users"},
	{"users:delete", "users", "delete", "Delete users"},
	{"users:admin", "users", "admin", "Full user administration"},

	{"roles:read", "roles", "read", "View roles"},
	{"roles:write", "roles", "write", "Create and modify roles"},
	{"roles:delete", "roles", "delete", "Delete roles"},
	{"roles:admin", "roles", "admin", "Full role administration"},

	{"tenants:read", "tenants", "read", "View tenant settings"},
	{"tenants:write", "tenants", "write", "Modify tenant settings"},

	{"compliance:read", "compliance", "read", "View compliance reports"},
	{"compliance:write", "compliance", "write", "Create compliance reports"},
	{"compliance:audit", "compliance", "audit", "Audit compliance activities"},
	{"compliance:admin", "compliance", "admin", "Full compliance administration"},

	{"audit:read", "audit", "read", "View audit logs"},
	{"audit:write", "audit", "write", "Create audit entries"},

	{"system:read", "system", "read", "View system settings"},
	{"system:write", "system", "write", "Modify system settings"},
	{"system:admin", "system", "admin", "Full system administration"},
}

// rolePermissions lists the permissions of non-admin roles; AdminRole gets all of them.
var rolePermissions = map[string][]string{
	"developer": {
		"repositories:read", "repositories:write",
		"artifacts:read", "artifacts:write",
		"scans:read", "scans:write",
	},
	"viewer": {
		"repositories:read", "artifacts:read", "scans:read",
		"compliance:read", "audit:read",
	},
	"security_admin": {
		"policies:read", "policies:write", "policies:admin",
		"scans:read", "scans:write", "scans:admin",
		"compliance:read", "compliance:write", "compliance:admin",
		"audit:read",
	},
	"auditor": {
		"repositories:read", "artifacts:read", "scans:read",
		"policies:read", "compliance:read", "compliance:audit",
		"audit:read", "users:read",
	},
	"artifact_admin": {
		"repositories:read", "repositories:write", "repositories:admin",
		"artifacts:read", "artifacts:write", "artifacts:admin",
	},
}

// defaultScopes is the union of the scopes previously created by populate_scopes.sh
// and by the first-start seeder, so API keys created against either keep working.
var defaultScopes = []scopeDef{
	{"read", "*", "Read access to resources", []string{"read"}, true},
	{"write", "*", "Write access to resources", []string{"read", "write"}, false},
	{"admin", "*", "Administrative access", []string{"read", "write", "delete", "admin"}, false},
	{"artifacts:read", "artifacts", "Read access to artifacts", []string{"read"}, false},
	{"artifacts:write", "artifacts", "Write access to artifacts", []string{"read", "write"}, false},
	{"artifacts:delete", "artifacts", "Delete access to artifacts", []string{"read", "write", "delete"}, false},
	{"scans:read", "scans", "Read access to scans", []string{"read"}, false},
	{"scans:write", "scans", "Write access to scans", []string{"read", "write"}, false},
	{"compliance:read", "compliance", "Read access to compliance", []string{"read"}, false},
	{"compliance:write", "compliance", "Write access to compliance", []string{"read", "write"}, false},
	{"repositories:read", "repositories", "Read access to repositories", []string{"read"}, false},
	{"repositories:write", "repositories", "Write access to repositories", []string{"read", "write"}, false},

	{"repo:read", "repositories", "Read access to repositories", []string{"read"}, true},
	{"repo:write", "repositories", "Write access to repositories", []string{"read", "write"}, true},
	{"repo:delete", "repositories", "Delete repositories", []string{"delete"}, false},
	{"artifact:read", "artifacts", "Read artifacts", []string{"read"}, true},
	{"artifact:write", "artifacts", "Upload artifacts", []string{"write"}, true},
	{"artifact:delete", "artifacts", "Delete artifacts", []string{"delete"}, false},
	{"security:scan", "security", "Trigger security scans", []string{"write"}, false},
	{"security:read", "security", "View security scan results", []string{"read"}, true},
	{"user:read", "users", "Read user information", []string{"read"}, false},
	{"user:write", "users", "Manage users", []string{"read", "write"}, false},
	{"admin:all", "admin", "Full administrative access", []string{"read", "write", "delete", "admin"}, false},
}

// SeedTenant creates the default roles, permissions and OAuth2 scopes
// of one tenant. Every statement is idempotent, so it is safe to re-run.
func SeedTenant(ctx context.Context, x execer, tenantID string) error {
	roleIDs := make(map[string]string, len(defaultRoles))
	for _, r := range defaultRoles {
		var id string
		err := x.QueryRowContext(ctx, `
			INSERT INTO roles (tenant_id, name, display_name, description, is_system_role)
			VALUES ($1, $2, $3, $4, true)
			ON CONFLICT (tenant_id, name) DO UPDATE SET name = EXCLUDED.name
			RETURNING role_id`, tenantID, r.Name, r.DisplayName, r.Description).Scan(&id)
		if err != nil {
			return fmt.Errorf("seed role %s: %w", r.Name, err)
		}
		roleIDs[r.Name] = id
	}

	permIDs := make(map[string]string, len(defaultPermissions))
	for _, p := range defaultPermissions {
		var id string
		err := x.QueryRowContext(ctx, `
			INSERT INTO permissions (tenant_id, name, resource, action, description)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, resource, action) DO UPDATE SET description = EXCLUDED.description
			RETURNING permission_id`, tenantID, p.Name, p.Resource, p.Action, p.Description).Scan(&id)
		if err != nil {
			return fmt.Errorf("seed permission %s: %w", p.Name, err)
		}
		permIDs[p.Name] = id
	}

	grant := func(role, perm string) error {
		_, err := x.ExecContext(ctx, `
			INSERT INTO role_permissions (tenant_id, role_id, permission_id)
			VALUES ($1, $2, $3)
			ON CONFLICT (tenant_id, role_id, permission_id) DO NOTHING`,
			tenantID, roleIDs[role], permIDs[perm])
		if err != nil {
			return fmt.Errorf("grant %s to %s: %w", perm, role, err)
		}
		return nil
	}
	for _, p := range defaultPermissions {
		if err := grant(AdminRole, p.Name); err != nil {
			return err
		}
	}
	for role, perms := range rolePermissions {
		for _, perm := range perms {
			if err := grant(role, perm); err != nil {
				return err
			}
		}
	}

	for _, s := range defaultScopes {
		_, err := x.ExecContext(ctx, `
			INSERT INTO oauth2_scopes (tenant_id, name, description, resource, actions, is_default)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (tenant_id, name) DO NOTHING`,
			tenantID, s.Name, s.Description, s.Resource, pq.Array(s.Actions), s.Default)
		if err != nil {
			return fmt.Errorf("seed scope %s: %w", s.Name, err)
		}
	}

	return nil
}
