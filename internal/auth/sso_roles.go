package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

// fallbackSSORole is what a new account gets when nothing else is set.
const fallbackSSORole = "viewer"

// ssoRoleAliases are names the settings screen offered until December 2026
// (as TENANT_ADMIN and USER) although no such roles exist.
var ssoRoleAliases = map[string]string{"": fallbackSSORole, "user": fallbackSSORole, "tenant_admin": "admin"}

// UnknownRoleError names a role in a provider's settings that the organization
// does not have.
type UnknownRoleError struct{ Role string }

func (e *UnknownRoleError) Error() string {
	return fmt.Sprintf("There is no role named %q in this organization", e.Role)
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...interface{}) *sql.Row
}

// resolveRole finds a role by name, preferring the tenant's own role over a
// global one, the exact name over another spelling, and any role over an alias.
func resolveRole(ctx context.Context, q rowQuerier, tenantID uuid.UUID, name string) (id uuid.UUID, canonical string, err error) {
	name = strings.TrimSpace(name)
	alias, ok := ssoRoleAliases[strings.ToLower(name)]
	if !ok {
		alias = name
	}
	err = q.QueryRowContext(ctx, `
		SELECT role_id, name FROM roles
		WHERE (tenant_id = $1 OR tenant_id IS NULL) AND (LOWER(name) = LOWER($2) OR name = $3)
		ORDER BY name = $2 DESC, LOWER(name) = LOWER($2) DESC, tenant_id NULLS LAST
		LIMIT 1`, tenantID, name, alias).Scan(&id, &canonical)
	if errors.Is(err, sql.ErrNoRows) {
		err = &UnknownRoleError{Role: name}
	}
	return id, canonical, err
}

// resolveProviderRoles replaces the role names in a provider's settings by the
// organization's own, and refuses unknown ones: they would only show when
// somebody cannot sign in.
func (s *SSOService) resolveProviderRoles(ctx context.Context, tenantID uuid.UUID, p *models.SSOProviderConfig) (err error) {
	if _, p.DefaultRole, err = resolveRole(ctx, s.db, tenantID, p.DefaultRole); err != nil {
		return err
	}
	for group, role := range p.RoleMapping {
		if strings.TrimSpace(role) == "" {
			return &UnknownRoleError{Role: role}
		}
		if _, p.RoleMapping[group], err = resolveRole(ctx, s.db, tenantID, role); err != nil {
			return err
		}
	}
	return nil
}
