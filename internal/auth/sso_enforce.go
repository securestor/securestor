package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
)

// ErrPasswordsOff refuses a correct password: the tenant signs in with single
// sign-on only. Platform administrators are not subject to it, so a broken
// identity provider cannot lock everyone out.
var ErrPasswordsOff = errors.New("your organization signs in with single sign-on, not with passwords")

// ErrNoSSOAdmin refuses to turn passwords off while no administrator of the
// tenant could sign in without one.
var ErrNoSSOAdmin = errors.New("no administrator has signed in with single sign-on yet, so enforcing it could lock you out. " +
	"Save the provider without \"Enforce SSO\", sign in through it with an account that has the admin role, then turn it on")

// ErrCannotEnforce refuses enforcement for a provider nobody can sign in with.
var ErrCannotEnforce = errors.New("single sign-on can only be enforced for OIDC and SAML providers")

// PasswordsOff reports whether a tenant enforces single sign-on. The query is
// scoped to that tenant, whichever tenant the request came in for.
func (s *SSOService) PasswordsOff(ctx context.Context, tenantID uuid.UUID) (off bool, err error) {
	err = database.WithTenant(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sso_providers
			WHERE tenant_id = $1 AND enabled AND enforced AND provider_type IN ('oidc', 'saml'))`, tenantID).Scan(&off)
	})
	if err != nil {
		return false, fmt.Errorf("check whether single sign-on is enforced: %w", err)
	}
	return off, nil
}

// mayEnforce checks a provider that is about to be saved. Once passwords are
// off, further changes are not held up.
func (s *SSOService) mayEnforce(ctx context.Context, tenantID uuid.UUID, p *models.SSOProviderConfig) error {
	if !p.EnforcedSSO {
		return nil
	}
	if p.ProviderType != "oidc" && p.ProviderType != "saml" {
		return ErrCannotEnforce
	}
	if !p.Enabled {
		return nil // checked when the provider is enabled
	}
	if off, err := s.PasswordsOff(ctx, tenantID); err != nil || off {
		return err
	}
	var ready bool
	err := database.WithTenant(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM sso_user_mappings m
			JOIN sso_providers p ON p.provider_id = m.provider_id AND p.enabled AND p.provider_type IN ('oidc', 'saml')
			JOIN users u ON u.user_id = m.user_id AND u.is_active
			JOIN user_roles ur ON ur.user_id = u.user_id AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
			JOIN roles r ON r.role_id = ur.role_id AND r.name = 'admin'
			WHERE m.tenant_id = $1)`, tenantID).Scan(&ready)
	})
	if err != nil {
		return fmt.Errorf("check for an administrator with single sign-on: %w", err)
	}
	if !ready {
		return ErrNoSSOAdmin
	}
	return nil
}
