package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"

	"github.com/securestor/securestor/internal/service"
)

// cliJustification is recorded for every action taken from a shell on the host,
// which by definition requires operator access to the deployment.
const cliJustification = "Operator CLI action (shell access to the deployment)"

// ResetPassword sets a new password for a user. When password is empty a random
// one is generated, returned for one-time display, and the user must change it.
func ResetPassword(ctx context.Context, db *sql.DB, tenantSlug, username, password string) (generated string, err error) {
	forceChange := false
	if password == "" {
		if password, err = GeneratePassword(); err != nil {
			return "", err
		}
		generated, forceChange = password, true
	} else if err := checkPassword(password); err != nil {
		return "", err
	}

	hash, err := service.NewPasswordService().HashPassword(password)
	if err != nil {
		return "", err
	}

	err = inAuditedTx(ctx, db, tenantSlug, username, "cli.reset_password", func(tx *sql.Tx, userID string) error {
		_, err := tx.ExecContext(ctx, `
			UPDATE users SET password_hash = $1, force_password_change = $2, updated_at = now()
			WHERE user_id = $3`, hash, forceChange, userID)
		return err
	})
	if err != nil {
		return "", err
	}
	return generated, nil
}

// SetSuperAdmin grants or revokes the platform operator flag.
func SetSuperAdmin(ctx context.Context, db *sql.DB, tenantSlug, username string, enabled bool) error {
	action := "cli.revoke_super_admin"
	if enabled {
		action = "cli.grant_super_admin"
	}
	return inAuditedTx(ctx, db, tenantSlug, username, action, func(tx *sql.Tx, userID string) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE users SET is_super_admin = $1, updated_at = now() WHERE user_id = $2`, enabled, userID)
		return err
	})
}

// AllowPasswords stops enforcing single sign-on in a tenant, for when its
// identity provider no longer lets anyone in. username is who asked for it.
func AllowPasswords(ctx context.Context, db *sql.DB, tenantSlug, username string) error {
	return inAuditedTx(ctx, db, tenantSlug, username, "cli.allow_passwords", func(tx *sql.Tx, userID string) error {
		res, err := tx.ExecContext(ctx, `UPDATE sso_providers SET enforced = false, updated_at = now()
			WHERE enforced AND tenant_id = (SELECT tenant_id FROM users WHERE user_id = $1)`, userID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err == nil && n == 0 {
			return fmt.Errorf("tenant %q does not enforce single sign-on", tenantSlug)
		}
		return nil
	})
}

// inAuditedTx runs change and the audit record in one transaction: a break-glass
// action that cannot be audited is not performed.
func inAuditedTx(ctx context.Context, db *sql.DB, tenantSlug, username, action string, change func(tx *sql.Tx, userID string) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var userID, tenantID string
	err = tx.QueryRowContext(ctx, `
		SELECT u.user_id, u.tenant_id FROM users u JOIN tenants t ON t.tenant_id = u.tenant_id
		WHERE t.slug = $1 AND u.username = $2`, tenantSlug, username).Scan(&userID, &tenantID)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("user %q not found in tenant %q", username, tenantSlug)
	}
	if err != nil {
		return err
	}

	if err := change(tx, userID); err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO super_admin_actions (user_id, tenant_id, action_type, resource_type, resource_id, justification, result, request_metadata)
		VALUES ($1, $2, $3, 'user', $1, $4, 'success', jsonb_build_object('operator_uid', $5::int))`,
		userID, tenantID, action, cliJustification, os.Getuid())
	if err != nil {
		return fmt.Errorf("record audit entry: %w", err)
	}
	return tx.Commit()
}

// Status summarises the installation for health checks and support.
type Status struct {
	State          string
	SeedVersion    int
	Tenants        int
	PlatformAdmins int
}

// GetStatus reports the recorded setup state. State is empty when bootstrap has not run.
func GetStatus(ctx context.Context, db *sql.DB) (Status, error) {
	var s Status
	err := db.QueryRowContext(ctx, `SELECT state, seed_version FROM system_setup WHERE id = 1`).Scan(&s.State, &s.SeedVersion)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return s, err
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tenants`).Scan(&s.Tenants); err != nil {
		return s, err
	}
	err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE is_super_admin AND is_active`).Scan(&s.PlatformAdmins)
	return s, err
}

// TenantAdminSpec describes the first administrator of a newly created tenant.
type TenantAdminSpec struct {
	Username, Email, FirstName, LastName string
}

// ProvisionTenant seeds roles, permissions and scopes for a new tenant and, when
// admin.Email is set, creates its first administrator in the same transaction.
// The generated password is returned once and is flagged for change at first use.
func ProvisionTenant(ctx context.Context, db *sql.DB, tenantID string, admin TenantAdminSpec) (password string, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	if err := SeedTenant(ctx, tx, tenantID); err != nil {
		return "", fmt.Errorf("seed tenant: %w", err)
	}

	if admin.Email != "" {
		if admin.Username == "" {
			admin.Username = admin.Email
		}
		pw, err := GeneratePassword()
		if err != nil {
			return "", err
		}
		if err := createUser(ctx, tx, userSpec{
			TenantID: tenantID, Username: admin.Username, Email: admin.Email,
			FirstName: admin.FirstName, LastName: admin.LastName,
			Password: pw, ForceChange: true,
		}); err != nil {
			return "", fmt.Errorf("create tenant admin: %w", err)
		}
		password = pw
	}

	if err := tx.Commit(); err != nil {
		return "", err
	}
	return password, nil
}
