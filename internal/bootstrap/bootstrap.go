package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"

	"github.com/securestor/securestor/internal/service"
)

// advisoryLockKey serialises bootstrap across replicas. It differs from the
// migration lock (123456789) so the two never block each other.
const advisoryLockKey = 123456790

// Setup states stored in system_setup.
const (
	StateBootstrapped = "BOOTSTRAPPED"
)

// Result reports what a Run changed. Generated passwords are returned exactly
// once, to be shown to the operator, and are never persisted in clear text.
type Result struct {
	FirstRun           bool
	TenantID           string
	TenantSlug         string
	AdminCreated       bool
	AdminUsername      string
	AdminPassword      string // only set when it was generated
	SuperAdminCreated  bool
	SuperAdminUsername string
	SuperAdminPassword string // only set when it was generated
	SeededTenants      int
}

// Run performs the idempotent first-start setup:
//
//  1. takes a cluster-wide advisory lock, so concurrent replicas cannot race;
//  2. on a brand-new database creates the first tenant and its admin;
//  3. seeds roles, permissions, and OAuth2 scopes for every tenant
//     whenever the reference data version changed;
//  4. optionally creates a platform operator when none exists;
//  5. records the state in system_setup.
//
// An existing installation (tenants already present) is adopted without creating
// any user, so upgrading never introduces new credentials.
func Run(ctx context.Context, db *sql.DB, cfg Config) (*Result, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid bootstrap configuration: %w", err)
	}

	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire connection: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, advisoryLockKey); err != nil {
		return nil, fmt.Errorf("acquire bootstrap lock: %w", err)
	}
	defer func() {
		if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, advisoryLockKey); err != nil {
			slog.Warn("bootstrap failed to release advisory lock", "error", err)
		}
	}()

	if err := ensureSchema(ctx, conn); err != nil {
		return nil, err
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback()

	res := &Result{TenantSlug: cfg.TenantSlug}

	var storedSeed int
	known := true
	err = tx.QueryRowContext(ctx, `SELECT seed_version FROM system_setup WHERE id = 1 FOR UPDATE`).Scan(&storedSeed)
	if errors.Is(err, sql.ErrNoRows) {
		known = false
	} else if err != nil {
		return nil, fmt.Errorf("read setup state: %w", err)
	}

	{
		// Migrations seed a placeholder tenant, so "fresh" means "no users yet",
		// even if an earlier run already recorded setup state.
		var users int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&users); err != nil {
			return nil, fmt.Errorf("count users: %w", err)
		}
		res.FirstRun = users == 0
		if res.FirstRun {
			if err := cfg.requireExplicitAdminIdentity(); err != nil {
				return nil, fmt.Errorf("invalid bootstrap configuration: %w", err)
			}
			slog.InfoContext(ctx, "bootstrap found no users, running first-time setup")
			err = tx.QueryRowContext(ctx, `SELECT tenant_id FROM tenants WHERE slug = $1`, cfg.TenantSlug).Scan(&res.TenantID)
			if errors.Is(err, sql.ErrNoRows) {
				err = tx.QueryRowContext(ctx, `
					INSERT INTO tenants (name, slug, description, contact_email, is_active, plan, max_users, max_repositories)
					VALUES ($1, $2, 'Platform organization', $3, true, 'enterprise', 100, 1000)
					RETURNING tenant_id`, cfg.TenantName, cfg.TenantSlug, cfg.AdminEmail).Scan(&res.TenantID)
			}
			if err != nil {
				return nil, fmt.Errorf("create tenant: %w", err)
			}
		} else if !known {
			slog.InfoContext(ctx, "bootstrap adopting existing installation; no users will be created", "users", users)
		}
	}

	if !known || res.FirstRun || storedSeed < seedVersion {
		n, err := seedAllTenants(ctx, tx)
		if err != nil {
			return nil, err
		}
		res.SeededTenants = n
		slog.InfoContext(ctx, "bootstrap applied reference data", "seed_version", seedVersion, "tenants", n)
	}

	if res.FirstRun {
		pw, generated, err := resolvePassword(cfg.AdminPassword)
		if err != nil {
			return nil, err
		}
		if err := createUser(ctx, tx, userSpec{
			TenantID: res.TenantID, Username: cfg.AdminUsername, Email: cfg.AdminEmail,
			FirstName: cfg.AdminFirstName, LastName: cfg.AdminLastName,
			Password: pw, ForceChange: generated,
		}); err != nil {
			return nil, fmt.Errorf("create admin user: %w", err)
		}
		res.AdminCreated = true
		res.AdminUsername = cfg.AdminUsername
		if generated {
			res.AdminPassword = pw
		}
	}

	if cfg.SuperAdminUsername != "" {
		if err := ensureSuperAdmin(ctx, tx, cfg, res); err != nil {
			return nil, err
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO system_setup (id, state, seed_version, bootstrapped_at, updated_at)
		VALUES (1, $1, $2, now(), now())
		ON CONFLICT (id) DO UPDATE
		SET seed_version = GREATEST(system_setup.seed_version, EXCLUDED.seed_version),
		    updated_at = now()`, StateBootstrapped, seedVersion); err != nil {
		return nil, fmt.Errorf("record setup state: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit bootstrap: %w", err)
	}
	return res, nil
}

func ensureSchema(ctx context.Context, conn *sql.Conn) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS system_setup (
			id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
			state TEXT NOT NULL,
			seed_version INTEGER NOT NULL DEFAULT 0,
			bootstrapped_at TIMESTAMPTZ,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS force_password_change BOOLEAN DEFAULT false`,
	}
	for _, s := range stmts {
		if _, err := conn.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("prepare bootstrap schema (have migrations run?): %w", err)
		}
	}
	return nil
}

func seedAllTenants(ctx context.Context, tx *sql.Tx) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT tenant_id FROM tenants ORDER BY created_at`)
	if err != nil {
		return 0, fmt.Errorf("list tenants: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	for _, id := range ids {
		if err := SeedTenant(ctx, tx, id); err != nil {
			return 0, fmt.Errorf("tenant %s: %w", id, err)
		}
	}
	return len(ids), nil
}

// ensureSuperAdmin creates the platform operator only when none exists, so the
// environment variables bootstrap the first operator and never silently add more.
func ensureSuperAdmin(ctx context.Context, tx *sql.Tx, cfg Config, res *Result) error {
	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM users WHERE is_super_admin AND is_active)`).Scan(&exists); err != nil {
		return fmt.Errorf("check platform operator: %w", err)
	}
	if exists {
		return nil
	}

	tenantID := res.TenantID
	if tenantID == "" {
		err := tx.QueryRowContext(ctx, `SELECT tenant_id FROM tenants WHERE slug = $1`, cfg.TenantSlug).Scan(&tenantID)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("no tenant with slug %q to host the platform operator; set BOOTSTRAP_TENANT_SLUG", cfg.TenantSlug)
		}
		if err != nil {
			return fmt.Errorf("find platform tenant: %w", err)
		}
	}

	var existingID string
	err := tx.QueryRowContext(ctx,
		`SELECT user_id FROM users WHERE tenant_id = $1 AND username = $2`, tenantID, cfg.SuperAdminUsername).Scan(&existingID)
	switch {
	case err == nil:
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET is_super_admin = true, is_active = true, updated_at = now() WHERE user_id = $1`, existingID); err != nil {
			return fmt.Errorf("promote %s: %w", cfg.SuperAdminUsername, err)
		}
		slog.InfoContext(ctx, "bootstrap promoted existing user to platform operator", "tenant_id", tenantID, "user_id", existingID)
	case errors.Is(err, sql.ErrNoRows):
		pw, generated, err := resolvePassword(cfg.SuperAdminPassword)
		if err != nil {
			return err
		}
		if err := createUser(ctx, tx, userSpec{
			TenantID: tenantID, Username: cfg.SuperAdminUsername, Email: cfg.SuperAdminEmail,
			FirstName: "Platform", LastName: "Operator",
			Password: pw, ForceChange: generated, SuperAdmin: true,
		}); err != nil {
			return fmt.Errorf("create platform operator: %w", err)
		}
		if generated {
			res.SuperAdminPassword = pw
		}
		slog.InfoContext(ctx, "bootstrap created platform operator", "tenant_id", tenantID)
	default:
		return fmt.Errorf("look up %s: %w", cfg.SuperAdminUsername, err)
	}
	res.SuperAdminCreated = true
	res.SuperAdminUsername = cfg.SuperAdminUsername
	return nil
}

type userSpec struct {
	TenantID, Username, Email, FirstName, LastName, Password string
	ForceChange, SuperAdmin                                  bool
}

func createUser(ctx context.Context, tx *sql.Tx, u userSpec) error {
	hash, err := service.NewPasswordService().HashPassword(u.Password)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	var userID string
	err = tx.QueryRowContext(ctx, `
		INSERT INTO users (tenant_id, username, email, first_name, last_name, password_hash,
		                   is_active, is_email_verified, is_super_admin, force_password_change)
		VALUES ($1, $2, $3, $4, $5, $6, true, true, $7, $8)
		RETURNING user_id`,
		u.TenantID, u.Username, u.Email, u.FirstName, u.LastName, hash, u.SuperAdmin, u.ForceChange).Scan(&userID)
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO user_roles (tenant_id, user_id, role_id)
		SELECT $1, $2, role_id FROM roles WHERE tenant_id = $1 AND name = $3
		ON CONFLICT (tenant_id, user_id, role_id) DO NOTHING`, u.TenantID, userID, AdminRole)
	if err != nil {
		return fmt.Errorf("assign %s role: %w", AdminRole, err)
	}
	return nil
}

// resolvePassword returns the configured password, or a freshly generated one.
func resolvePassword(configured string) (password string, generated bool, err error) {
	if configured != "" {
		return configured, false, nil
	}
	pw, err := GeneratePassword()
	if err != nil {
		return "", false, fmt.Errorf("generate password: %w", err)
	}
	return pw, true, nil
}
