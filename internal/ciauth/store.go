package ciauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
)

// Errors of the store.
var (
	ErrNotFound = errors.New("CI trust policy not found")
	ErrConflict = errors.New("a CI trust policy with this name already exists")
)

// Store keeps CI trust policies. The caller's context must carry the tenant's
// database scope.
type Store struct {
	DB *sql.DB
}

// NewStore returns a Store.
func NewStore(db *sql.DB) *Store { return &Store{DB: db} }

const policyColumns = `
	p.policy_id, p.name, p.provider, p.issuer, p.audience, p.claim_rules,
	COALESCE((SELECT r.name FROM user_roles ur JOIN roles r ON r.role_id = ur.role_id
	          WHERE ur.user_id = p.service_user_id ORDER BY r.name LIMIT 1), ''),
	p.service_user_id, u.username, p.token_ttl_seconds, p.enabled AND u.is_active,
	p.created_at, p.updated_at, p.last_used_at`

type scanner interface{ Scan(dest ...any) error }

func scanPolicy(row scanner) (Policy, error) {
	var p Policy
	var rules []byte
	var last sql.NullTime
	err := row.Scan(&p.ID, &p.Name, &p.Provider, &p.Issuer, &p.Audience, &rules, &p.Role,
		&p.ServiceUserID, &p.ServiceUsername, &p.TokenTTLSeconds, &p.Enabled, &p.CreatedAt, &p.UpdatedAt, &last)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(rules, &p.ClaimRules); err != nil {
		return p, fmt.Errorf("claim rules of policy %s: %w", p.ID, err)
	}
	if last.Valid {
		p.LastUsedAt = &last.Time
	}
	return p, nil
}

// List returns the tenant's policies, by name.
func (s *Store) List(ctx context.Context, tenantID uuid.UUID) ([]Policy, error) {
	return s.query(ctx, `SELECT `+policyColumns+` FROM ci_trust_policies p JOIN users u ON u.user_id = p.service_user_id
		WHERE p.tenant_id = $1 ORDER BY p.name`, tenantID)
}

// forIssuer returns the tenant's enabled policies for an issuer, by name.
func (s *Store) forIssuer(ctx context.Context, tenantID uuid.UUID, issuer string) ([]Policy, error) {
	return s.query(ctx, `SELECT `+policyColumns+` FROM ci_trust_policies p JOIN users u ON u.user_id = p.service_user_id
		WHERE p.tenant_id = $1 AND p.issuer = $2 AND p.enabled AND u.is_active ORDER BY p.name`, tenantID, issuer)
}

func (s *Store) query(ctx context.Context, q string, args ...any) ([]Policy, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Policy{}
	for rows.Next() {
		p, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Get returns one policy.
func (s *Store) Get(ctx context.Context, tenantID, id uuid.UUID) (Policy, error) {
	p, err := scanPolicy(s.DB.QueryRowContext(ctx, `SELECT `+policyColumns+`
		FROM ci_trust_policies p JOIN users u ON u.user_id = p.service_user_id
		WHERE p.tenant_id = $1 AND p.policy_id = $2`, tenantID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

// Create adds a policy and its service account ("ci-<name>").
func (s *Store) Create(ctx context.Context, tenantID, actor uuid.UUID, in PolicyInput) (Policy, error) {
	in, err := Normalize(in)
	if err != nil {
		return Policy{}, err
	}
	rules, _ := json.Marshal(in.ClaimRules)
	id := uuid.New()
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		roleID, err := roleID(ctx, tx, tenantID, in.Role)
		if err != nil {
			return err
		}
		var userID uuid.UUID
		username := "ci-" + in.Name
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO users (tenant_id, username, email, display_name, is_active, is_email_verified, is_service_account)
			VALUES ($1, $2, $3, $4, true, true, true) RETURNING user_id`,
			tenantID, username, "ci+"+id.String()+"@service.invalid", "CI: "+in.Name).Scan(&userID); err != nil {
			return conflict(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_roles (tenant_id, user_id, role_id) VALUES ($1, $2, $3)`,
			tenantID, userID, roleID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO ci_trust_policies (policy_id, tenant_id, name, provider, issuer, audience, claim_rules,
				service_user_id, token_ttl_seconds, enabled, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			id, tenantID, in.Name, in.Provider, in.Issuer, in.Audience, rules, userID, in.TokenTTLSeconds, *in.Enabled, nullUUID(actor))
		return conflict(err)
	})
	if err != nil {
		return Policy{}, err
	}
	return s.Get(ctx, tenantID, id)
}

// Update replaces a policy's settings (its name and service account stay).
// Disabling a policy, or changing its role, revokes the tokens it issued.
func (s *Store) Update(ctx context.Context, tenantID, id uuid.UUID, in PolicyInput) (Policy, error) {
	before, err := s.Get(ctx, tenantID, id)
	if err != nil {
		return Policy{}, err
	}
	in.Name = before.Name
	in, err = Normalize(in)
	if err != nil {
		return Policy{}, err
	}
	rules, _ := json.Marshal(in.ClaimRules)
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			UPDATE ci_trust_policies SET provider = $3, issuer = $4, audience = $5, claim_rules = $6,
				token_ttl_seconds = $7, enabled = $8, updated_at = now()
			WHERE tenant_id = $1 AND policy_id = $2`,
			tenantID, id, in.Provider, in.Issuer, in.Audience, rules, in.TokenTTLSeconds, *in.Enabled); err != nil {
			return err
		}
		if in.Role != before.Role {
			rid, err := roleID(ctx, tx, tenantID, in.Role)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM user_roles WHERE tenant_id = $1 AND user_id = $2`, tenantID, before.ServiceUserID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_roles (tenant_id, user_id, role_id) VALUES ($1, $2, $3)`,
				tenantID, before.ServiceUserID, rid); err != nil {
				return err
			}
		}
		if in.Role != before.Role || (before.Enabled && !*in.Enabled) {
			return revokeTokens(ctx, tx, tenantID, before.ServiceUserID)
		}
		return nil
	})
	if err != nil {
		return Policy{}, err
	}
	return s.Get(ctx, tenantID, id)
}

// Delete removes a policy. Its service account is deactivated, not deleted,
// so uploads and builds keep saying who made them; its tokens stop working.
func (s *Store) Delete(ctx context.Context, tenantID, id uuid.UUID) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var userID uuid.UUID
		err := tx.QueryRowContext(ctx, `DELETE FROM ci_trust_policies WHERE tenant_id = $1 AND policy_id = $2 RETURNING service_user_id`,
			tenantID, id).Scan(&userID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET is_active = false, updated_at = now()
			WHERE tenant_id = $1 AND user_id = $2 AND is_service_account`, tenantID, userID); err != nil {
			return err
		}
		return revokeTokens(ctx, tx, tenantID, userID)
	})
}

// revokeTokens ends every session of the account (see middleware.Sessions).
func revokeTokens(ctx context.Context, tx *sql.Tx, tenantID, userID uuid.UUID) error {
	_, err := tx.ExecContext(ctx, `UPDATE users SET session_version = session_version + 1 WHERE tenant_id = $1 AND user_id = $2`,
		tenantID, userID)
	return err
}

func roleID(ctx context.Context, tx *sql.Tx, tenantID uuid.UUID, name string) (uuid.UUID, error) {
	var id uuid.UUID
	err := tx.QueryRowContext(ctx, `SELECT role_id FROM roles WHERE name = $1 AND (tenant_id = $2 OR tenant_id IS NULL)
		ORDER BY tenant_id NULLS LAST LIMIT 1`, name, tenantID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return id, invalid("role %q does not exist in this organisation", name)
	}
	return id, err
}

func conflict(err error) error {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" {
		return ErrConflict
	}
	return err
}

func nullUUID(id uuid.UUID) any {
	if id == uuid.Nil {
		return nil
	}
	return id
}

func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ActiveTenant finds an active tenant by slug or ID. It runs before any
// tenant is known, so outside a tenant scope.
func (s *Store) ActiveTenant(ctx context.Context, slugOrID string) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.DB.QueryRowContext(database.WithSystemScope(ctx), `
		SELECT tenant_id FROM tenants
		WHERE (slug = $1 OR tenant_id::text = $1) AND status = 'active' AND COALESCE(is_active, true)`,
		strings.ToLower(slugOrID)).Scan(&id)
	return id, err
}
