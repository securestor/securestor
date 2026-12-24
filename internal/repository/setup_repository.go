package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// SetupRepository answers the onboarding checklist's questions about the
// caller's account and tenant.
type SetupRepository struct {
	db *sql.DB
}

func NewSetupRepository(db *sql.DB) *SetupRepository {
	return &SetupRepository{db: db}
}

// SetupPasswordState is what the checklist needs to decide whether an
// account still uses the password it was issued.
type SetupPasswordState struct {
	PasswordHash        sql.NullString
	ForcePasswordChange bool
}

// PasswordStateByUserID loads the password state of the caller's own account
// (the ID comes from the verified token).
func (r *SetupRepository) PasswordStateByUserID(ctx context.Context, userID uuid.UUID) (SetupPasswordState, error) {
	return r.passwordState(ctx,
		`SELECT password_hash, force_password_change FROM users WHERE user_id = $1`, userID)
}

// PasswordStateByUsername loads it by username within the caller's tenant;
// usernames are only unique per tenant.
func (r *SetupRepository) PasswordStateByUsername(ctx context.Context, tenantID uuid.UUID, username string) (SetupPasswordState, error) {
	return r.passwordState(ctx,
		`SELECT password_hash, force_password_change FROM users WHERE username = $1 AND tenant_id = $2`,
		username, tenantID)
}

func (r *SetupRepository) passwordState(ctx context.Context, query string, args ...interface{}) (SetupPasswordState, error) {
	var s SetupPasswordState
	var force sql.NullBool
	err := r.db.QueryRowContext(ctx, query, args...).Scan(&s.PasswordHash, &force)
	if errors.Is(err, sql.ErrNoRows) {
		return s, ErrNotFound
	}
	if err != nil {
		return s, fmt.Errorf("load password state: %w", err)
	}
	s.ForcePasswordChange = force.Valid && force.Bool
	return s, nil
}

// CountRepositories counts the tenant's repositories.
func (r *SetupRepository) CountRepositories(ctx context.Context, tenantID uuid.UUID) (int, error) {
	var n int
	if err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM repositories WHERE tenant_id = $1`, tenantID).Scan(&n); err != nil {
		return 0, fmt.Errorf("count repositories: %w", err)
	}
	return n, nil
}
