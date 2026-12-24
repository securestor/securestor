package mfa

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Policy says who must use two-step verification for password sign-in.
// Single sign-on users are not affected: their identity provider applies its
// own MFA.
type Policy string

const (
	PolicyOff    Policy = "off"
	PolicyAdmins Policy = "admins"
	PolicyAll    Policy = "all"
)

func (p Policy) rank() int {
	switch p {
	case PolicyAll:
		return 2
	case PolicyAdmins:
		return 1
	}
	return 0
}

// ParsePolicy accepts off, admins or all.
func ParsePolicy(s string) (Policy, error) {
	switch p := Policy(strings.ToLower(strings.TrimSpace(s))); p {
	case PolicyOff, PolicyAdmins, PolicyAll:
		return p, nil
	}
	return "", fmt.Errorf("policy must be off, admins or all, not %q", s)
}

// Stricter returns the stricter of two policies.
func Stricter(a, b Policy) Policy {
	if b.rank() > a.rank() {
		return b
	}
	return a
}

// Applies reports whether the policy covers a user.
func (p Policy) Applies(isAdmin bool) bool {
	return p == PolicyAll || (p == PolicyAdmins && isAdmin)
}

// RecoveryCodes is how many recovery codes a user gets.
const RecoveryCodes = 10

var (
	ErrInvalidCode    = errors.New("invalid verification code")
	ErrNotEnrolled    = errors.New("two-step verification is not set up")
	ErrAlreadyEnabled = errors.New("two-step verification is already on; turn it off first to set up a new device")
	ErrRequired       = errors.New("your organization requires two-step verification; it cannot be turned off")
	ErrBelowFloor     = errors.New("the platform requires at least this level of two-step verification")
)

// User identifies the account being verified.
type User struct {
	ID       uuid.UUID
	TenantID uuid.UUID
	Account  string // shown in the authenticator app, usually the email
	IsAdmin  bool
}

// Service stores enrollment and verifies codes.
type Service struct {
	DB     *sql.DB
	Keys   *Keys
	Issuer string // shown in the authenticator app
	// Floor is the platform minimum (MFA_MINIMUM_POLICY); tenants can only be
	// stricter.
	Floor Policy
	Now   func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Status describes a user's two-step verification.
type Status struct {
	Enabled           bool   `json:"enabled"`
	Required          bool   `json:"required"`
	Policy            Policy `json:"policy"`
	RecoveryCodesLeft int    `json:"recovery_codes_left"`
}

// Enabled reports whether the user has confirmed an authenticator.
func (s *Service) Enabled(ctx context.Context, userID, tenantID uuid.UUID) (bool, error) {
	var on bool
	err := s.DB.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM user_totp_secrets WHERE user_id = $1 AND tenant_id = $2 AND is_verified)`,
		userID, tenantID).Scan(&on)
	return on, err
}

// TenantPolicy returns what the tenant chose ("" if nothing) and the policy in
// force (the stricter of that and the platform floor).
func (s *Service) TenantPolicy(ctx context.Context, tenantID uuid.UUID) (chosen, effective Policy, err error) {
	var v sql.NullString
	err = s.DB.QueryRowContext(ctx, `SELECT mfa_policy FROM tenants WHERE tenant_id = $1`, tenantID).Scan(&v)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	if v.Valid {
		chosen, _ = ParsePolicy(v.String)
	}
	return chosen, Stricter(Stricter(PolicyOff, s.Floor), chosen), nil
}

// SetTenantPolicy records the tenant's choice; it cannot be below the floor.
func (s *Service) SetTenantPolicy(ctx context.Context, tenantID uuid.UUID, p Policy) error {
	if p.rank() < s.Floor.rank() {
		return ErrBelowFloor
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE tenants SET mfa_policy = $1, updated_at = CURRENT_TIMESTAMP WHERE tenant_id = $2`, string(p), tenantID)
	return err
}

// Required reports whether policy requires two-step verification of u.
func (s *Service) Required(ctx context.Context, u User) (bool, error) {
	_, effective, err := s.TenantPolicy(ctx, u.TenantID)
	if err != nil {
		// Fail closed on the platform floor
		return s.Floor.Applies(u.IsAdmin), err
	}
	return effective.Applies(u.IsAdmin), nil
}

// Status returns u's state.
func (s *Service) Status(ctx context.Context, u User) (*Status, error) {
	on, err := s.Enabled(ctx, u.ID, u.TenantID)
	if err != nil {
		return nil, err
	}
	_, effective, err := s.TenantPolicy(ctx, u.TenantID)
	if err != nil {
		return nil, err
	}
	st := &Status{Enabled: on, Required: effective.Applies(u.IsAdmin), Policy: effective}
	if on {
		err = s.DB.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM mfa_recovery_codes WHERE user_id = $1 AND tenant_id = $2 AND NOT is_used`,
			u.ID, u.TenantID).Scan(&st.RecoveryCodesLeft)
	}
	return st, err
}

// StartEnrollment creates a new, unconfirmed secret and returns it with its
// otpauth URI for the QR code.
func (s *Service) StartEnrollment(ctx context.Context, u User) (secret, uri string, err error) {
	on, err := s.Enabled(ctx, u.ID, u.TenantID)
	if err != nil {
		return "", "", err
	}
	if on {
		return "", "", ErrAlreadyEnabled
	}
	if secret, err = NewSecret(); err != nil {
		return "", "", err
	}
	sealed, err := s.Keys.seal(secret, u.ID)
	if err != nil {
		return "", "", err
	}
	_, err = s.DB.ExecContext(ctx, `
		INSERT INTO user_totp_secrets (tenant_id, user_id, secret_encrypted, is_verified, last_used_step)
		VALUES ($1, $2, $3, false, 0)
		ON CONFLICT (tenant_id, user_id) DO UPDATE
		SET secret_encrypted = EXCLUDED.secret_encrypted, is_verified = false, last_used_step = 0,
		    verified_at = NULL, created_at = CURRENT_TIMESTAMP
		WHERE NOT user_totp_secrets.is_verified`, u.TenantID, u.ID, sealed)
	if err != nil {
		return "", "", err
	}
	return secret, KeyURI(s.Issuer, u.Account, secret), nil
}

// ConfirmEnrollment turns two-step verification on once the user proves the
// app works, and returns their recovery codes (shown once).
func (s *Service) ConfirmEnrollment(ctx context.Context, u User, code string) ([]string, error) {
	var sealed string
	var verified bool
	err := s.DB.QueryRowContext(ctx,
		`SELECT secret_encrypted, is_verified FROM user_totp_secrets WHERE user_id = $1 AND tenant_id = $2`,
		u.ID, u.TenantID).Scan(&sealed, &verified)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	if verified {
		return nil, ErrAlreadyEnabled
	}
	secret, err := s.Keys.open(sealed, u.ID)
	if err != nil {
		return nil, err
	}
	step, ok := Validate(secret, code, s.now(), 0)
	if !ok {
		return nil, ErrInvalidCode
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE user_totp_secrets SET is_verified = true, verified_at = CURRENT_TIMESTAMP, last_used_step = $1, last_used_at = CURRENT_TIMESTAMP
		WHERE user_id = $2 AND tenant_id = $3 AND NOT is_verified`, step, u.ID, u.TenantID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrAlreadyEnabled
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_mfa_settings (tenant_id, user_id, is_mfa_enabled) VALUES ($1, $2, true)
		ON CONFLICT (tenant_id, user_id) DO UPDATE SET is_mfa_enabled = true, updated_at = CURRENT_TIMESTAMP`,
		u.TenantID, u.ID); err != nil {
		return nil, err
	}
	codes, err := s.replaceRecoveryCodes(ctx, tx, u)
	if err != nil {
		return nil, err
	}
	return codes, tx.Commit()
}

// Verify checks a TOTP code or a recovery code. A TOTP code works once; a
// recovery code is used up.
func (s *Service) Verify(ctx context.Context, u User, code string) (usedRecovery bool, err error) {
	code = strings.TrimSpace(code)
	if looksLikeRecoveryCode(code) {
		res, err := s.DB.ExecContext(ctx, `
			UPDATE mfa_recovery_codes SET is_used = true, used_at = CURRENT_TIMESTAMP
			WHERE recovery_id = (
				SELECT recovery_id FROM mfa_recovery_codes
				WHERE user_id = $1 AND tenant_id = $2 AND code_hash = $3 AND NOT is_used
				LIMIT 1 FOR UPDATE SKIP LOCKED)`,
			u.ID, u.TenantID, s.Keys.hashRecovery(u.ID, code))
		if err != nil {
			return false, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return false, ErrInvalidCode
		}
		return true, nil
	}

	var sealed string
	var last int64
	err = s.DB.QueryRowContext(ctx,
		`SELECT secret_encrypted, last_used_step FROM user_totp_secrets WHERE user_id = $1 AND tenant_id = $2 AND is_verified`,
		u.ID, u.TenantID).Scan(&sealed, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotEnrolled
	}
	if err != nil {
		return false, err
	}
	secret, err := s.Keys.open(sealed, u.ID)
	if err != nil {
		return false, err
	}
	step, ok := Validate(secret, code, s.now(), last)
	if !ok {
		return false, ErrInvalidCode
	}
	// Record the step only if no other request used it first (replay).
	res, err := s.DB.ExecContext(ctx, `
		UPDATE user_totp_secrets SET last_used_step = $1, last_used_at = CURRENT_TIMESTAMP
		WHERE user_id = $2 AND tenant_id = $3 AND is_verified AND last_used_step < $1`, step, u.ID, u.TenantID)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return false, ErrInvalidCode
	}
	return false, nil
}

// RegenerateRecoveryCodes replaces u's recovery codes.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, u User) ([]string, error) {
	on, err := s.Enabled(ctx, u.ID, u.TenantID)
	if err != nil {
		return nil, err
	}
	if !on {
		return nil, ErrNotEnrolled
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	codes, err := s.replaceRecoveryCodes(ctx, tx, u)
	if err != nil {
		return nil, err
	}
	return codes, tx.Commit()
}

// Disable turns two-step verification off for u. Callers check policy and
// the user's current code first.
func (s *Service) Disable(ctx context.Context, u User) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`DELETE FROM user_totp_secrets WHERE user_id = $1 AND tenant_id = $2`,
		`DELETE FROM mfa_recovery_codes WHERE user_id = $1 AND tenant_id = $2`,
		`UPDATE user_mfa_settings SET is_mfa_enabled = false, updated_at = CURRENT_TIMESTAMP WHERE user_id = $1 AND tenant_id = $2`,
	} {
		if _, err := tx.ExecContext(ctx, q, u.ID, u.TenantID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Service) replaceRecoveryCodes(ctx context.Context, tx *sql.Tx, u User) ([]string, error) {
	if _, err := tx.ExecContext(ctx, `DELETE FROM mfa_recovery_codes WHERE user_id = $1 AND tenant_id = $2`, u.ID, u.TenantID); err != nil {
		return nil, err
	}
	codes := make([]string, 0, RecoveryCodes)
	for len(codes) < RecoveryCodes {
		c, err := recoveryCode()
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO mfa_recovery_codes (tenant_id, user_id, code_hash) VALUES ($1, $2, $3)`,
			u.TenantID, u.ID, s.Keys.hashRecovery(u.ID, c)); err != nil {
			return nil, err
		}
		codes = append(codes, c)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE user_mfa_settings SET backup_codes_generated_at = CURRENT_TIMESTAMP, backup_codes_used_count = 0
		WHERE user_id = $1 AND tenant_id = $2`, u.ID, u.TenantID); err != nil {
		return nil, err
	}
	return codes, nil
}

// looksLikeRecoveryCode tells recovery codes (xxxxx-xxxxx) from TOTP codes
// (six digits).
func looksLikeRecoveryCode(code string) bool {
	return strings.Contains(code, "-") || len(strings.TrimSpace(code)) == 10
}
