package service

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// PasswordResetService runs self-service password reset by email.
//
//   - Requesting a reset never reveals whether an account exists: the answer
//     is the same, and the email is sent in the background.
//   - Tokens are 256-bit random, stored only as SHA-256, valid for
//     PasswordResetTTL, single use; a new request replaces older tokens.
//   - Requests are limited per account and per client address.
//   - A completed reset signs the user out everywhere and notifies them.
//   - Accounts without a local password (SSO-only) are not reset here.
type PasswordResetService struct {
	db       *sql.DB
	email    *EmailService
	users    *UserManagementService
	notifier *Notifier
	now      func() time.Time
	// passwordsOff reports tenants that enforce single sign-on; nil: none do
	passwordsOff func(ctx context.Context, tenantID uuid.UUID) (bool, error)

	mu       sync.Mutex
	perIP    map[string][]time.Time
	sendWait sync.WaitGroup
}

// PasswordResetTTL is how long a reset link works.
const PasswordResetTTL = 30 * time.Minute

const (
	resetPerAccountPerHour = 3
	resetPerIPPerHour      = 10
)

// ErrResetInvalid means the token is unknown, used or expired.
var ErrResetInvalid = errors.New("this reset link is invalid or has expired")

// NewPasswordResetService creates the service.
func NewPasswordResetService(db *sql.DB, email *EmailService, users *UserManagementService, notifier *Notifier) *PasswordResetService {
	return &PasswordResetService{db: db, email: email, users: users, notifier: notifier,
		now: time.Now, perIP: map[string][]time.Time{}}
}

// SetPasswordsOff stops resets in tenants that enforce single sign-on, except
// for platform administrators, who keep their passwords.
func (s *PasswordResetService) SetPasswordsOff(f func(ctx context.Context, tenantID uuid.UUID) (bool, error)) {
	s.passwordsOff = f
}

func (s *PasswordResetService) off(ctx context.Context, tenantID uuid.UUID, platformAdmin bool) (bool, error) {
	if s.passwordsOff == nil || platformAdmin {
		return false, nil
	}
	return s.passwordsOff(ctx, tenantID)
}

// allowIP applies the per-address limit.
func (s *PasswordResetService) allowIP(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := s.now().Add(-time.Hour)
	recent := s.perIP[ip][:0]
	for _, t := range s.perIP[ip] {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	if len(recent) >= resetPerIPPerHour {
		s.perIP[ip] = recent
		return false
	}
	s.perIP[ip] = append(recent, s.now())
	if len(s.perIP) > 100000 {
		s.perIP = map[string][]time.Time{}
	}
	return true
}

type resetTarget struct {
	userID        uuid.UUID
	tenantID      uuid.UUID
	email         string
	firstName     string
	platformAdmin bool
}

// Request starts a reset for the accounts matching identifier (username or
// email). It returns quickly and the same way whether or not one exists;
// only a rate limit is reported (as an error).
func (s *PasswordResetService) Request(ctx context.Context, identifier, ip string) error {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" || len(identifier) > 320 {
		return nil
	}
	if !s.allowIP(ip) {
		return errors.New("too many reset requests from this address; try again later")
	}
	// Detached: a client disconnecting must not stop the email, and the
	// response time must not depend on whether the account exists.
	s.sendWait.Add(1)
	go func() {
		defer s.sendWait.Done()
		bg, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := s.request(bg, identifier, ip); err != nil {
			slog.ErrorContext(ctx, "password reset request failed", "component", "password-reset", "error", err)
		}
	}()
	return nil
}

func (s *PasswordResetService) request(ctx context.Context, identifier, ip string) error {
	// Accounts of any tenant may match: look them up with row-level
	// security lifted for this read only (the requester has no tenant yet).
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.bypass_rls', 'on', true)`); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT user_id, tenant_id, email, COALESCE(first_name, username), is_super_admin
		FROM users
		WHERE (username = $1 OR lower(email) = lower($1)) AND is_active = true
		  AND COALESCE(password_hash, '') <> ''`, identifier)
	if err != nil {
		return err
	}
	var targets []resetTarget
	for rows.Next() {
		var t resetTarget
		if err := rows.Scan(&t.userID, &t.tenantID, &t.email, &t.firstName, &t.platformAdmin); err != nil {
			rows.Close()
			return err
		}
		targets = append(targets, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	_ = tx.Rollback()

	for _, t := range targets {
		if off, err := s.off(ctx, t.tenantID, t.platformAdmin); err != nil {
			return err
		} else if off {
			slog.InfoContext(ctx, "no password reset: single sign-on is enforced", "component", "password-reset", "user_id", t.userID)
			continue
		}
		token, err := s.issue(ctx, t, ip)
		if err != nil {
			return err
		}
		if token == "" {
			continue
		}
		// The tenant's own mail server belongs to its administrators, who must
		// not receive a platform administrator's link
		mailTenant := t.tenantID
		if t.platformAdmin {
			mailTenant = uuid.Nil
		}
		if err := s.email.SendPasswordResetWithTenant(mailTenant, t.email, t.firstName, token); err != nil {
			slog.ErrorContext(ctx, "password reset email not sent", "component", "password-reset", "user_id", t.userID, "tenant_id", t.tenantID, "error", err)
		}
	}
	return nil
}

// issue creates a reset token for t inside the tenant's scope; "" when the
// account's hourly limit is reached.
func (s *PasswordResetService) issue(ctx context.Context, t resetTarget, ip string) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.tenant_id', $1, true)`, t.tenantID.String()); err != nil {
		return "", err
	}
	var recent int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM password_reset_tokens
		WHERE user_id = $1 AND created_at > NOW() - INTERVAL '1 hour'`, t.userID).Scan(&recent); err != nil {
		return "", err
	}
	if recent >= resetPerAccountPerHour {
		slog.WarnContext(ctx, "password reset limit reached, not sending", "component", "password-reset", "user_id", t.userID)
		return "", nil
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	// A new link replaces any earlier one
	if _, err := tx.ExecContext(ctx, `UPDATE password_reset_tokens SET used_at = NOW()
		WHERE user_id = $1 AND used_at IS NULL`, t.userID); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO password_reset_tokens
		(token_hash, user_id, tenant_id, expires_at, requested_ip) VALUES ($1, $2, $3, $4, $5)`,
		HashInviteToken(token), t.userID, t.tenantID, s.now().Add(PasswordResetTTL), truncateRunes(ip, 64)); err != nil {
		return "", err
	}
	return token, tx.Commit()
}

// Valid reports whether a token is still usable (for the reset page).
func (s *PasswordResetService) Valid(ctx context.Context, token string) bool {
	_, err := s.TenantOf(ctx, token)
	return err == nil
}

// TenantOf returns the tenant of a usable token's user, so the new password
// can be checked against that tenant's password policy before it is set. A link
// from before the tenant enforced single sign-on is no longer usable.
func (s *PasswordResetService) TenantOf(ctx context.Context, token string) (uuid.UUID, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return uuid.Nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.bypass_rls', 'on', true)`); err != nil {
		return uuid.Nil, err
	}
	var tenantID uuid.UUID
	var platformAdmin bool
	err = tx.QueryRowContext(ctx, `SELECT u.tenant_id, COALESCE(u.is_super_admin, false) FROM password_reset_tokens t JOIN users u ON u.user_id = t.user_id
		WHERE t.token_hash = $1 AND t.used_at IS NULL AND t.expires_at > NOW()`, HashInviteToken(token)).Scan(&tenantID, &platformAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, ErrResetInvalid
	}
	if err != nil {
		return uuid.Nil, err
	}
	_ = tx.Rollback()
	if off, err := s.off(ctx, tenantID, platformAdmin); err != nil {
		return uuid.Nil, err
	} else if off {
		return uuid.Nil, ErrResetInvalid
	}
	return tenantID, nil
}

// Complete sets the new password (already validated and hashed) for the
// token's user, consumes the token and signs the user out everywhere.
func (s *PasswordResetService) Complete(ctx context.Context, token, passwordHash, ip string) (uuid.UUID, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return uuid.Nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.bypass_rls', 'on', true)`); err != nil {
		return uuid.Nil, err
	}
	var userID uuid.UUID
	err = tx.QueryRowContext(ctx, `
		UPDATE password_reset_tokens SET used_at = NOW(), used_ip = $2
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > NOW()
		RETURNING user_id`, HashInviteToken(token), truncateRunes(ip, 64)).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, ErrResetInvalid
	}
	if err != nil {
		return uuid.Nil, err
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE users SET password_hash = $2, force_password_change = false,
		       session_version = COALESCE(session_version, 0) + 1, updated_at = NOW()
		WHERE user_id = $1 AND is_active = true`, userID, passwordHash)
	if err != nil {
		return uuid.Nil, fmt.Errorf("update password: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return uuid.Nil, ErrResetInvalid
	}
	if _, err := tx.ExecContext(ctx, `UPDATE password_reset_tokens SET used_at = NOW()
		WHERE user_id = $1 AND used_at IS NULL`, userID); err != nil {
		return uuid.Nil, err
	}
	if err := tx.Commit(); err != nil {
		return uuid.Nil, err
	}
	s.notifier.PasswordChanged(ctx, userID, ip)
	return userID, nil
}

// Purge removes old tokens.
func (s *PasswordResetService) Purge(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM password_reset_tokens WHERE expires_at < NOW() - INTERVAL '7 days'`)
	return err
}
