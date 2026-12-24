package middleware

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Sessions makes signed tokens revocable. Every token carries a unique ID
// (jti) and the user's session version (sv):
//
//   - logout revokes the token's jti until the token would have expired;
//   - "sign out everywhere", a password change, deactivation or an admin's
//     "revoke sessions" bump the user's session version, which invalidates
//     every token issued before.
//
// Checks are cached for a few seconds, so revocation takes effect within
// sessionCacheTTL on every instance, without a database round trip per request.
type Sessions struct {
	db *sql.DB
	// lookups, replaceable in tests
	loadVersion func(ctx context.Context, userID uuid.UUID) (version int64, active bool, err error)
	loadRevoked func(ctx context.Context, jti string) (bool, error)

	mu       sync.Mutex
	versions map[uuid.UUID]cachedVersion
	revoked  map[string]cachedRevocation
}

type cachedVersion struct {
	version int64
	active  bool
	at      time.Time
}

type cachedRevocation struct {
	revoked bool
	at      time.Time
}

const sessionCacheTTL = 5 * time.Second

// ErrSessionRevoked is returned for a token that was logged out or superseded.
var ErrSessionRevoked = errors.New("session has been signed out")

var (
	sessionsMu     sync.RWMutex
	activeSessions *Sessions
)

// SetSessions installs the session store used by every JWT check.
func SetSessions(s *Sessions) {
	sessionsMu.Lock()
	activeSessions = s
	sessionsMu.Unlock()
}

// CurrentSessions returns the installed session store, or nil.
func CurrentSessions() *Sessions { return currentSessions() }

func currentSessions() *Sessions {
	sessionsMu.RLock()
	defer sessionsMu.RUnlock()
	return activeSessions
}

// NewSessions builds a database-backed session store.
func NewSessions(db *sql.DB) *Sessions {
	s := &Sessions{db: db, versions: map[uuid.UUID]cachedVersion{}, revoked: map[string]cachedRevocation{}}
	s.loadVersion = func(ctx context.Context, userID uuid.UUID) (int64, bool, error) {
		var version int64
		var active bool
		err := db.QueryRowContext(ctx,
			`SELECT COALESCE(session_version, 0), COALESCE(is_active, false) FROM users WHERE user_id = $1`, userID).Scan(&version, &active)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, false, nil
		}
		return version, active, err
	}
	s.loadRevoked = func(ctx context.Context, jti string) (bool, error) {
		var revoked bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM revoked_tokens WHERE jti = $1)`, jti).Scan(&revoked)
		return revoked, err
	}
	return s
}

// Version returns the user's current session version (0 when unknown).
func (s *Sessions) Version(ctx context.Context, userID uuid.UUID) (int64, bool, error) {
	s.mu.Lock()
	c, ok := s.versions[userID]
	s.mu.Unlock()
	if ok && time.Since(c.at) < sessionCacheTTL {
		return c.version, c.active, nil
	}
	version, active, err := s.loadVersion(ctx, userID)
	if err != nil {
		return 0, false, err
	}
	s.mu.Lock()
	if len(s.versions) > 50000 {
		s.versions = map[uuid.UUID]cachedVersion{}
	}
	s.versions[userID] = cachedVersion{version: version, active: active, at: time.Now()}
	s.mu.Unlock()
	return version, active, nil
}

// Check rejects tokens that were logged out, superseded or belong to an
// inactive user. Tokens issued before session tracking (no jti) are refused.
func (s *Sessions) Check(ctx context.Context, claims *AuthClaims) error {
	if claims.ID == "" {
		return ErrSessionRevoked
	}
	userID, err := uuid.Parse(claims.UserID)
	if err != nil {
		return ErrSessionRevoked
	}
	version, active, err := s.Version(ctx, userID)
	if err != nil {
		return err
	}
	if !active || claims.SessionVersion != version {
		return ErrSessionRevoked
	}
	revoked, err := s.isRevoked(ctx, claims.ID)
	if err != nil {
		return err
	}
	if revoked {
		return ErrSessionRevoked
	}
	return nil
}

func (s *Sessions) isRevoked(ctx context.Context, jti string) (bool, error) {
	s.mu.Lock()
	c, ok := s.revoked[jti]
	s.mu.Unlock()
	if ok && (c.revoked || time.Since(c.at) < sessionCacheTTL) {
		return c.revoked, nil
	}
	revoked, err := s.loadRevoked(ctx, jti)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	if len(s.revoked) > 100000 {
		s.revoked = map[string]cachedRevocation{}
	}
	s.revoked[jti] = cachedRevocation{revoked: revoked, at: time.Now()}
	s.mu.Unlock()
	return revoked, nil
}

// Revoke signs out one token until its expiry.
func (s *Sessions) Revoke(ctx context.Context, claims *AuthClaims, reason string) error {
	if claims.ID == "" {
		return nil
	}
	expires := time.Now().Add(24 * time.Hour)
	if claims.ExpiresAt != nil {
		expires = claims.ExpiresAt.Time
	}
	userID, _ := uuid.Parse(claims.UserID)
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO revoked_tokens (jti, user_id, expires_at, reason)
		VALUES ($1, $2, $3, $4) ON CONFLICT (jti) DO NOTHING`, claims.ID, userID, expires, reason); err != nil {
		return err
	}
	s.mu.Lock()
	s.revoked[claims.ID] = cachedRevocation{revoked: true, at: time.Now()}
	s.mu.Unlock()
	return nil
}

// RevokeAll signs the user out everywhere by bumping the session version.
func (s *Sessions) RevokeAll(ctx context.Context, userID uuid.UUID) error {
	return RevokeAllSessions(ctx, s.db, userID, s)
}

// RevokeAllSessions bumps a user's session version. Pass the store (or nil)
// so this instance forgets its cached version at once; other instances
// follow within sessionCacheTTL.
func RevokeAllSessions(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...interface{}) (sql.Result, error)
}, userID uuid.UUID, s *Sessions) error {
	if _, err := db.ExecContext(ctx,
		`UPDATE users SET session_version = COALESCE(session_version, 0) + 1, updated_at = NOW() WHERE user_id = $1`, userID); err != nil {
		return err
	}
	if s == nil {
		s = currentSessions()
	}
	if s != nil {
		s.mu.Lock()
		delete(s.versions, userID)
		s.mu.Unlock()
	}
	return nil
}

// Forget drops this instance's cached session version of a user, after the
// version was changed elsewhere (other instances follow within the TTL).
func (s *Sessions) Forget(userID uuid.UUID) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.versions, userID)
	s.mu.Unlock()
}

// PurgeExpired removes revocations of tokens that have expired anyway.
func (s *Sessions) PurgeExpired(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM revoked_tokens WHERE expires_at < NOW()`)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	s.revoked = map[string]cachedRevocation{}
	s.mu.Unlock()
	return res.RowsAffected()
}

// newTokenID returns a random token ID.
func newTokenID() string { return uuid.NewString() }
