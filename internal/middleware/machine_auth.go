package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Machine credentials on /api/v1: short-lived CI tokens (a SecureStor JWT
// for a CI trust policy's service account, minted in exchange for the CI
// system's OIDC identity token) and API keys ("<key_id>:<secret>").

// CIIdentity is the CI run a token was issued to.
type CIIdentity struct {
	PolicyID   uuid.UUID `json:"policy_id"`
	ExchangeID uuid.UUID `json:"exchange_id"`
	Issuer     string    `json:"iss"`
	Subject    string    `json:"sub"`
}

// ContextCIIdentity holds the *CIIdentity of a request made with a CI token.
const ContextCIIdentity = "ci_identity"

// MaxCITokenTTL bounds CI tokens.
const MaxCITokenTTL = time.Hour

// GenerateCIToken signs a short-lived token for a CI service account.
func (a *JWTAuth) GenerateCIToken(userID, tenantID uuid.UUID, username string, ttl time.Duration, ci CIIdentity) (string, time.Time, error) {
	if ttl <= 0 || ttl > MaxCITokenTTL {
		ttl = MaxCITokenTTL
	}
	now := time.Now()
	exp := now.Add(ttl)
	claims := AuthClaims{
		UserID:   userID.String(),
		TenantID: tenantID.String(),
		Username: username,
		CI:       &ci,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        newTokenID(),
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			Issuer:    "securestor",
			Subject:   userID.String(),
		},
	}
	if s := currentSessions(); s != nil {
		version, active, err := s.Version(context.Background(), userID)
		if err != nil {
			return "", time.Time{}, fmt.Errorf("cannot start session: %w", err)
		}
		if !active {
			return "", time.Time{}, errors.New("the CI service account is disabled")
		}
		claims.SessionVersion = version
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(a.jwtSecret)
	return token, exp, err
}

// APIKeyPrincipal is an API key that validated.
type APIKeyPrincipal struct {
	KeyID    string
	UserID   uuid.UUID
	TenantID uuid.UUID
	Username string
	Scopes   []string
}

// APIKeyValidator checks an API key ("<key_id>:<secret>").
type APIKeyValidator func(ctx context.Context, key string) (*APIKeyPrincipal, error)

// looksLikeAPIKey: API keys are "<uuid>:<secret>"; JWTs have no colon.
func looksLikeAPIKey(token string) bool {
	id, secret, ok := strings.Cut(token, ":")
	if !ok || secret == "" || strings.Contains(secret, ":") {
		return false
	}
	_, err := uuid.Parse(id)
	return err == nil
}

// Scope ceilings of an API key on /api/v1 (the role still applies on top).
const (
	ceilingRead  = "read"  // read routes only
	ceilingWrite = "write" // anything a role allows except admin-only routes
	ceilingAdmin = "admin" // no cap
)

// ContextAPIKeyCeiling holds the request's API key ceiling (unset for sessions).
const ContextAPIKeyCeiling = "api_key_ceiling"

// scopeCeiling is what one API key scope allows on /api/v1. "*", "admin",
// "admin:all", "…:admin" and "…:*" are admin. A scope whose last word is "read" only reads,
// also the general scope "read" itself. Anything else writes.
func scopeCeiling(scope string) string {
	s := strings.ToLower(strings.TrimSpace(scope))
	switch {
	case s == "":
		return ""
	case s == "*" || s == "admin" || s == "admin:all" || strings.HasSuffix(s, ":admin") || strings.HasSuffix(s, ".admin") || strings.HasSuffix(s, ":*"):
		return ceilingAdmin
	case s[strings.LastIndexAny(s, ":._-")+1:] == "read":
		return ceilingRead
	}
	return ceilingWrite
}

// ScopeIsAdmin reports whether an API key scope allows administration.
func ScopeIsAdmin(scope string) bool { return scopeCeiling(scope) == ceilingAdmin }

// ScopeOnlyReads reports whether an API key scope allows no changes.
func ScopeOnlyReads(scope string) bool { return scopeCeiling(scope) == ceilingRead }

// apiKeyCeiling is the most any of a key's scopes allows.
func apiKeyCeiling(scopes []string) string {
	rank := map[string]int{ceilingRead: 1, ceilingWrite: 2, ceilingAdmin: 3}
	highest := ""
	for _, s := range scopes {
		if c := scopeCeiling(s); rank[c] > rank[highest] {
			highest = c
		}
	}
	return highest
}

// ceilingAllows reports whether a key with the ceiling may use a route that
// needs level. A key with no recognised scope may do nothing.
func ceilingAllows(ceiling string, level accessLevel) bool {
	switch ceiling {
	case ceilingAdmin:
		return true
	case ceilingWrite:
		return level != levelAdmin
	case ceilingRead:
		return level == levelRead
	}
	return false
}

// HumansOnly refuses API keys and CI tokens: a leaked key must not change how
// its owner signs in, or live on as another key.
func HumansOnly() gin.HandlerFunc {
	return func(c *gin.Context) {
		if IsMachine(c) {
			deny(c, http.StatusForbidden, "Sign in to do this. API keys and CI tokens cannot.")
			return
		}
		c.Next()
	}
}

// IsMachine reports whether the request was made with an API key or CI token.
func IsMachine(c *gin.Context) bool {
	_, key := c.Get(ContextAPIKeyCeiling)
	_, ci := c.Get(ContextCIIdentity)
	return key || ci
}

// SetAPIKeyValidator lets RequireAuth accept API keys as bearer tokens.
func (m *GinJWTAuth) SetAPIKeyValidator(v APIKeyValidator) { m.apiKeys = v }

// authenticateAPIKey handles a bearer API key. It reports false after
// answering the request.
func (m *GinJWTAuth) authenticateAPIKey(c *gin.Context, key string) bool {
	if m.apiKeys == nil {
		c.JSON(401, gin.H{"error": "Invalid token"})
		c.Abort()
		return false
	}
	p, err := m.apiKeys(c.Request.Context(), key)
	if err != nil || p == nil {
		c.JSON(401, gin.H{"error": "Invalid or expired API key"})
		c.Abort()
		return false
	}
	setLogPrincipal(c, p.TenantID.String(), p.UserID.String())
	c.Set("user_id", p.UserID)
	c.Set("tenant_id", p.TenantID)
	c.Set("username", p.Username)
	c.Set("is_admin", false) // AccessGuard sets the live value
	c.Set("api_key_id", p.KeyID)
	c.Set(ContextAPIKeyCeiling, apiKeyCeiling(p.Scopes))
	return true
}

// CIIdentityFrom returns the CI identity of a request made with a CI token.
func CIIdentityFrom(c *gin.Context) (*CIIdentity, bool) {
	v, ok := c.Get(ContextCIIdentity)
	if !ok {
		return nil, false
	}
	ci, ok := v.(*CIIdentity)
	return ci, ok && ci != nil
}
