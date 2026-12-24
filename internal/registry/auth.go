// Package registry serves native package-manager protocols (Docker Registry
// HTTP API v2, the npm registry API and the PyPI simple/upload APIs) on top of
// SecureStor repositories, storage, scanning and download policy.
//
// Clients authenticate with a SecureStor API key ("<key_id>:<secret>") or a
// SecureStor session token, sent as HTTP Basic or Bearer credentials:
//
//	docker login <host> -u <anything> -p <key_id>:<secret>
//	npm config set //<host>/npm/<repo>/:_authToken <key_id>:<secret>
//	twine upload --repository-url https://<host>/pypi/<repo>/ -u __token__ -p <key_id>:<secret>
//
// Username/password Basic credentials are accepted too and go through the
// account lockout used by the web login.
package registry

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

// Principal is an authenticated registry client.
type Principal struct {
	UserID   uuid.UUID
	TenantID uuid.UUID
	Username string
	IsAdmin  bool
	// Scopes is nil for user sessions and the API key's scopes for key-based access.
	Scopes []string
	APIKey bool
	// RoleMayWrite is true when the user's current role allows pushing
	// (developer, artifact_admin, security_admin, admin). It is resolved from
	// the database at login; read-only roles (viewer, auditor) cannot push
	// with any credential, and an API key cannot do more than its owner.
	RoleMayWrite bool
	// SuperAdmin marks platform operators, whom tenant network policy does not bind.
	SuperAdmin bool
}

// CanRead reports whether the principal may pull.
func (p *Principal) CanRead() bool {
	return !p.APIKey || hasScope(p.Scopes, "read") || hasScope(p.Scopes, "write")
}

// CanWrite reports whether the principal may push or publish: the role must
// allow it, and for an API key the key's scopes too.
func (p *Principal) CanWrite() bool {
	if !p.RoleMayWrite {
		return false
	}
	return !p.APIKey || hasScope(p.Scopes, "write")
}

// artifactScopeGrants says what each API key scope allows on artifacts. It
// follows the scope catalog the server offers when a key is created
// (internal/bootstrap/seed.go): the generic scopes, the admin scopes and both
// spellings of the artifact scopes (artifacts:* and the older artifact:*).
// Repository, scan and user scopes grant nothing here.
var artifactScopeGrants = map[string][]string{
	"*":                {"read", "write"},
	"admin":            {"read", "write"},
	"admin:all":        {"read", "write"},
	"read":             {"read"},
	"write":            {"read", "write"},
	"artifacts:read":   {"read"},
	"artifacts:write":  {"read", "write"},
	"artifacts:delete": {"read", "write"},
	"artifacts:admin":  {"read", "write"},
	"artifact:read":    {"read"},
	"artifact:write":   {"read", "write"}, // a push reads too (docker HEADs blobs)
}

// hasScope reports whether any scope grants the action ("read" or "write").
// "artifacts.read"-style spellings are accepted too.
func hasScope(scopes []string, action string) bool {
	for _, s := range scopes {
		s = strings.ToLower(strings.TrimSpace(s))
		if strings.HasPrefix(s, "artifacts.") || strings.HasPrefix(s, "artifact.") {
			s = strings.Replace(s, ".", ":", 1)
		}
		for _, a := range artifactScopeGrants[s] {
			if a == action {
				return true
			}
		}
	}
	return false
}

// ErrNoCredentials means the request carried no credentials.
var ErrNoCredentials = errors.New("authentication required")

// ErrBadCredentials means the credentials were rejected.
var ErrBadCredentials = errors.New("invalid credentials")

// Authenticator resolves request credentials to a principal.
type Authenticator interface {
	Authenticate(r *http.Request) (*Principal, error)
}

// CredentialChecks are the primitives an Authenticator uses. Any may be nil.
type CredentialChecks struct {
	// Token validates a SecureStor session JWT.
	Token func(token string) (*Principal, error)
	// APIKey validates an API key of the form "<key_id>:<secret>".
	APIKey func(ctx context.Context, key string) (*Principal, error)
	// Password validates a username and password (with lockout).
	Password func(ctx context.Context, username, password string) (*Principal, error)
	// Admit, when set, has the last word on an authenticated principal, for
	// checks that depend on the request (such as the tenant's allowed networks).
	Admit func(r *http.Request, p *Principal) error
}

// Authenticate implements Authenticator.
func (c CredentialChecks) Authenticate(r *http.Request) (*Principal, error) {
	p, err := c.authenticate(r)
	if err != nil || p == nil || c.Admit == nil {
		return p, err
	}
	if err := c.Admit(r, p); err != nil {
		return nil, err
	}
	return p, nil
}

func (c CredentialChecks) authenticate(r *http.Request) (*Principal, error) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if header == "" {
		return nil, ErrNoCredentials
	}
	scheme, value, _ := strings.Cut(header, " ")
	value = strings.TrimSpace(value)
	ctx := r.Context()

	switch strings.ToLower(scheme) {
	case "bearer":
		return c.secret(ctx, value)
	case "basic":
		raw, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			return nil, ErrBadCredentials
		}
		user, pass, ok := strings.Cut(string(raw), ":")
		if !ok || pass == "" {
			return nil, ErrBadCredentials
		}
		// Password field holds a key ("<key_id>:<secret>") or a session token
		if strings.Contains(pass, ":") || strings.Count(pass, ".") == 2 {
			if p, err := c.secret(ctx, pass); err == nil {
				return p, nil
			}
		}
		// Username is the key id and password the secret
		if c.APIKey != nil && looksLikeKeyID(user) {
			if p, err := c.APIKey(ctx, user+":"+pass); err == nil {
				return p, nil
			}
		}
		if c.Password != nil && user != "" && user != "__token__" {
			if p, err := c.Password(ctx, user, pass); err == nil {
				return p, nil
			}
		}
		return nil, ErrBadCredentials
	default:
		return nil, ErrBadCredentials
	}
}

// secret validates a bearer value: a JWT or an API key.
func (c CredentialChecks) secret(ctx context.Context, value string) (*Principal, error) {
	if strings.Count(value, ".") == 2 && c.Token != nil {
		if p, err := c.Token(value); err == nil {
			return p, nil
		}
	}
	if strings.Contains(value, ":") && c.APIKey != nil {
		if p, err := c.APIKey(ctx, value); err == nil {
			return p, nil
		}
	}
	return nil, ErrBadCredentials
}

func looksLikeKeyID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}
