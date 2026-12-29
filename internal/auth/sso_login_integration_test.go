package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
)

// fakeIdP is a minimal OpenID Connect provider that checks PKCE and signs ID tokens.
type fakeIdP struct {
	*httptest.Server
	issuer      string
	discoveries atomic.Int32
	challenge   string
	nonce       string // nonce put into the next ID token
	email       string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &fakeIdP{issuer: "http://idp.test"}
	answer := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	idp.Server = httptest.NewServer(mux)
	t.Cleanup(idp.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		idp.discoveries.Add(1)
		answer(w, map[string]any{
			"issuer": idp.issuer, "authorization_endpoint": idp.issuer + "/auth",
			"token_endpoint": idp.URL + "/token", "jwks_uri": idp.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		b64 := base64.RawURLEncoding.EncodeToString
		answer(w, map[string]any{"keys": []any{map[string]string{
			"kty": "RSA", "kid": "k", "alg": "RS256", "use": "sig",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != idp.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": idp.issuer, "aud": "securestor", "sub": "sub-1", "nonce": idp.nonce,
			"email": idp.email, "email_verified": true, "name": "Sam Sso",
			"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		})
		token.Header["kid"] = "k"
		signed, err := token.SignedString(key)
		if err != nil {
			t.Error(err)
		}
		answer(w, map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": signed})
	})
	return idp
}

// A complete OIDC login: provisioning, last sign-in time, the SSO log and the
// discovery cache. The log and the cache once failed on every write.
func TestOIDCLogin(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	if u, err := url.Parse(dsn); err != nil || !strings.HasPrefix(strings.TrimPrefix(u.Path, "/"), "securestor_test") {
		t.Fatal("TEST_DATABASE_URL must name a securestor_test* database")
	}
	db, err := database.NewPostgresDB(dsn) // as the server does: the database may be in another time zone
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := database.RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	idp := newFakeIdP(t)
	t.Setenv(OIDCInternalURLMapEnv, idp.issuer+"="+idp.URL)

	ctx, tag := context.Background(), uuid.NewString()[:8]
	idp.email = "sam-" + tag + "@corp.example"
	var tenant, provider uuid.UUID
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, "sso-"+tag).Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO roles (tenant_id, name, display_name, is_system_role)
		VALUES ($1, 'viewer', 'Viewer', true)`, tenant); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`INSERT INTO sso_providers (tenant_id, provider_name, provider_type, provider_slug, oidc_issuer_url,
			oidc_client_id, enabled, auto_provision_users, default_role)
		VALUES ($1, 'idp', 'oidc', 'idp', $2, 'securestor', true, true, 'viewer') RETURNING provider_id`,
		tenant, idp.issuer).Scan(&provider); err != nil {
		t.Fatal(err)
	}

	s := NewSSOService(db)
	login := func(badNonce bool) (*models.User, error) {
		t.Helper()
		start, err := s.InitiateSSO(ctx, tenant, provider, "/", "192.0.2.7", "test-browser")
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(start.AuthURL)
		if err != nil {
			t.Fatal(err)
		}
		idp.challenge, idp.nonce = u.Query().Get("code_challenge"), u.Query().Get("nonce")
		if badNonce {
			idp.nonce = "replayed"
		}
		result, user, err := s.HandleSSOCallback(ctx, start.State, "code", uuid.Nil)
		if err == nil && result.SessionLimit != 8*time.Hour {
			t.Errorf("session limit %v, want the provider's 480 minutes", result.SessionLimit)
		}
		return user, err
	}

	user, err := login(false)
	if err != nil {
		t.Fatal(err)
	}
	lastSignIn := func() (at sql.NullTime) {
		if err := db.QueryRow(`SELECT last_login_at FROM users WHERE user_id = $1`, user.ID).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	first := lastSignIn()
	again, err := login(false)
	if err != nil || again.ID != user.ID {
		t.Fatalf("second login: user %v, err %v", again, err)
	}
	if second := lastSignIn(); !first.Valid || !second.Time.After(first.Time) {
		t.Errorf("last sign-in %v, then %v", first, second)
	}
	if _, err := login(true); err == nil {
		t.Fatal("an ID token for another login was accepted")
	}

	var ok, failed, complete int
	if err := db.QueryRow(`SELECT COUNT(*) FILTER (WHERE auth_status = 'success' AND user_id = $2),
			COUNT(*) FILTER (WHERE auth_status = 'failed'),
			COUNT(*) FILTER (WHERE provider_id = $3 AND host(ip_address) = '192.0.2.7' AND user_agent = 'test-browser')
		FROM sso_authentication_logs WHERE tenant_id = $1`, tenant, user.ID, provider).Scan(&ok, &failed, &complete); err != nil {
		t.Fatal(err)
	}
	if ok != 2 || failed != 1 || complete != 3 {
		t.Errorf("SSO log: %d successes, %d failures, %d complete entries", ok, failed, complete)
	}

	// Discovered endpoints are cached until the issuer URL changes
	cfg := &models.SSOProviderConfig{ProviderID: provider, OIDCIssuerURL: idp.issuer}
	before := idp.discoveries.Load()
	if err := NewSSOOIDCHandler(s).discoverOIDCEndpoints(cfg); err != nil || cfg.OIDCTokenEndpoint != idp.URL+"/token" {
		t.Fatalf("cached endpoints: %q %v", cfg.OIDCTokenEndpoint, err)
	}
	if idp.discoveries.Load() != before {
		t.Error("discovery ran although its result was cached")
	}
	moved := &models.SSOProviderConfig{ProviderID: provider, OIDCIssuerURL: idp.issuer + "/moved"}
	if err := NewSSOOIDCHandler(s).discoverOIDCEndpoints(moved); err == nil {
		t.Error("endpoints of the previous issuer were used")
	}
}

// Settings as the screen saved them until December 2026 (USER, TENANT_ADMIN)
// sign people in, unknown roles are refused when saving, and who decides a
// role after the first sign-in depends on whether groups are mapped.
func TestSSORolesIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	if u, err := url.Parse(dsn); err != nil || !strings.HasPrefix(strings.TrimPrefix(u.Path, "/"), "securestor_test") {
		t.Fatal("TEST_DATABASE_URL must name a securestor_test* database")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := database.RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	ctx, tag := context.Background(), uuid.NewString()[:8]
	var tenant uuid.UUID
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, "ssorole-"+tag).Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	for _, role := range []string{"admin", "developer", "viewer", "Firmware"} {
		if _, err := db.Exec(`INSERT INTO roles (tenant_id, name, display_name) VALUES ($1, $2, $2)`, tenant, role); err != nil {
			t.Fatal(err)
		}
	}
	s := NewSSOService(db)
	config := func(role string, mapping map[string]string) *models.SSOProviderConfig {
		return &models.SSOProviderConfig{ProviderName: "idp", ProviderType: "oidc", OIDCIssuerURL: "https://i.test", OIDCClientID: "c",
			AutoProvisionUsers: true, DefaultRole: role, RoleMapping: mapping}
	}

	// Saving
	for given, want := range map[string]string{"USER": "viewer", "": "viewer", "TENANT_ADMIN": "admin", "DEVELOPER": "developer", "Firmware": "Firmware", "firmware": "Firmware"} {
		p, err := s.CreateSSOProvider(ctx, tenant, config(given, map[string]string{"g": "VIEWER"}), uuid.Nil)
		if err != nil || p.DefaultRole != want || p.RoleMapping["g"] != "viewer" {
			t.Errorf("role %q: %+v %v", given, p, err)
		}
	}
	var unknown *UnknownRoleError
	if _, err := s.CreateSSOProvider(ctx, tenant, config("nope", nil), uuid.Nil); !errors.As(err, &unknown) {
		t.Errorf("unknown default role: %v", err)
	}
	for _, role := range []string{"nope", ""} {
		if _, err := s.CreateSSOProvider(ctx, tenant, config("viewer", map[string]string{"g": role}), uuid.Nil); !errors.As(err, &unknown) {
			t.Errorf("mapping to %q: %v", role, err)
		}
	}

	// Signing in with settings stored by the old screen
	signIn := func(p *models.SSOProviderConfig, subject string, groups ...string) (uuid.UUID, string) {
		t.Helper()
		user, err := s.provisionUser(ctx, tenant, p, &models.SSOAuthenticationResult{Subject: subject, Email: subject + tag + "@corp.example", Groups: groups})
		if err != nil {
			t.Fatalf("%s: %v", subject, err)
		}
		var roles string
		if err := db.QueryRow(`SELECT COALESCE(string_agg(r.name, ',' ORDER BY r.name), '') FROM user_roles ur JOIN roles r USING (role_id) WHERE ur.user_id = $1`, user.ID).Scan(&roles); err != nil {
			t.Fatal(err)
		}
		return user.ID, roles
	}
	stored := func(role string, mapping map[string]string) *models.SSOProviderConfig {
		p, err := s.CreateSSOProvider(ctx, tenant, config("viewer", nil), uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
		p.TenantID, p.DefaultRole, p.RoleMapping = tenant, role, mapping
		return p
	}
	plain := stored("USER", nil)
	id, role := signIn(plain, "ann")
	if role != "viewer" {
		t.Fatalf("new user: %q", role)
	}
	if _, err := db.Exec(`UPDATE user_roles SET role_id = (SELECT role_id FROM roles WHERE tenant_id = $1 AND name = 'developer') WHERE user_id = $2`, tenant, id); err != nil {
		t.Fatal(err)
	}
	if _, role := signIn(plain, "ann"); role != "developer" {
		t.Errorf("a role given in SecureStor was reset to %q", role)
	}
	mapped := stored("USER", map[string]string{"admins": "TENANT_ADMIN"})
	if _, role := signIn(mapped, "bob", "admins"); role != "admin" {
		t.Errorf("mapped group: %q", role)
	}
	if _, role := signIn(mapped, "bob"); role != "viewer" {
		t.Errorf("after leaving the group: %q", role)
	}
	if _, role := signIn(stored("deleted-role", nil), "cid"); role != "viewer" {
		t.Errorf("role that is gone: %q", role)
	}
}
