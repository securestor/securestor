package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/auth"
	"github.com/securestor/securestor/internal/bootstrap"
	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/mfa"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/promotion"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
)

// "Enforce SSO" turns passwords off everywhere they are accepted: on the web,
// in the registries and for resets. API keys and platform administrators stay.
func TestEnforcedSSOTurnsPasswordsOff(t *testing.T) {
	t.Setenv("JWT_SECRET", "a-secret-of-this-test-that-is-long-enough")
	f := newRemovalFixture(t)
	repo := f.repo()
	var repoName, name, slug string
	f.scan(&repoName, `UPDATE repositories SET type = 'npm' WHERE repository_id = $1 RETURNING name`, repo)
	const password = "Correct-Horse-7-Battery"
	passwords := service.NewPasswordService()
	hash, err := passwords.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	f.scan(&name, `UPDATE users SET password_hash = $2 WHERE user_id = $1 RETURNING username`, f.user, hash)
	f.scan(&slug, `SELECT slug FROM tenants WHERE tenant_id = $1`, f.tenant)

	users := service.NewUserManagementService(f.db, nil)
	keys, tenants := service.NewAPIKeyManagementService(f.db), service.NewTenantManagementService(f.db)
	key, err := keys.CreateAPIKey(f.ctx, f.user, f.tenant, "ci", "", []string{"artifacts:read"}, nil, 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	sso, jwt, lockout := auth.NewSSOService(f.db), middleware.NewJWTAuth(), auth.NewLockoutService(nil)
	root, _, err := mfa.RootKey("", "a-secret-of-this-test-that-is-long-enough")
	if err != nil {
		t.Fatal(err)
	}
	mfaKeys, err := mfa.NewKeys(root)
	if err != nil {
		t.Fatal(err)
	}
	h := handlers.NewAuthBasicHandler(users, passwords, jwt, nil, nil, lockout)
	h.SetPasswordsOff(sso.PasswordsOff)
	reset := service.NewPasswordResetService(f.db, nil, users, nil)
	reset.SetPasswordsOff(sso.PasswordsOff)
	h.SetPasswordReset(reset)
	registry := newRegistryService(&config.Config{StoragePath: t.TempDir()}, f.db,
		&platformStage{blobStorage: f.blobs, repositoryService: service.NewRepositoryService(repository.NewRepositoryRepository(f.db))}, &scanningStage{},
		&identityStage{apiKeyService: keys, tenantManagementService: tenants, userManagementService: users, passwordService: passwords,
			lockoutService: lockout, jwtAuth: jwt, ssoService: sso, mfaService: &mfa.Service{DB: f.db, Keys: mfaKeys}},
		&governanceStage{promotionEngine: &promotion.Engine{}}, nil, nil)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	h.RegisterRoutes(router.Group("/api/auth"))
	handlers.NewSSOHandler(sso, repository.NewSSORepository(f.db)).RegisterRoutes(router, router.Group("/api/v1"))
	registry.RegisterNPM(router)

	serve := func(req *http.Request) (int, string) {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	login := func(pw string) (int, string) {
		body, _ := json.Marshal(map[string]string{"username": name, "password": pw})
		return serve(httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(string(body))))
	}
	npm := func(pw string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, "/npm/"+repoName+"/-/whoami", nil)
		req.SetBasicAuth(name, pw)
		return serve(req)
	}
	want := func(what string, wantCode int, got func() (int, string)) {
		t.Helper()
		if code, body := got(); code != wantCode {
			t.Errorf("%s: %d %s, want %d", what, code, body, wantCode)
		}
	}
	token := func(raw string) string {
		f.exec(`INSERT INTO password_reset_tokens (token_hash, user_id, tenant_id, expires_at) VALUES ($1, $2, $3, NOW() + INTERVAL '1 hour')`,
			service.HashInviteToken(raw), f.user, f.tenant)
		return raw
	}

	early := token("early-" + slug)
	want("login before", http.StatusOK, func() (int, string) { return login(password) })
	want("npm before", http.StatusOK, func() (int, string) { return npm(password) })
	if !reset.Valid(f.ctx, early) {
		t.Error("the reset link does not work before")
	}

	var role uuid.UUID
	f.scan(&role, `INSERT INTO roles (tenant_id, name, display_name) VALUES ($1, 'admin', 'Admin') RETURNING role_id`, f.tenant)
	// Without an administrator who can sign in with SSO, enforcing it is refused
	p := &models.SSOProviderConfig{ProviderName: "idp", ProviderType: "oidc", OIDCIssuerURL: "https://idp.example", OIDCClientID: "c", DefaultRole: "admin", Enabled: true, EnforcedSSO: true, SessionTimeoutMinutes: 60}
	if _, err := sso.CreateSSOProvider(f.ctx, f.tenant, p, f.user); !errors.Is(err, auth.ErrNoSSOAdmin) {
		t.Fatalf("enforcing a provider nobody used: %v", err)
	}
	p.EnforcedSSO = false
	if p, err = sso.CreateSSOProvider(f.ctx, f.tenant, p, f.user); err != nil {
		t.Fatal(err)
	}
	var admin uuid.UUID
	f.scan(&admin, `INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING user_id`, f.tenant, "sso-"+slug)
	f.exec(`INSERT INTO sso_user_mappings (tenant_id, provider_id, user_id, idp_user_id) VALUES ($1, $2, $3, 'sub')`, f.tenant, p.ProviderID, admin)
	p.EnforcedSSO = true
	if err := sso.UpdateSSOProvider(f.ctx, f.tenant, p.ProviderID, p, f.user); !errors.Is(err, auth.ErrNoSSOAdmin) {
		t.Fatalf("enforcing without an administrator: %v", err)
	}
	f.exec(`INSERT INTO user_roles (tenant_id, user_id, role_id) VALUES ($1, $2, $3)`, f.tenant, admin, role)
	if err := sso.UpdateSSOProvider(f.ctx, f.tenant, p.ProviderID, p, f.user); err != nil {
		t.Fatal(err)
	}

	code, body := login(password)
	if code != http.StatusForbidden || !strings.Contains(body, "sso_required") {
		t.Errorf("login: %d %s", code, body)
	}
	want("login with a wrong password", http.StatusUnauthorized, func() (int, string) { return login("wrong") }) // no hint
	want("npm with a password", http.StatusUnauthorized, func() (int, string) { return npm(password) })
	want("npm with an API key", http.StatusOK, func() (int, string) { return npm(key.KeySecret) })
	if reset.Valid(f.ctx, early) {
		t.Error("a reset link from before still works")
	}
	if _, body := serve(httptest.NewRequest(http.MethodGet, "/api/v1/auth/sso/providers?tenant="+slug, nil)); !strings.Contains(body, `"sso_required":true`) {
		t.Errorf("the sign-in page is not told: %s", body)
	}
	// Later changes are not held up, also when the administrator is gone
	f.exec(`UPDATE users SET is_active = false WHERE user_id = $1`, admin)
	if err := sso.UpdateSSOProvider(f.ctx, f.tenant, p.ProviderID, p, f.user); err != nil {
		t.Errorf("changing an enforced provider: %v", err)
	}

	// Upgrade: where nobody could administer the tenant, the setting is turned off
	migration, err := os.ReadFile("../database/schema/0052_enforced_sso.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	migrate := func() (enforced bool) {
		t.Helper()
		tx, err := f.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.Exec(string(migration)); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(`SELECT enforced FROM sso_providers WHERE provider_id = $1`, p.ProviderID).Scan(&enforced); err != nil {
			t.Fatal(err)
		}
		return enforced
	}
	if migrate() {
		t.Error("the upgrade locks a tenant out")
	}
	f.exec(`UPDATE users SET is_active = true WHERE user_id = $1`, admin)
	if !migrate() {
		t.Error("the upgrade turned a usable setting off")
	}

	// Platform administrators keep their passwords
	f.exec(`UPDATE users SET is_super_admin = true WHERE user_id = $1`, f.user)
	want("platform administrator", http.StatusOK, func() (int, string) { return login(password) })
	if !reset.Valid(f.ctx, early) {
		t.Error("a platform administrator cannot reset the password")
	}
	f.exec(`UPDATE users SET is_super_admin = false WHERE user_id = $1`, f.user)

	// The way out when the identity provider is down
	want("before allow-passwords", http.StatusForbidden, func() (int, string) { return login(password) })
	if err := bootstrap.AllowPasswords(f.ctx, f.db, slug, name); err != nil {
		t.Fatal(err)
	}
	want("after allow-passwords", http.StatusOK, func() (int, string) { return login(password) })
	if err := bootstrap.AllowPasswords(f.ctx, f.db, slug, name); err == nil {
		t.Error("allow-passwords reports success with nothing to do")
	}
	var audited int
	if f.scan(&audited, `SELECT COUNT(*) FROM super_admin_actions WHERE tenant_id = $1 AND action_type = 'cli.allow_passwords'`, f.tenant); audited != 1 {
		t.Errorf("%d audit entries", audited)
	}
	if _, err := sso.CreateSSOProvider(f.ctx, f.tenant, &models.SSOProviderConfig{ProviderName: "dir", ProviderType: "ldap", LDAPServerURL: "ldaps://x", LDAPBaseDN: "dc=x", DefaultRole: "admin", EnforcedSSO: true}, f.user); !errors.Is(err, auth.ErrCannotEnforce) {
		t.Errorf("LDAP: %v", err)
	}
}
