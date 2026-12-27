package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func TestLooksLikeAPIKey(t *testing.T) {
	for in, want := range map[string]bool{
		uuid.NewString() + ":s3cret": true,
		uuid.NewString() + ":":       false,
		"not-a-uuid:s3cret":          false,
		"eyJhbGciOi.eyJzdWIi.sig":    false,
		uuid.NewString() + ":a:b":    false,
	} {
		if got := looksLikeAPIKey(in); got != want {
			t.Errorf("looksLikeAPIKey(%q) = %v", in, got)
		}
	}
}

func TestAPIKeyCeiling(t *testing.T) {
	cases := []struct {
		scopes []string
		want   string
	}{
		{[]string{"artifacts:read", "repositories.read"}, ceilingRead},
		{[]string{"artifacts:read", "artifacts:write"}, ceilingWrite},
		{[]string{"artifacts:write", "users:admin"}, ceilingAdmin},
		{[]string{"*"}, ceilingAdmin},
		{[]string{"repositories:*"}, ceilingAdmin},
		{nil, ""},
		{[]string{"read"}, ceilingRead}, // the general scope the server offers
		{[]string{" Read ", "artifact_read"}, ceilingRead},
		{[]string{"read", "write"}, ceilingWrite},
		{[]string{"write", "read"}, ceilingWrite},
		{[]string{"security:scan"}, ceilingWrite},
		{[]string{"spread"}, ceilingWrite}, // not the word "read"
		{[]string{"read", "admin"}, ceilingAdmin},
		{[]string{"admin:all"}, ceilingAdmin}, // offered as "Full administrative access"
		{[]string{"artifacts:read", " Admin:All "}, ceilingAdmin},
		{[]string{"artifacts:all"}, ceilingWrite}, // ":all" alone is no administration
		{[]string{""}, ""},
	}
	for _, tc := range cases {
		if got := apiKeyCeiling(tc.scopes); got != tc.want {
			t.Errorf("apiKeyCeiling(%v) = %q, want %q", tc.scopes, got, tc.want)
		}
	}
	if ceilingAllows(ceilingRead, levelContribute) || !ceilingAllows(ceilingRead, levelRead) {
		t.Error("a read key reads only")
	}
	if ceilingAllows(ceilingWrite, levelAdmin) || !ceilingAllows(ceilingWrite, levelContribute) {
		t.Error("a write key writes but does not administer")
	}
	if ceilingAllows("", levelRead) {
		t.Error("a key without scopes may do nothing")
	}
}

// keyRouter is /api/v1 with RequireAuth (API keys on) and AccessGuard; the
// key's owner is an admin, so only the key's scopes limit it.
func keyRouter(t *testing.T, scopes []string) (*gin.Engine, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	owner, tenant := uuid.New(), uuid.New()
	key := uuid.NewString() + ":secret"
	auth := NewGinJWTAuth(&JWTAuth{jwtSecret: []byte("test-secret-test-secret-test-secret")})
	auth.SetAPIKeyValidator(func(_ context.Context, k string) (*APIKeyPrincipal, error) {
		if k != key {
			return nil, errors.New("unknown key")
		}
		return &APIKeyPrincipal{KeyID: "k1", UserID: owner, TenantID: tenant, Username: "ci", Scopes: scopes}, nil
	})
	r := gin.New()
	api := r.Group("/api/v1")
	api.Use(auth.RequireAuth())
	api.Use(NewAccessGuardWithLookup(func(context.Context, uuid.UUID, uuid.UUID) (Account, bool, error) {
		return Account{Active: true, Roles: []string{"admin"}}, true, nil
	}).Handler())
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	api.GET("/artifacts", ok)
	api.POST("/artifacts/upload", ok)
	api.DELETE("/tenants/:id", ok)
	return r, key
}

func doBearer(r *gin.Engine, method, path, token string) int {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w.Code
}

func TestAPIKeysOnAPIv1(t *testing.T) {
	r, key := keyRouter(t, []string{"artifacts:read"})
	if code := doBearer(r, "GET", "/api/v1/artifacts", key); code != 200 {
		t.Fatalf("read key GET: %d", code)
	}
	if code := doBearer(r, "POST", "/api/v1/artifacts/upload", key); code != 403 {
		t.Fatalf("read key upload: %d", code)
	}
	if code := doBearer(r, "GET", "/api/v1/artifacts", uuid.NewString()+":wrong"); code != 401 {
		t.Fatalf("unknown key: %d", code)
	}

	r, key = keyRouter(t, []string{"artifacts:write"})
	if code := doBearer(r, "POST", "/api/v1/artifacts/upload", key); code != 200 {
		t.Fatalf("write key upload: %d", code)
	}
	if code := doBearer(r, "DELETE", "/api/v1/tenants/x", key); code != 403 {
		t.Fatalf("write key on an admin route: %d", code)
	}

	for _, scope := range []string{"admin", "admin:all"} {
		r, key = keyRouter(t, []string{scope})
		if code := doBearer(r, "DELETE", "/api/v1/tenants/x", key); code != 200 {
			t.Fatalf("%s key: %d", scope, code)
		}
	}
}

func TestCITokenCarriesIdentity(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ja := &JWTAuth{jwtSecret: []byte("test-secret-test-secret-test-secret")}
	ci := CIIdentity{PolicyID: uuid.New(), ExchangeID: uuid.New(), Issuer: "https://token.actions.githubusercontent.com", Subject: "repo:epos/fw:ref:refs/heads/main"}
	token, exp, err := ja.GenerateCIToken(uuid.New(), uuid.New(), "ci-firmware", 10*time.Minute, ci)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(exp); d < 9*time.Minute || d > 11*time.Minute {
		t.Fatalf("expiry in %v", d)
	}
	if _, exp, _ = ja.GenerateCIToken(uuid.New(), uuid.New(), "ci", 24*time.Hour, ci); time.Until(exp) > MaxCITokenTTL+time.Second {
		t.Fatal("CI tokens are capped at an hour")
	}

	var got *CIIdentity
	r := gin.New()
	r.GET("/x", NewGinJWTAuth(ja).RequireAuth(), func(c *gin.Context) {
		got, _ = CIIdentityFrom(c)
		c.Status(200)
	})
	if code := doBearer(r, "GET", "/x", token); code != 200 {
		t.Fatalf("CI token: %d", code)
	}
	if got == nil || *got != ci {
		t.Fatalf("identity = %+v", got)
	}
}
