package middleware

import (
	"context"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// An administrator's upload key must not act as the administrator.
func TestCallerActsAsAdmin(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ceiling string
		ci      bool
		want    bool
	}{
		{"a session", "", false, true},
		{"an admin key", ceilingAdmin, false, true},
		{"a write key", ceilingWrite, false, false},
		{"a read key", ceilingRead, false, false},
		{"a CI token", "", true, false},
	} {
		c, _ := gin.CreateTestContext(nil)
		c.Set(ContextAccessLevel, levelAdmin)
		if tc.ceiling != "" {
			c.Set(ContextAPIKeyCeiling, tc.ceiling)
		}
		if tc.ci {
			c.Set(ContextCIIdentity, &CIIdentity{})
		}
		if got := CallerActsAsAdmin(c); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
		if got := IsMachine(c); got != (tc.ceiling != "" || tc.ci) {
			t.Errorf("%s: machine %v", tc.name, got)
		}
	}
}

func TestHumansOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	auth := NewGinJWTAuth(&JWTAuth{jwtSecret: []byte("test-secret-test-secret-test-secret")})
	key := uuid.NewString() + ":secret"
	auth.SetAPIKeyValidator(func(context.Context, string) (*APIKeyPrincipal, error) {
		return &APIKeyPrincipal{UserID: uuid.New(), TenantID: uuid.New(), Scopes: []string{"*"}}, nil
	})
	r := gin.New()
	r.POST("/mfa", auth.RequireAuth(), HumansOnly(), func(c *gin.Context) { c.Status(http.StatusOK) })
	if code := doBearer(r, "POST", "/mfa", key); code != http.StatusForbidden {
		t.Errorf("API key: %d", code)
	}
	session, err := (&JWTAuth{jwtSecret: []byte("test-secret-test-secret-test-secret")}).GenerateToken(uuid.New(), uuid.New(), "a", "a@example.test", false)
	if err != nil {
		t.Fatal(err)
	}
	if code := doBearer(r, "POST", "/mfa", session); code != http.StatusOK {
		t.Errorf("session: %d", code)
	}
}

func TestStorageNodesAreForAdministrators(t *testing.T) {
	for _, p := range []string{"/settings/replication", "/settings/replication/nodes", "/settings/replication/config/history", "/roles/:id/users"} {
		if l := requiredLevel(http.MethodGet, apiPrefix+p); l != levelAdmin {
			t.Errorf("GET %s needs %v", p, l)
		}
	}
	for method, want := range map[string]guardPolicy{"GET": policyNone, "POST": policySuperAdmin, "PUT": policySuperAdmin, "DELETE": policySuperAdmin} {
		if got := classify(method, apiPrefix+"/settings/replication/nodes/:id"); got != want {
			t.Errorf("%s node: %v", method, got)
		}
	}
}

// A session with an issued password may do nothing until it is changed; the
// change must count at once, and API keys are not affected.
func TestIssuedPasswordMustBeChanged(t *testing.T) {
	gin.SetMode(gin.TestMode)
	account := Account{Active: true, Roles: []string{"admin"}, MustChangePassword: true}
	guard := NewAccessGuardWithLookup(func(context.Context, uuid.UUID, uuid.UUID) (Account, bool, error) { return account, true, nil })
	user, tenant := uuid.New(), uuid.New()
	get := func(ceiling string) int {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("user_id", user)
			c.Set("tenant_id", tenant)
			if ceiling != "" {
				c.Set(ContextAPIKeyCeiling, ceiling)
			}
		}, guard.Handler())
		r.GET("/api/v1/artifacts", func(c *gin.Context) { c.Status(http.StatusOK) })
		return doBearer(r, "GET", "/api/v1/artifacts", "x")
	}
	if code := get(""); code != http.StatusForbidden {
		t.Errorf("session: %d", code)
	}
	if code := get(ceilingAdmin); code != http.StatusOK {
		t.Errorf("API key: %d", code)
	}
	account.MustChangePassword = false
	if code := get(""); code != http.StatusOK {
		t.Errorf("after the change: %d", code)
	}
}
