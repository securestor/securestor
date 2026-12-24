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
	"github.com/securestor/securestor/internal/tenantpolicy"
)

func networkRouter(lookup TenantPolicyLookup, tenant uuid.UUID, superAdmin bool) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if tenant != uuid.Nil {
			c.Set("tenant_id", tenant)
		}
		c.Set("is_super_admin", superAdmin)
		c.Next()
	})
	r.Use(NewTenantNetworkGuard(lookup).Handler())
	r.GET("/api/v1/thing", func(c *gin.Context) { c.Status(http.StatusNoContent) })
	return r
}

func fromAddr(r http.Handler, addr string) int {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/thing", nil)
	req.RemoteAddr = addr
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w.Code
}

func TestTenantNetworkGuard(t *testing.T) {
	tenant := uuid.New()
	office := tenantpolicy.FromValues(map[string]interface{}{tenantpolicy.KeyAllowedIPRanges: []interface{}{"203.0.113.0/24"}})
	lookup := func(_ context.Context, id uuid.UUID) (tenantpolicy.Policy, error) {
		if id != tenant {
			t.Fatalf("looked up %s", id)
		}
		return office, nil
	}

	if code := fromAddr(networkRouter(lookup, tenant, false), "203.0.113.50:1234"); code != http.StatusNoContent {
		t.Errorf("allowed network: %d", code)
	}
	if code := fromAddr(networkRouter(lookup, tenant, false), "192.0.2.1:1234"); code != http.StatusForbidden {
		t.Errorf("other network: %d", code)
	}
	if code := fromAddr(networkRouter(lookup, tenant, true), "192.0.2.1:1234"); code != http.StatusNoContent {
		t.Errorf("platform admin must not be blocked: %d", code)
	}
	if code := fromAddr(networkRouter(lookup, uuid.Nil, false), "192.0.2.1:1234"); code != http.StatusNoContent {
		t.Errorf("unauthenticated routes are not this guard's business: %d", code)
	}
	failing := func(context.Context, uuid.UUID) (tenantpolicy.Policy, error) {
		return tenantpolicy.Policy{}, errors.New("db down")
	}
	if code := fromAddr(networkRouter(failing, tenant, false), "203.0.113.50:1234"); code != http.StatusServiceUnavailable {
		t.Errorf("lookup failure must fail closed: %d", code)
	}
}

func TestTenantNetworkGuardDefaultsAllowEveryone(t *testing.T) {
	if code := fromAddr(networkRouter(nil, uuid.New(), false), "192.0.2.1:1234"); code != http.StatusNoContent {
		t.Fatalf("tenant without ranges blocked: %d", code)
	}
}

func TestSessionLifetimeFollowsTenantPolicy(t *testing.T) {
	orig := tenantPolicyFor
	t.Cleanup(func() { tenantPolicyFor = orig })
	short := uuid.New()
	tenantPolicyFor = func(_ context.Context, id uuid.UUID) (tenantpolicy.Policy, error) {
		if id == short {
			return tenantpolicy.FromValues(map[string]interface{}{tenantpolicy.KeySessionMaxHours: 8.0}), nil
		}
		if id == uuid.Nil {
			return tenantpolicy.Policy{}, errors.New("unavailable")
		}
		return tenantpolicy.Defaults(), nil
	}
	if got := sessionLifetime(short); got != 8*time.Hour {
		t.Errorf("short tenant: %v", got)
	}
	if got := sessionLifetime(uuid.New()); got != SessionTTL {
		t.Errorf("default tenant: %v", got)
	}
	if got := sessionLifetime(uuid.Nil); got != SessionTTL {
		t.Errorf("lookup failure: %v", got)
	}

	a := &JWTAuth{jwtSecret: []byte("0123456789abcdef0123456789abcdef")}
	token, err := a.GenerateToken(uuid.New(), short, "u", "u@example.test", false)
	if err != nil {
		t.Fatal(err)
	}
	exp, ok := TokenExpiry(token)
	if !ok || exp.Sub(time.Now()) > 8*time.Hour+time.Minute || exp.Sub(time.Now()) < 8*time.Hour-time.Minute {
		t.Fatalf("token expires in %v", time.Until(exp))
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/login", nil)
	SetSessionCookies(c, token)
	for _, ck := range w.Result().Cookies() {
		if ck.MaxAge > int((8*time.Hour+time.Minute)/time.Second) || ck.MaxAge < int((8*time.Hour-time.Minute)/time.Second) {
			t.Errorf("cookie %s max-age %d", ck.Name, ck.MaxAge)
		}
	}
}
