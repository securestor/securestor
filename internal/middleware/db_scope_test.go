package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

func TestRequestsAreScopedToTheCallersTenant(t *testing.T) {
	gin.SetMode(gin.TestMode)
	own := uuid.New()
	var seen uuid.UUID
	var scoped bool
	capture := func(c *gin.Context) {
		seen, scoped = database.TenantScopeOf(c.Request.Context())
		c.Status(http.StatusOK)
	}

	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("tenant_id", own); c.Set("user_id", uuid.New()); c.Set("is_admin", true) })
	r.Use(NewTenantGuard(nil).Handler())
	r.GET("/api/v1/repositories", capture)              // tenant route
	r.GET("/api/v1/license/features", capture)          // policyNone route
	r.GET("/api/v1/tenants/:tenantId/members", capture) // own tenant by id

	for _, path := range []string{"/api/v1/repositories", "/api/v1/license/features", "/api/v1/tenants/" + own.String() + "/members"} {
		seen, scoped = uuid.Nil, false
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK || !scoped || seen != own {
			t.Errorf("%s: status %d, scoped=%v to %s, want %s", path, w.Code, scoped, seen, own)
		}
	}

	r2 := gin.New()
	r2.Use(func(c *gin.Context) { c.Set("tenant_id", own) })
	r2.Use(TenantDBScope())
	r2.GET("/api/auth/mfa", capture)
	seen, scoped = uuid.Nil, false
	r2.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/auth/mfa", nil))
	if !scoped || seen != own {
		t.Fatalf("TenantDBScope did not scope the request")
	}
}
