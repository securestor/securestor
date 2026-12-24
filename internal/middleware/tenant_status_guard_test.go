package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func statusRouter(status string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("tenant_id", uuid.New()) })
	g := NewTenantStatusGuard(func(context.Context, uuid.UUID) (string, error) { return status, nil })
	r.Use(g.Handler())
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	r.GET("/api/v1/x", ok)
	r.POST("/api/v1/x", ok)
	r.POST("/api/v1/admin/tenants/:tenantId/reactivate", ok)
	return r
}

func TestTenantStatusGuard(t *testing.T) {
	cases := []struct {
		status, method, path string
		want                 int
	}{
		{"active", "POST", "/api/v1/x", 200},
		{"suspended", "GET", "/api/v1/x", 423},
		{"suspended", "POST", "/api/v1/x", 423},
		{"pending_deletion", "GET", "/api/v1/x", 200},
		{"pending_deletion", "POST", "/api/v1/x", 423},
		{"suspended", "POST", "/api/v1/admin/tenants/" + uuid.NewString() + "/reactivate", 200},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		statusRouter(c.status).ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
		if w.Code != c.want {
			t.Errorf("%s %s %s: got %d want %d", c.status, c.method, c.path, w.Code, c.want)
		}
	}
}

func TestLifecycleRouteClassification(t *testing.T) {
	for _, p := range []string{
		"/api/v1/admin/tenants/:tenantId/suspend",
		"/api/v1/admin/tenants/purge-due",
	} {
		if classify("POST", p) != policySuperAdmin {
			t.Errorf("%s must require super admin", p)
		}
	}
	if classify("GET", "/api/v1/tenant/export") != policyTenantAdmin {
		t.Error("/tenant/export must require tenant admin")
	}
}
