package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func guardRouter(tenant uuid.UUID, admin bool) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("tenant_id", tenant)
		c.Set("user_id", uuid.New())
		c.Set("is_admin", admin)
	})
	// nil db: nobody is a super admin
	r.Use(NewTenantGuard(nil).Handler())
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	v1 := r.Group("/api/v1")
	v1.GET("/tenants", ok)
	v1.POST("/tenants", ok)
	v1.GET("/tenants/:tenantId", ok)
	v1.PUT("/tenants/:tenantId", ok)
	v1.GET("/tenants/:tenantId/members", ok)
	v1.PUT("/tenants/:tenantId/members", ok)
	v1.GET("/admin/tenants/:tenantId/settings", ok)
	v1.GET("/admin/tenants/stats", ok)
	v1.GET("/repositories", ok)
	v1.GET("/tenant/settings", ok)
	v1.PATCH("/tenant/settings", ok)
	v1.GET("/license", ok)
	v1.POST("/license/activate", ok)
	v1.POST("/license/export", ok)
	v1.GET("/license/usage", ok)
	v1.GET("/license/audit", ok)
	v1.GET("/license/notifications", ok)
	v1.PUT("/license/notifications/:id/dismiss", ok)
	v1.GET("/license/capabilities", ok)
	v1.GET("/license/entitlements", ok)
	v1.GET("/license/features", ok)
	v1.GET("/license/features/:code", ok)
	v1.POST("/license/features/:code/check", ok)
	return r
}

func do(r *gin.Engine, method, path string) int {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w.Code
}

func TestTenantGuard(t *testing.T) {
	own, other := uuid.New(), uuid.New()
	admin := guardRouter(own, true)
	user := guardRouter(own, false)

	cases := []struct {
		name   string
		r      *gin.Engine
		method string
		path   string
		want   int
	}{
		{"admin reads own tenant", admin, "GET", "/api/v1/tenants/" + own.String(), 200},
		{"admin cannot read other tenant", admin, "GET", "/api/v1/tenants/" + other.String(), 404},
		{"admin cannot write other sub-resources", admin, "PUT", "/api/v1/tenants/" + other.String() + "/members", 404},
		{"tenant admin cannot read platform settings view", admin, "GET", "/api/v1/admin/tenants/" + own.String() + "/settings", 403},
		{"admin reads own sub-resources", admin, "GET", "/api/v1/tenants/" + own.String() + "/members", 200},
		{"user cannot read sub-resources", user, "GET", "/api/v1/tenants/" + own.String() + "/members", 403},
		{"user cannot update tenant", user, "PUT", "/api/v1/tenants/" + own.String(), 403},
		{"user can read own tenant", user, "GET", "/api/v1/tenants/" + own.String(), 200},
		{"tenant admin cannot create tenants", admin, "POST", "/api/v1/tenants", 403},
		{"tenant admin cannot reach admin stats", admin, "GET", "/api/v1/admin/tenants/stats", 403},
		{"list allowed (handler scopes it)", user, "GET", "/api/v1/tenants", 200},
		{"unrelated routes untouched", user, "GET", "/api/v1/repositories", 200},
		{"admin reads own settings v2", admin, "GET", "/api/v1/tenant/settings", 200},
		{"user cannot read settings v2", user, "GET", "/api/v1/tenant/settings", 403},
		{"user cannot patch settings v2", user, "PATCH", "/api/v1/tenant/settings", 403},
		{"invalid id", admin, "GET", "/api/v1/tenants/not-a-uuid", 400},
		{"tenant admin cannot activate a license", admin, "POST", "/api/v1/license/activate", 403},
		{"user cannot activate a license", user, "POST", "/api/v1/license/activate", 403},
		{"tenant admin cannot export the license", admin, "POST", "/api/v1/license/export", 403},
		{"tenant admin cannot read license details", admin, "GET", "/api/v1/license", 403},
		{"tenant admin cannot read installation usage", admin, "GET", "/api/v1/license/usage", 403},
		{"tenant admin cannot read license audit", admin, "GET", "/api/v1/license/audit", 403},
		{"tenant admin cannot read license notifications", admin, "GET", "/api/v1/license/notifications", 403},
		{"user cannot dismiss license notifications", user, "PUT", "/api/v1/license/notifications/x/dismiss", 403},
		{"user reads capabilities", user, "GET", "/api/v1/license/capabilities", 200},
		{"tenant admin reads capabilities", admin, "GET", "/api/v1/license/capabilities", 200},
		{"user reads feature catalog", user, "GET", "/api/v1/license/features", 200},
		{"user reads entitlements", user, "GET", "/api/v1/license/entitlements", 200},
		{"user reads one feature", user, "GET", "/api/v1/license/features/sso", 200},
		{"user checks a feature", user, "POST", "/api/v1/license/features/sso/check", 200},
	}
	for _, c := range cases {
		if got := do(c.r, c.method, c.path); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
}

func TestClassifySharedInstallationRoutes(t *testing.T) {
	cases := map[string]guardPolicy{
		"POST /api/v1/encryption/tmk/rotate":       policySuperAdmin,
		"GET /api/v1/encryption/tmk/status":        policySuperAdmin,
		"POST /api/v1/proxy/cache/flush":           policySuperAdmin,
		"DELETE /api/v1/cache/items/:id":           policySuperAdmin,
		"POST /api/v1/proxy/cache/items/:id/scan":  policyNone,
		"GET /api/v1/proxy/cache/stats":            policyNone,
		"GET /api/v1/security-tools":               policyNone,
		"GET /api/v1/platform/overview":            policySuperAdmin,
		"POST /api/v1/platform/administrators/:id": policySuperAdmin,
		"GET /api/v1/license/history":              policySuperAdmin,
		"DELETE /api/v1/license":                   policySuperAdmin,
		"POST /api/v1/license/preview":             policySuperAdmin,
	}
	for req, want := range cases {
		var method, path string
		for i := range req {
			if req[i] == ' ' {
				method, path = req[:i], req[i+1:]
				break
			}
		}
		if got := classify(method, path); got != want {
			t.Errorf("%s: got %v, want %v", req, got, want)
		}
	}
}
