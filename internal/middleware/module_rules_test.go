package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/extension"
	"github.com/securestor/securestor/internal/license"
)

// moduleServer puts both guards in front of the modules, as the server does.
func moduleServer(role string, e *fakeEntitlements, modules ...extension.Module) http.Handler {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	api := r.Group("/api/v1", func(c *gin.Context) {
		c.Set("user_id", uuid.New())
		c.Set("tenant_id", uuid.New())
	})
	rules := NewModuleRules(modules)
	access := NewAccessGuardWithLookup(func(context.Context, uuid.UUID, uuid.UUID) (Account, bool, error) {
		return Account{Active: true, Roles: []string{role}}, true, nil
	})
	access.Modules = rules
	guard := NewEntitlementGuard(e, nil)
	guard.Modules = rules
	api.Use(access.Handler(), guard.Handler())
	MountModules(r, api, func(c *gin.Context) { c.Header("X-Limited", "yes") }, modules)
	return r
}

func callModule(h http.Handler, method, path string) (int, string) {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w.Code, w.Body.String()
}

func TestModuleRoutesAreGuardedAsStated(t *testing.T) {
	ok := func(c *gin.Context) { c.String(http.StatusOK, "served") }
	bundles := extension.Module{Name: "bundles", Feature: license.FeatureAirGapped, Routes: []extension.Route{
		{Method: "GET", Path: "/enterprise/air-gapped/bundles", Access: extension.AccessAdmin, Handler: ok},
		{Method: "POST", Path: "/enterprise/air-gapped/check", Access: extension.AccessAudit, Handler: ok},
	}}
	enterprise, team := &fakeEntitlements{tier: license.TierEnterprise}, &fakeEntitlements{tier: license.TierProfessional}
	for _, c := range []struct {
		name, role, method, path string
		e                        *fakeEntitlements
		want                     int
		says                     string
	}{
		{"admin with the plan", "admin", "GET", "/bundles", enterprise, 200, "served"},
		{"an admin-only read is refused to others", "developer", "GET", "/bundles", enterprise, 403, "role"},
		{"a write can be opened below admin", "auditor", "POST", "/check", enterprise, 200, "served"},
		{"but only to the stated role", "developer", "POST", "/check", enterprise, 403, "role"},
		{"without the plan", "admin", "GET", "/bundles", team, 403, "feature_not_licensed"},
	} {
		code, body := callModule(moduleServer(c.role, c.e, bundles), c.method, "/api/v1/enterprise/air-gapped"+c.path)
		if code != c.want || !strings.Contains(body, c.says) {
			t.Errorf("%s: got %d %s", c.name, code, body)
		}
	}
}

// Every level a module can state is known; an unknown one means admin.
func TestEveryAccessHasALevel(t *testing.T) {
	for a := extension.AccessRead; a <= extension.AccessAdmin; a++ {
		if _, ok := levels[a]; !ok {
			t.Errorf("access %d has no level", a)
		}
	}
	rules := ModuleRules{"GET /x": {Access: extension.AccessAdmin + 1}}
	if l, ok := rules.level("GET", "/x"); !ok || l != levelAdmin {
		t.Errorf("unknown access: %v %v", l, ok)
	}
}

// A build without the paid code answers as before: the plan is missing, or, if
// the license has it, the image is.
func TestPaidAreasWithoutTheirModule(t *testing.T) {
	for _, path := range []string{"/api/v1/cra/reports", "/api/v1/compliance/export/evidence",
		"/api/v1/products/p/releases/r/technical-file", "/api/v1/products/p/releases/r/technical-files",
		"/api/v1/products/p/releases/r/technical-files/1", "/api/v1/products/p/documents", "/api/v1/products/p/documents/d", "/api/v1/products/p/advisories/CVE-2026-1/csaf", "/api/v1/products/p/advisories", "/api/v1/products/p/contacts", "/api/v1/products/p/risk-assessment",
		"/api/v1/enterprise/air-gapped/bundles", "/api/v1/enterprise/air-gapped/bundles/1/download"} {
		code, body := callModule(moduleServer("admin", &fakeEntitlements{tier: license.TierCommunity}), "GET", path)
		if code != 403 || !strings.Contains(body, "feature_not_licensed") || !strings.Contains(body, `"required_plan":"Enterprise"`) {
			t.Errorf("%s in Community: %d %s", path, code, body)
		}
		code, body = callModule(moduleServer("admin", &fakeEntitlements{tier: license.TierEnterprise, notInstalled: true}), "GET", path)
		if code != 403 || !strings.Contains(body, "feature_not_installed") {
			t.Errorf("%s with a paid license: %d %s", path, code, body)
		}
	}
	// Policies: only changing them is paid; the core serves the list itself
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/v1/compliance/policies"}, {"PUT", "/api/v1/compliance/policies/1"},
		{"DELETE", "/api/v1/compliance/policies/1"}, {"GET", "/api/v1/compliance/policy-templates"},
		{"GET", "/api/v1/compliance/policies/1/versions"}, {"GET", "/api/v1/compliance/policies/1/versions/2"},
	} {
		code, body := callModule(moduleServer("security_admin", &fakeEntitlements{tier: license.TierCommunity}), c.method, c.path)
		if code != 403 || !strings.Contains(body, `"required_plan":"Team"`) {
			t.Errorf("%s %s in Community: %d %s", c.method, c.path, code, body)
		}
	}
	if code, _ := callModule(moduleServer("admin", &fakeEntitlements{tier: license.TierCommunity}), "GET", "/api/v1/compliance/policies"); code != 404 {
		t.Errorf("the module answers for the core's list: %d", code)
	}
	for method, path := range map[string]string{"GET": "/p1", "POST": "/p1/acs"} { // SAML
		if code, body := callModule(moduleServer("admin", &fakeEntitlements{tier: license.TierCommunity}), method, "/api/v1/auth/sso/saml"+path); code != 403 || !strings.Contains(body, "feature_not_installed") {
			t.Errorf("SAML %s: %d %s", path, code, body)
		}
	}
	if code, _ := callModule(moduleServer("developer", &fakeEntitlements{tier: license.TierCommunity}), "POST", "/api/v1/enterprise/air-gapped/bundles/create"); code != 403 {
		t.Errorf("write by a developer: %d", code)
	}
	for _, method := range []string{"GET", "POST", "PATCH", "DELETE"} { // identity providers get an answer, too
		code, body := callModule(moduleServer("admin", &fakeEntitlements{tier: license.TierCommunity}), method, "/scim/v2/Users")
		if code != 403 || !strings.Contains(body, "feature_not_installed") {
			t.Errorf("%s /scim/v2/Users: %d %s", method, code, body)
		}
	}
}

// What was set up while the plan was active can be removed after it ended; a
// protocol is mounted outside the /api/v1 checks, with the rate limit.
func TestRoutesWithoutPlanAndProtocols(t *testing.T) {
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	tokens := extension.Module{Name: "scim", Feature: license.FeatureSCIM,
		Routes: []extension.Route{
			{Method: "DELETE", Path: "/admin/scim/tokens/:id", Access: extension.AccessAdmin, Handler: ok, WithoutPlan: true},
			{Method: "POST", Path: "/admin/scim/tokens", Access: extension.AccessAdmin, Handler: ok},
		},
		Protocols: []extension.Protocol{{Prefix: "/scim/v2", Mount: func(r gin.IRouter, limit ...gin.HandlerFunc) {
			r.GET("/Users", append(limit, ok)...)
		}}},
	}
	community := &fakeEntitlements{tier: license.TierCommunity}
	for _, c := range []struct {
		role, method, path string
		want               int
	}{
		{"admin", "DELETE", "/api/v1/admin/scim/tokens/1", 200},
		{"developer", "DELETE", "/api/v1/admin/scim/tokens/1", 403},
		{"admin", "POST", "/api/v1/admin/scim/tokens", 403},
	} {
		if code, body := callModule(moduleServer(c.role, community, tokens), c.method, c.path); code != c.want {
			t.Errorf("%s %s as %s: %d %s", c.method, c.path, c.role, code, body)
		}
	}
	w := httptest.NewRecorder()
	moduleServer("viewer", community, tokens).ServeHTTP(w, httptest.NewRequest("GET", "/scim/v2/Users", nil))
	if w.Code != 200 || w.Header().Get("X-Limited") != "yes" {
		t.Errorf("protocol: %d, limited %q", w.Code, w.Header().Get("X-Limited"))
	}
}

// A limited API key does not reach an admin-only module route, not even to
// read, also when an administrator owns the key. The core's routes do the same.
func TestModuleRoutesRespectAPIKeyScopes(t *testing.T) {
	rules := ModuleRules{"GET /api/v1/enterprise/air-gapped/bundles": {Access: extension.AccessAdmin, Feature: license.FeatureAirGapped}}
	for ceiling, want := range map[string]int{ceilingRead: 403, ceilingWrite: 403, ceilingAdmin: 200} {
		gin.SetMode(gin.TestMode)
		r := gin.New()
		access := NewAccessGuardWithLookup(func(context.Context, uuid.UUID, uuid.UUID) (Account, bool, error) {
			return Account{Active: true, Roles: []string{"admin"}}, true, nil
		})
		access.Modules = rules
		r.Use(func(c *gin.Context) {
			c.Set("user_id", uuid.New())
			c.Set("tenant_id", uuid.New())
			c.Set(ContextAPIKeyCeiling, ceiling)
		}, access.Handler())
		r.GET("/api/v1/enterprise/air-gapped/bundles", func(c *gin.Context) { c.Status(http.StatusOK) })
		if code, body := callModule(r, "GET", "/api/v1/enterprise/air-gapped/bundles"); code != want {
			t.Errorf("%s key: %d %s, want %d", ceiling, code, body, want)
		}
	}
}
