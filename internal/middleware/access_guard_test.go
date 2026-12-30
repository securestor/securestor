package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/extension"
)

func accessRouter(t *testing.T, account Account, found bool, lookupErr error) (*gin.Engine, *int) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	calls := 0
	lookup := func(ctx context.Context, userID, tenantID uuid.UUID) (Account, bool, error) {
		calls++
		return account, found, lookupErr
	}
	r := gin.New()
	api := r.Group("/api/v1")
	api.Use(func(c *gin.Context) {
		c.Set("user_id", uuid.New())
		c.Set("tenant_id", uuid.New())
		c.Set("is_admin", true) // a stale token claim must not matter
		c.Next()
	})
	guard := NewAccessGuardWithLookup(lookup)
	guard.Modules = ModuleRules{"GET /api/v1/compliance/export/cra-bundle": {Access: extension.AccessAudit}}
	api.Use(guard.Handler())
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	api.GET("/repositories", ok)
	api.POST("/repositories", ok)
	api.DELETE("/repositories/:id", ok)
	api.PATCH("/users/:id", ok)
	api.POST("/roles", ok)
	api.POST("/encryption/backups/create", ok)
	api.GET("/encryption/status", ok)
	api.POST("/artifacts/upload", ok)
	api.POST("/artifacts/search", ok)
	api.POST("/keys", ok)
	api.GET("/audit/logs", ok)
	api.PUT("/compliance/policies/:id", ok)
	api.GET("/compliance/overview", ok)
	api.GET("/compliance/export/cra-bundle", ok)
	api.GET("/compliance/stats", ok)
	api.POST("/some/new/route", ok)
	api.GET("/security/findings", ok)
	api.POST("/security/waivers", ok)
	api.POST("/security/waivers/:id/revoke", ok)
	api.GET("/products", ok)
	api.POST("/products", ok)
	api.PUT("/products/:id/releases/:releaseId", ok)
	api.PUT("/products/:id/releases/:releaseId/protection", ok)
	api.POST("/artifacts/:id/attestations", ok)
	api.GET("/groups", ok)
	api.POST("/groups", ok)
	api.DELETE("/groups/:group_id", ok)
	api.GET("/groups/:group_id/members", ok)
	api.PUT("/groups/:group_id/members", ok)
	api.GET("/roles", ok)
	api.GET("/builds", ok)
	api.POST("/builds", ok)
	api.PATCH("/builds/:build_id", ok)
	api.POST("/builds/:build_id/artifacts", ok)
	api.GET("/ci/trust-policies", ok)
	api.POST("/ci/trust-policies", ok)
	api.DELETE("/ci/trust-policies/:policy_id", ok)
	api.POST("/lifecycles", ok)
	api.PUT("/lifecycles/:lifecycle", ok)
	api.GET("/lifecycles/:lifecycle/board", ok)
	api.POST("/lifecycles/:lifecycle/stages/:stage/rollback", ok)
	api.POST("/builds/:build_id/promote", ok)
	api.POST("/promotions/:promotion_id/approvals", ok)
	api.POST("/promotions/:promotion_id/cancel", ok)
	api.PUT("/repositories/:id/stage-view", ok)
	api.GET("/teams", ok)
	api.GET("/copies", ok)
	api.PUT("/copies", ok)
	api.POST("/copies/recalls", ok)
	api.GET("/copies/recalls/:recall_id/receipt", ok)
	api.GET("/repositories/:id/copies", ok)
	api.PUT("/repositories/:id/copies", ok)
	api.GET("/promotions/keys", ok)
	api.GET("/promotions/:promotion_id/proof", ok)
	api.GET("/builds/:build_id/evidence", ok)
	api.POST("/teams", ok)
	api.PUT("/teams/:team_id", ok)
	api.DELETE("/teams/:team_id", ok)
	api.PUT("/teams/:team_id/projects", ok)
	api.PUT("/products/:id/projects", ok)
	api.GET("/lifecycles/:lifecycle/stages/:stage/publications", ok)
	api.POST("/lifecycles/:lifecycle/stages/:stage/publications/retry", ok)
	api.GET("/builds/:build_id/releases", ok)
	return r, &calls
}

func doAccess(r *gin.Engine, method, path string) int {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w.Code
}

func TestAccessGuardRoles(t *testing.T) {
	id := "/" + uuid.NewString()
	cases := []struct {
		name  string
		roles []string
		super bool
		want  map[string]int
	}{
		{"viewer is read-only", []string{"viewer"}, false, map[string]int{
			"GET /api/v1/repositories":                      200,
			"POST /api/v1/artifacts/search":                 200,
			"POST /api/v1/keys":                             200,
			"POST /api/v1/artifacts/upload":                 403,
			"DELETE /api/v1/repositories" + id:              403,
			"PATCH /api/v1/users" + id:                      403,
			"POST /api/v1/roles":                            403,
			"POST /api/v1/encryption/backups/create":        403,
			"GET /api/v1/encryption/status":                 403,
			"GET /api/v1/audit/logs":                        403,
			"GET /api/v1/compliance/overview":               403,
			"GET /api/v1/compliance/export/cra-bundle":      403,
			"GET /api/v1/compliance/stats":                  200,
			"POST /api/v1/some/new/route":                   403,
			"GET /api/v1/security/findings":                 200,
			"POST /api/v1/security/waivers":                 403,
			"GET /api/v1/products":                          200,
			"POST /api/v1/products":                         403,
			"POST /api/v1/artifacts" + id + "/attestations": 403,
		}},
		{"developer can upload but not manage", []string{"developer"}, false, map[string]int{
			"POST /api/v1/artifacts/upload":                 200,
			"POST /api/v1/repositories":                     403,
			"GET /api/v1/copies":                            403,
			"PUT /api/v1/repositories" + id + "/copies":     403,
			"PUT /api/v1/compliance/policies/x":             403,
			"PATCH /api/v1/users" + id:                      403,
			"POST /api/v1/security/waivers":                 403,
			"POST /api/v1/products":                         403,
			"POST /api/v1/artifacts" + id + "/attestations": 200,
		}},
		{"artifact admin manages repositories", []string{"artifact_admin"}, false, map[string]int{
			"POST /api/v1/repositories":                    200,
			"DELETE /api/v1/repositories" + id:             200,
			"PUT /api/v1/repositories" + id + "/copies":    200,
			"PUT /api/v1/copies":                           403,
			"POST /api/v1/copies/recalls":                  403,
			"GET /api/v1/copies/recalls" + id + "/receipt": 403,
			"POST /api/v1/roles":                           403,
		}},
		{"security admin manages policies", []string{"security_admin"}, false, map[string]int{
			"PUT /api/v1/compliance/policies/x":                            200,
			"GET /api/v1/compliance/overview":                              200,
			"GET /api/v1/audit/logs":                                       200,
			"POST /api/v1/repositories":                                    403,
			"POST /api/v1/security/waivers":                                200,
			"POST /api/v1/security/waivers" + id + "/revoke":               200,
			"POST /api/v1/products":                                        200,
			"PUT /api/v1/products" + id + "/releases" + id:                 200,
			"PUT /api/v1/products" + id + "/releases" + id + "/protection": 403,
		}},
		{"auditor reads the audit trail only", []string{"auditor"}, false, map[string]int{
			"GET /api/v1/audit/logs":                   200,
			"GET /api/v1/compliance/overview":          200,
			"GET /api/v1/compliance/export/cra-bundle": 200,
			"POST /api/v1/artifacts/upload":            403,
		}},
		{"admin can do everything", []string{"admin"}, false, map[string]int{
			"PATCH /api/v1/users" + id:                                     200,
			"PUT /api/v1/copies":                                           200,
			"POST /api/v1/copies/recalls":                                  200,
			"POST /api/v1/encryption/backups/create":                       200,
			"POST /api/v1/some/new/route":                                  200,
			"PUT /api/v1/products" + id + "/releases" + id + "/protection": 200,
		}},
		{"platform admin without roles", nil, true, map[string]int{
			"POST /api/v1/roles": 200,
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := accessRouter(t, Account{Active: true, SuperAdmin: tc.super, Roles: tc.roles}, true, nil)
			for req, want := range tc.want {
				var method, path string
				for i := range req {
					if req[i] == ' ' {
						method, path = req[:i], req[i+1:]
						break
					}
				}
				if got := doAccess(r, method, path); got != want {
					t.Errorf("%s: got %d, want %d", req, got, want)
				}
			}
		})
	}
}

func TestAccessGuardRejectsDisabledAndMissingAccounts(t *testing.T) {
	r, _ := accessRouter(t, Account{Active: false, Roles: []string{"admin"}}, true, nil)
	if got := doAccess(r, "GET", "/api/v1/repositories"); got != http.StatusUnauthorized {
		t.Fatalf("deactivated admin: got %d, want 401", got)
	}
	r, _ = accessRouter(t, Account{}, false, nil)
	if got := doAccess(r, "GET", "/api/v1/repositories"); got != http.StatusUnauthorized {
		t.Fatalf("unknown user: got %d, want 401", got)
	}
	r, _ = accessRouter(t, Account{}, false, errors.New("db down"))
	if got := doAccess(r, "POST", "/api/v1/roles"); got != http.StatusServiceUnavailable {
		t.Fatalf("lookup error must fail closed: got %d, want 503", got)
	}
}

func TestAccessGuardCachesBriefly(t *testing.T) {
	g := NewAccessGuardWithLookup(func(ctx context.Context, u, tn uuid.UUID) (Account, bool, error) {
		return Account{Active: true}, true, nil
	})
	calls := 0
	g.lookup = func(ctx context.Context, u, tn uuid.UUID) (Account, bool, error) {
		calls++
		return Account{Active: true}, true, nil
	}
	u, tn := uuid.New(), uuid.New()
	for i := 0; i < 3; i++ {
		if _, _, err := g.account(context.Background(), u, tn); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("lookups = %d, want 1 within the cache window", calls)
	}
}

func TestAccessGuardGroups(t *testing.T) {
	gid := "/" + uuid.NewString()
	for _, tc := range []struct {
		roles []string
		want  map[string]int
	}{
		{[]string{"developer"}, map[string]int{
			"GET /api/v1/groups":                    200, // to choose groups for a repository grant
			"GET /api/v1/roles":                     200,
			"POST /api/v1/groups":                   403,
			"DELETE /api/v1/groups" + gid:           403,
			"GET /api/v1/groups" + gid + "/members": 403, // lists people's addresses
			"PUT /api/v1/groups" + gid + "/members": 403,
		}},
		{[]string{"admin"}, map[string]int{
			"POST /api/v1/groups":                   200,
			"DELETE /api/v1/groups" + gid:           200,
			"GET /api/v1/groups" + gid + "/members": 200,
			"PUT /api/v1/groups" + gid + "/members": 200,
		}},
	} {
		r, _ := accessRouter(t, Account{Active: true, Roles: tc.roles}, true, nil)
		for req, want := range tc.want {
			method, path, _ := strings.Cut(req, " ")
			if got := doAccess(r, method, path); got != want {
				t.Errorf("%v %s = %d, want %d", tc.roles, req, got, want)
			}
		}
	}
}

func TestAccessGuardBuildsAndCITrust(t *testing.T) {
	id := "/" + uuid.NewString()
	for _, tc := range []struct {
		roles []string
		want  map[string]int
	}{
		{[]string{"viewer"}, map[string]int{
			"GET /api/v1/builds":            200,
			"POST /api/v1/builds":           403,
			"PATCH /api/v1/builds" + id:     403,
			"GET /api/v1/ci/trust-policies": 403,
		}},
		{[]string{"developer"}, map[string]int{
			"POST /api/v1/builds":                     200,
			"PATCH /api/v1/builds" + id:               200,
			"POST /api/v1/builds" + id + "/artifacts": 200,
			"GET /api/v1/ci/trust-policies":           403, // which pipelines may sign in is for admins
			"POST /api/v1/ci/trust-policies":          403,
		}},
		{[]string{"admin"}, map[string]int{
			"GET /api/v1/ci/trust-policies":         200,
			"POST /api/v1/ci/trust-policies":        200,
			"DELETE /api/v1/ci/trust-policies" + id: 200,
		}},
	} {
		r, _ := accessRouter(t, Account{Active: true, Roles: tc.roles}, true, nil)
		for req, want := range tc.want {
			method, path, _ := strings.Cut(req, " ")
			if got := doAccess(r, method, path); got != want {
				t.Errorf("%v %s = %d, want %d", tc.roles, req, got, want)
			}
		}
	}
}

func TestAccessGuardPromotion(t *testing.T) {
	id := "/" + uuid.NewString()
	for _, tc := range []struct {
		roles []string
		want  map[string]int
	}{
		{[]string{"viewer"}, map[string]int{
			"GET /api/v1/lifecycles/firmware/board":                 200,
			"POST /api/v1/lifecycles/l/stages/s/publications/retry": 403,
			"GET /api/v1/lifecycles/l/stages/s/publications":        200,
			"GET /api/v1/builds" + id + "/releases":                 200, // without the files of hidden repositories
			"GET /api/v1/teams":                                     200,
			"GET /api/v1/promotions/keys":                           200,
			"GET /api/v1/promotions" + id + "/proof":                200, // the handler asks for access to the build's repositories
			"GET /api/v1/builds" + id + "/evidence":                 200,
			"POST /api/v1/promotions" + id + "/approvals":           200, // a QA approver may have no upload rights; the engine checks the group
			"POST /api/v1/builds" + id + "/promote":                 403,
			"POST /api/v1/promotions" + id + "/cancel":              403,
			"POST /api/v1/lifecycles":                               403,
		}},
		{[]string{"developer"}, map[string]int{
			"POST /api/v1/builds" + id + "/promote":                    200,
			"POST /api/v1/lifecycles/firmware/stages/release/rollback": 200, // the engine requires the promoter group or an artifact admin
			"POST /api/v1/lifecycles":                                  403,
			"PUT /api/v1/lifecycles/firmware":                          403,
			"PUT /api/v1/products" + id + "/projects":                  403,
			"POST /api/v1/lifecycles/l/stages/s/publications/retry":    200,
			"POST /api/v1/teams":                                       403, // or a developer could make themselves an approver
			"PUT /api/v1/teams" + id:                                   403,
			"DELETE /api/v1/teams" + id:                                403,
			"PUT /api/v1/teams" + id + "/projects":                     403,
			"PUT /api/v1/repositories" + id + "/stage-view":            403,
		}},
		{[]string{"artifact_admin"}, map[string]int{
			"POST /api/v1/lifecycles":                       200,
			"POST /api/v1/teams":                            200,
			"PUT /api/v1/teams" + id + "/projects":          200,
			"PUT /api/v1/lifecycles/firmware":               200,
			"PUT /api/v1/repositories" + id + "/stage-view": 200,
		}},
	} {
		r, _ := accessRouter(t, Account{Active: true, Roles: tc.roles}, true, nil)
		for req, want := range tc.want {
			method, path, _ := strings.Cut(req, " ")
			if got := doAccess(r, method, path); got != want {
				t.Errorf("%v %s = %d, want %d", tc.roles, req, got, want)
			}
		}
	}
}
