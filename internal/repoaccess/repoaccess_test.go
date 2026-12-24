package repoaccess

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func TestDecide(t *testing.T) {
	viewer := Caller{RoleLevel: Read}
	dev := Caller{RoleLevel: Write}
	repoAdmin := Caller{RoleLevel: Manage}
	admin := Caller{TenantAdmin: true, RoleLevel: Manage}
	open := Effective{}
	for _, tc := range []struct {
		name string
		e    Effective
		c    Caller
		need Level
		want Decision
	}{
		{"unrestricted viewer reads", open, viewer, Read, Allow},
		{"unrestricted viewer cannot write", open, viewer, Write, Forbidden},
		{"unrestricted developer writes", open, dev, Write, Allow},
		{"unrestricted developer cannot manage", open, dev, Manage, Forbidden},
		{"unrestricted artifact admin manages", open, repoAdmin, Manage, Allow},
		{"restricted without grant is hidden", Effective{Restricted: true}, dev, Read, Hidden},
		{"restricted hides even from artifact admins", Effective{Restricted: true}, repoAdmin, Read, Hidden},
		{"tenant admin bypasses", Effective{Restricted: true}, admin, Manage, Allow},
		{"read grant reads", Effective{true, Read}, dev, Read, Allow},
		{"read grant cannot write", Effective{true, Read}, dev, Write, Forbidden},
		{"write grant writes", Effective{true, Write}, dev, Write, Allow},
		{"role caps a write grant", Effective{true, Write}, viewer, Write, Forbidden},
		{"role-capped grant still reads", Effective{true, Manage}, viewer, Read, Allow},
		{"manage grant delegates administration", Effective{true, Manage}, dev, Manage, Allow},
		{"write grant cannot manage", Effective{true, Write}, repoAdmin, Manage, Forbidden},
	} {
		if got := Decide(tc.e, tc.c, tc.need); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseLevelAndRoleLevel(t *testing.T) {
	for in, want := range map[string]Level{"read": Read, "WRITE": Write, " manage ": Manage, "admin": Manage} {
		if got, err := ParseLevel(in); err != nil || got != want {
			t.Errorf("ParseLevel(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseLevel("owner"); err == nil {
		t.Error("unknown level accepted")
	}
	for _, tc := range []struct {
		roles []string
		want  Level
	}{
		{nil, Read}, {[]string{"viewer", "auditor"}, Read}, {[]string{"developer"}, Write},
		{[]string{"security_admin"}, Write}, {[]string{"viewer", "artifact_admin"}, Manage}, {[]string{"Admin"}, Manage},
	} {
		if got := RoleLevel(tc.roles); got != tc.want {
			t.Errorf("RoleLevel(%v) = %v, want %v", tc.roles, got, tc.want)
		}
	}
}

func TestNeededLevel(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         Level
	}{
		{"GET", "/api/v1/repositories/:id", Read},
		{"HEAD", "/api/v1/artifacts/:id/download", Read},
		{"DELETE", "/api/v1/repositories/:id", Manage},
		{"PUT", "/api/v1/repositories/:id/permissions", Manage},
		{"DELETE", "/api/v1/repositories/:id/permissions/:permission_id", Manage},
		{"PUT", "/api/v1/repositories/:id/members", Manage},
		{"PUT", "/api/v1/embedded/repositories/:id/policy", Manage},
		{"POST", "/api/v1/embedded/repositories/:id/ota/check", Read},
		{"POST", "/api/v1/artifacts/:id/verify", Read},
		{"DELETE", "/api/v1/artifacts/:id", Write},
		{"POST", "/api/v1/artifacts/:id/scan", Write},
		{"PUT", "/api/v1/artifacts/:id/metadata", Write},
	} {
		if got := NeededLevel(tc.method, tc.path); got != tc.want {
			t.Errorf("%s %s: got %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}

// fakeSource restricts repositories to granted users.
type fakeSource struct {
	grants    map[uuid.UUID]map[uuid.UUID]Level
	artifacts map[uuid.UUID]uuid.UUID
	names     map[string]uuid.UUID
}

func (f *fakeSource) Check(_ context.Context, c Caller, repoID uuid.UUID, need Level) (Decision, error) {
	g, restricted := f.grants[repoID]
	return Decide(Effective{Restricted: restricted, Granted: g[c.UserID]}, c, need), nil
}
func (f *fakeSource) HiddenRepositories(_ context.Context, c Caller) (map[uuid.UUID]bool, error) {
	out := map[uuid.UUID]bool{}
	for id, g := range f.grants {
		if _, ok := g[c.UserID]; !ok {
			out[id] = true
		}
	}
	return out, nil
}
func (f *fakeSource) RepositoryOfArtifact(_ context.Context, _, id uuid.UUID) (uuid.UUID, bool, error) {
	r, ok := f.artifacts[id]
	return r, ok, nil
}
func (f *fakeSource) RepositoryByName(_ context.Context, _ uuid.UUID, name string) (uuid.UUID, bool, error) {
	r, ok := f.names[name]
	return r, ok, nil
}

func TestMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tenant, alice, bob := uuid.New(), uuid.New(), uuid.New()
	open, secret := uuid.New(), uuid.New()
	secretArtifact := uuid.New()
	src := &fakeSource{
		grants:    map[uuid.UUID]map[uuid.UUID]Level{secret: {alice: Write}},
		artifacts: map[uuid.UUID]uuid.UUID{secretArtifact: secret},
		names:     map[string]uuid.UUID{"secret": secret, "open": open},
	}
	users := map[string]struct {
		id    uuid.UUID
		roles []string
		admin bool
	}{
		"alice": {alice, []string{"developer"}, false},
		"bob":   {bob, []string{"developer"}, false},
		"root":  {uuid.New(), []string{"admin"}, true},
	}
	r := gin.New()
	r.Use(func(c *gin.Context) {
		u := users[c.GetHeader("X-User")]
		c.Set("user_id", u.id)
		c.Set("tenant_id", tenant)
		c.Set("user_roles", u.roles)
		c.Set("is_admin", u.admin)
	})
	r.Use(Middleware(src))
	ok := func(c *gin.Context) { c.String(http.StatusOK, "ok") }
	r.GET("/api/v1/repositories/:id", ok)
	r.DELETE("/api/v1/repositories/:id", ok)
	r.GET("/api/v1/artifacts/:id/download", ok)
	r.DELETE("/api/v1/artifacts/:id", ok)
	r.GET("/helm/:repo/index.yaml", ok)
	r.POST("/upload", func(c *gin.Context) {
		if Require(c, secret, Write) {
			c.String(http.StatusOK, "ok")
		}
	})
	r.GET("/list", func(c *gin.Context) {
		hidden, _ := HiddenFor(c)
		c.String(http.StatusOK, map[bool]string{true: "hidden", false: "visible"}[hidden[secret]])
	})

	do := func(user, method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("X-User", user)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	for _, tc := range []struct {
		user, method, path string
		want               int
	}{
		{"bob", "GET", "/api/v1/repositories/" + open.String(), 200},
		{"bob", "GET", "/api/v1/repositories/" + secret.String(), 404},
		{"alice", "GET", "/api/v1/repositories/" + secret.String(), 200},
		{"alice", "DELETE", "/api/v1/repositories/" + secret.String(), 403}, // write grant is not manage
		{"root", "DELETE", "/api/v1/repositories/" + secret.String(), 200},
		{"bob", "GET", "/api/v1/artifacts/" + secretArtifact.String() + "/download", 404},
		{"alice", "DELETE", "/api/v1/artifacts/" + secretArtifact.String(), 200},
		{"bob", "GET", "/api/v1/artifacts/" + uuid.NewString() + "/download", 200}, // unknown: handler decides
		{"bob", "GET", "/api/v1/repositories/not-a-uuid", 200},
		{"bob", "GET", "/helm/secret/index.yaml", 404},
		{"bob", "GET", "/helm/open/index.yaml", 200},
		{"bob", "POST", "/upload", 404},
		{"alice", "POST", "/upload", 200},
	} {
		if w := do(tc.user, tc.method, tc.path); w.Code != tc.want {
			t.Errorf("%s %s %s: %d, want %d (%s)", tc.user, tc.method, tc.path, w.Code, tc.want, w.Body.String())
		}
	}
	if got := do("bob", "GET", "/list").Body.String(); got != "hidden" {
		t.Errorf("bob's list: %s", got)
	}
	if got := do("alice", "GET", "/list").Body.String(); got != "visible" {
		t.Errorf("alice's list: %s", got)
	}
	if got := do("root", "GET", "/list").Body.String(); got != "visible" {
		t.Errorf("admin's list: %s", got)
	}
}

func TestCleanGroupName(t *testing.T) {
	if got, err := CleanGroupName("  Platform team "); err != nil || got != "Platform team" {
		t.Fatalf("CleanGroupName = %q, %v", got, err)
	}
	for _, bad := range []string{"", "   ", "a\nb", strings.Repeat("x", 256)} {
		if _, err := CleanGroupName(bad); !errors.Is(err, ErrGroupName) {
			t.Errorf("CleanGroupName(%q) = %v, want ErrGroupName", bad, err)
		}
	}
	if _, err := CleanGroupName(strings.Repeat("é", 255)); err != nil {
		t.Errorf("255 characters must be allowed: %v", err)
	}
}

func TestUniqueIDs(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	if got := uniqueIDs([]uuid.UUID{a, b, a, uuid.Nil}); len(got) != 2 || got[0] != a.String() || got[1] != b.String() {
		t.Fatalf("uniqueIDs = %v", got)
	}
}

func TestGroupSettingsDerive(t *testing.T) {
	for _, tc := range []struct {
		mode               string
		scim, sync         bool
		wantLocal, wantSSO bool
	}{
		{LocalGroupsAuto, false, true, true, true},
		{LocalGroupsAuto, true, true, false, false}, // SCIM connected: IdP only, SCIM beats sign-in sync
		{LocalGroupsAllow, true, false, true, false},
		{LocalGroupsDeny, false, false, false, false},
		{"", false, false, true, false}, // unknown means auto
	} {
		gs := GroupSettings{LocalGroups: tc.mode, SCIMConnected: tc.scim, SSOGroupSync: tc.sync}
		gs.derive()
		if gs.LocalGroupsAllowed != tc.wantLocal || gs.SSOGroupSyncActive != tc.wantSSO {
			t.Errorf("%+v: local=%v sso=%v", tc, gs.LocalGroupsAllowed, gs.SSOGroupSyncActive)
		}
	}
}

func TestCleanClaims(t *testing.T) {
	got := cleanClaims([]string{" eng ", "eng", "", "Eng", strings.Repeat("x", 256), "6a1c..-guid"})
	if len(got) != 3 || got[0] != "eng" || got[1] != "Eng" || got[2] != "6a1c..-guid" {
		t.Fatalf("cleanClaims = %q", got)
	}
}
