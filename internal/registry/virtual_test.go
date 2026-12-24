package registry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repoaccess"
)

// fakeVirtual maps a virtual repository to its members and deploy repository.
type fakeVirtual struct {
	members map[uuid.UUID][]*models.Repository
	deploy  map[uuid.UUID]*models.Repository
}

func (v *fakeVirtual) Members(_ context.Context, _ uuid.UUID, id uuid.UUID) ([]models.Repository, *models.Repository, error) {
	var out []models.Repository
	for _, m := range v.members[id] {
		out = append(out, *m)
	}
	return out, v.deploy[id], nil
}

// fakePerms restricts repositories to the users granted on them.
type fakePerms struct {
	grants map[uuid.UUID]map[uuid.UUID]repoaccess.Level // repository → user → level
}

func (p *fakePerms) Check(_ context.Context, c repoaccess.Caller, repoID uuid.UUID, need repoaccess.Level) (repoaccess.Decision, error) {
	g, restricted := p.grants[repoID]
	return repoaccess.Decide(repoaccess.Effective{Restricted: restricted, Granted: g[c.UserID]}, c, need), nil
}

func (f *fixture) repo(name string) *models.Repository {
	f.t.Helper()
	r, err := f.mem.Repository(context.Background(), f.tenantA, name)
	if err != nil {
		f.t.Fatalf("no repository %s", name)
	}
	return r
}

func (f *fixture) principal(key string) *Principal {
	f.t.Helper()
	req := httptest.NewRequest("GET", "/", nil)
	req.SetBasicAuth("ci", key)
	p, err := f.svc.Auth.Authenticate(req)
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

// virtualFixture adds pypi repositories py2 (hosted), pypi-up (remote) and a
// virtual repository "pyall" = [py2, py, pypi-up] deploying to py, plus a
// docker virtual "dockerall" = [containers, hub].
func virtualFixture(t *testing.T) (*fixture, *fakeVirtual, *fakeRemote) {
	f, remote := remoteFixture(t)
	add := func(name, typ, rt, url string) *models.Repository {
		r := &models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: name, Type: typ, RepositoryType: rt, RemoteURL: url}
		f.mem.repos = append(f.mem.repos, r)
		return r
	}
	py2 := add("py2", "pypi", "local", "")
	all := add("pyall", "pypi", "virtual", "")
	dall := add("dockerall", "docker", "virtual", "")
	v := &fakeVirtual{
		members: map[uuid.UUID][]*models.Repository{
			all.ID:  {py2, f.repo("py"), f.repo("pypi-remote")},
			dall.ID: {f.repo("containers"), f.repo("hub")},
		},
		deploy: map[uuid.UUID]*models.Repository{all.ID: f.repo("py")},
	}
	f.svc.Virtual = v
	f.svc.Backend = WithVirtual(f.mem)
	return f, v, remote
}

func uploadWheel(f *fixture, repo, name, version string, data []byte) {
	f.t.Helper()
	sum := strings.TrimPrefix(sha256Digest(data), "sha256:")
	file := strings.ToLower(name) + "-" + version + "-py3-none-any.whl"
	body, ct := twineUpload(name, version, file, data, sum)
	f.expect(f.do("POST", "/pypi/"+repo+"/", "key-a:rw", body, "Content-Type", ct), http.StatusOK)
}

func TestVirtualRepositoryResolvesMembersInOrder(t *testing.T) {
	f, _, remote := virtualFixture(t)
	uploadWheel(f, "py", "shared", "1.0.0", testWheel("from-py"))
	uploadWheel(f, "py2", "shared", "1.0.0", testWheel("from-py2"))
	uploadWheel(f, "py", "onlypy", "2.0.0", testWheel("only"))

	idx := f.expect(f.do("GET", "/pypi/pyall/simple/", "key-a:ro", nil), http.StatusOK).Body.String()
	if !strings.Contains(idx, "/pypi/pyall/simple/shared/") || !strings.Contains(idx, "/pypi/pyall/simple/onlypy/") {
		t.Fatalf("virtual index should merge members: %s", idx)
	}
	page := f.expect(f.do("GET", "/pypi/pyall/simple/shared/", "key-a:ro", nil), http.StatusOK).Body.String()
	if strings.Count(page, "shared-1.0.0-py3-none-any.whl#") != 1 {
		t.Fatalf("a version in two members is listed once: %s", page)
	}
	// The first member (py2) wins
	got := f.expect(f.do("GET", "/pypi/pyall/files/shared/shared-1.0.0-py3-none-any.whl", "key-a:ro", nil), http.StatusOK).Body.String()
	if got != string(testWheel("from-py2")) {
		t.Fatalf("served %q, want the first member's file", got)
	}
	got = f.expect(f.do("GET", "/pypi/pyall/files/onlypy/onlypy-2.0.0-py3-none-any.whl", "key-a:ro", nil), http.StatusOK).Body.String()
	if got != string(testWheel("only")) {
		t.Fatalf("served %q", got)
	}
	if len(remote.calls) != 0 {
		t.Fatalf("hosted hits must not reach the upstream: %+v", remote.calls)
	}

	// Not hosted: the remote member answers, with links under the virtual repository
	body := f.expect(f.do("GET", "/pypi/pyall/simple/requests/", "key-a:ro", nil), http.StatusOK).Body.String()
	if body != "from upstream" || len(remote.calls) != 1 {
		t.Fatalf("fallback: %q %+v", body, remote.calls)
	}
	if c := remote.calls[0]; c.path != "simple/requests/" || c.mount != "/pypi/pyall" || c.format != "pypi" {
		t.Fatalf("remote call %+v", c)
	}
}

func TestVirtualRepositoryPushGoesToDeployRepository(t *testing.T) {
	f, v, _ := virtualFixture(t)
	uploadWheel(f, "pyall", "pushed", "1.0.0", testWheel("x"))
	if a, err := f.mem.FindArtifact(context.Background(), f.repo("py"), "pushed", "pushed-1.0.0-py3-none-any.whl"); err != nil || a == nil {
		t.Fatalf("push through the virtual repository should land in the deploy repository: %v", err)
	}

	delete(v.deploy, f.repo("pyall").ID)
	sum := strings.TrimPrefix(sha256Digest(testWheel("y")), "sha256:")
	body, ct := twineUpload("other", "1.0.0", "other-1.0.0-py3-none-any.whl", testWheel("y"), sum)
	f.expect(f.do("POST", "/pypi/pyall/", "key-a:rw", body, "Content-Type", ct), http.StatusMethodNotAllowed)
}

func TestVirtualRepositoryDockerFallsBackToRemote(t *testing.T) {
	f, _, remote := virtualFixture(t)
	w := f.expect(f.do("GET", "/v2/dockerall/alpine/manifests/3.20", "key-a:ro", nil), http.StatusOK)
	if w.Body.String() != "from upstream" || len(remote.calls) != 1 || remote.calls[0].path != "v2/alpine/manifests/3.20" {
		t.Fatalf("docker fallback: %q %+v", w.Body.String(), remote.calls)
	}
	// Pushing to a docker virtual repository without a deploy repository is refused
	f.expect(f.do("POST", "/v2/dockerall/app/blobs/uploads/", "key-a:rw", nil), http.StatusMethodNotAllowed)
}

func TestRepositoryPermissionsInRegistry(t *testing.T) {
	f, _, _ := virtualFixture(t)
	uploadWheel(f, "py", "lib", "1.0.0", testWheel("py-lib"))
	uploadWheel(f, "py2", "secret", "1.0.0", testWheel("py2-secret"))

	writer := f.principal("key-a:rw")
	_ = f.principal("key-a:ro") // the reader holds no grant on py2
	perms := &fakePerms{grants: map[uuid.UUID]map[uuid.UUID]repoaccess.Level{
		// py2 is restricted: the writer may only read it, the reader has no grant
		f.repo("py2").ID: {writer.UserID: repoaccess.Read},
	}}
	f.svc.Permissions = perms

	// No grant: the repository does not exist for the caller
	f.expect(f.do("GET", "/pypi/py2/simple/", "key-a:ro", nil), http.StatusNotFound)
	// Read grant: pull works, push does not
	f.expect(f.do("GET", "/pypi/py2/simple/", "key-a:rw", nil), http.StatusOK)
	sum := strings.TrimPrefix(sha256Digest(testWheel("z")), "sha256:")
	body, ct := twineUpload("z", "1.0.0", "z-1.0.0-py3-none-any.whl", testWheel("z"), sum)
	f.expect(f.do("POST", "/pypi/py2/", "key-a:rw", body, "Content-Type", ct), http.StatusForbidden)
	// Unrestricted repositories are unaffected
	f.expect(f.do("GET", "/pypi/py/simple/", "key-a:ro", nil), http.StatusOK)

	// A virtual repository shows each caller only the members they may read
	idx := f.expect(f.do("GET", "/pypi/pyall/simple/", "key-a:ro", nil), http.StatusOK).Body.String()
	if strings.Contains(idx, "secret") || !strings.Contains(idx, "/simple/lib/") {
		t.Fatalf("virtual index leaks a restricted member: %s", idx)
	}
	idx = f.expect(f.do("GET", "/pypi/pyall/simple/", "key-a:rw", nil), http.StatusOK).Body.String()
	if !strings.Contains(idx, "secret") {
		t.Fatalf("granted member missing: %s", idx)
	}

	// Restricting the virtual repository itself hides it
	perms.grants[f.repo("pyall").ID] = map[uuid.UUID]repoaccess.Level{writer.UserID: repoaccess.Write}
	f.expect(f.do("GET", "/pypi/pyall/simple/", "key-a:ro", nil), http.StatusNotFound)
	// Writing through the virtual repository needs write on its deploy repository
	perms.grants[f.repo("py").ID] = map[uuid.UUID]repoaccess.Level{writer.UserID: repoaccess.Read}
	body, ct = twineUpload("w", "1.0.0", "w-1.0.0-py3-none-any.whl", testWheel("w"), strings.TrimPrefix(sha256Digest(testWheel("w")), "sha256:"))
	f.expect(f.do("POST", "/pypi/pyall/", "key-a:rw", body, "Content-Type", ct), http.StatusForbidden)
}

func TestNotFoundCatcher(t *testing.T) {
	gin.SetMode(gin.TestMode)
	run := func(h func(c *gin.Context)) (*httptest.ResponseRecorder, bool) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		catcher := &notFoundCatcher{ResponseWriter: c.Writer}
		c.Writer = catcher
		h(c)
		return w, catcher.caught
	}
	w, caught := run(func(c *gin.Context) { c.JSON(http.StatusNotFound, gin.H{"error": "x"}) })
	if !caught || w.Body.Len() != 0 {
		t.Fatalf("404 should be swallowed: caught=%v body=%q", caught, w.Body.String())
	}
	w, caught = run(func(c *gin.Context) { c.String(http.StatusOK, "hello") })
	if caught || w.Code != 200 || w.Body.String() != "hello" {
		t.Fatalf("200 should pass through: %d %q", w.Code, w.Body.String())
	}
	w, caught = run(func(c *gin.Context) { c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "no"}) })
	if caught || w.Code != http.StatusForbidden {
		t.Fatalf("403 should pass through: %d", w.Code)
	}
	w, caught = run(func(c *gin.Context) { _, _ = c.Writer.Write([]byte("implicit 200")) })
	if caught || w.Body.String() != "implicit 200" {
		t.Fatalf("implicit 200: %q", w.Body.String())
	}
}

// fakeStages makes one virtual repository a stage view.
type fakeStages struct {
	view   uuid.UUID
	filter *StageFilter
}

func (s *fakeStages) ViewFilter(_ context.Context, _ uuid.UUID, repo uuid.UUID) (*StageFilter, error) {
	if repo == s.view {
		return s.filter, nil
	}
	return nil, nil
}

func TestStageViewServesPromotedBuildsOnly(t *testing.T) {
	f, _, remote := virtualFixture(t)
	uploadWheel(f, "py", "shared", "1.0.0", testWheel("promoted"))
	uploadWheel(f, "py", "shared", "2.0.0", testWheel("nightly"))
	uploadWheel(f, "py2", "onlypy", "1.0.0", testWheel("never promoted"))
	all, err := f.mem.ListArtifacts(context.Background(), f.repo("py"), "")
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[uuid.UUID]bool{}
	for _, a := range all {
		if strings.Contains(a.Version, "1.0.0") {
			allowed[a.ID] = true
		}
	}
	if len(allowed) == 0 {
		t.Fatalf("no 1.0.0 artifact among %d", len(all))
	}
	f.svc.StageViews = &fakeStages{view: f.repo("pyall").ID, filter: &StageFilter{Artifacts: allowed}}

	idx := f.expect(f.do("GET", "/pypi/pyall/simple/", "key-a:ro", nil), http.StatusOK).Body.String()
	if !strings.Contains(idx, "/simple/shared/") || strings.Contains(idx, "onlypy") {
		t.Fatalf("index should list only promoted packages: %s", idx)
	}
	page := f.expect(f.do("GET", "/pypi/pyall/simple/shared/", "key-a:ro", nil), http.StatusOK).Body.String()
	if !strings.Contains(page, "shared-1.0.0") || strings.Contains(page, "shared-2.0.0") {
		t.Fatalf("only the promoted version: %s", page)
	}
	if got := f.expect(f.do("GET", "/pypi/pyall/files/shared/shared-1.0.0-py3-none-any.whl", "key-a:ro", nil), http.StatusOK).Body.String(); got != string(testWheel("promoted")) {
		t.Fatalf("served %q", got)
	}
	f.expect(f.do("GET", "/pypi/pyall/files/shared/shared-2.0.0-py3-none-any.whl", "key-a:ro", nil), http.StatusNotFound)
	f.do("GET", "/pypi/pyall/simple/requests/", "key-a:ro", nil)
	if len(remote.calls) != 0 {
		t.Fatalf("a stage view must not fall back to the upstream registry: %+v", remote.calls)
	}
	// The members themselves are unchanged.
	f.expect(f.do("GET", "/pypi/py/files/shared/shared-2.0.0-py3-none-any.whl", "key-a:ro", nil), http.StatusOK)
}
