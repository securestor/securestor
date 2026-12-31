package registry

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

type remoteCall struct {
	format, path, mount string
	tenant              uuid.UUID
}

type fakeRemote struct {
	calls []remoteCall
	link  RemoteLink // of the last call
}

func (r *fakeRemote) ServeRemote(c *gin.Context, format, path, mount string, tenantID, _ uuid.UUID) {
	r.calls = append(r.calls, remoteCall{format, path, mount, tenantID})
	r.link, _ = c.Value(RemoteLinkKey).(RemoteLink)
	c.String(http.StatusOK, "from upstream")
}

func remoteFixture(t *testing.T) (*fixture, *fakeRemote) {
	f := newFixture(t)
	for _, r := range []struct{ name, typ, url string }{
		{"pypi-remote", "pypi", "https://pypi.org"},
		{"npm-remote", "npm", "https://registry.npmjs.org"},
		{"hub", "docker", "https://registry-1.docker.io"},
		{"central", "maven", "https://repo1.maven.org/maven2"},
		{"mirror", "pypi", "https://nexus.example.com/pypi"}, // not a supported upstream
		{"libs", "maven", ""},                                // hosted
	} {
		rt := "remote"
		if r.url == "" {
			rt = "local"
		}
		f.mem.repos = append(f.mem.repos, &models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: r.name, Type: r.typ,
			RepositoryType: rt, RemoteURL: r.url})
	}
	remote := &fakeRemote{}
	f.svc.Remote = remote
	f.svc.RegisterMaven(f.router)
	return f, remote
}

func TestRemoteRepositoriesReadThroughProxy(t *testing.T) {
	f, remote := remoteFixture(t)
	for _, tc := range []struct {
		url  string
		want remoteCall
	}{
		{"/pypi/pypi-remote/simple/requests/", remoteCall{"pypi", "simple/requests/", "/pypi/pypi-remote", f.tenantA}},
		{"/pypi/pypi-remote/packages/ab/cd/" + strings.Repeat("e", 60) + "/requests-2.0.whl",
			remoteCall{"pypi", "packages/ab/cd/" + strings.Repeat("e", 60) + "/requests-2.0.whl", "/pypi/pypi-remote", f.tenantA}},
		{"/npm/npm-remote/lodash", remoteCall{"npm", "lodash", "/npm/npm-remote", f.tenantA}},
		{"/npm/npm-remote/lodash/-/lodash-4.17.21.tgz", remoteCall{"npm", "lodash/-/lodash-4.17.21.tgz", "/npm/npm-remote", f.tenantA}},
		{"/v2/hub/alpine/manifests/3.20", remoteCall{"docker", "v2/alpine/manifests/3.20", "", f.tenantA}},
		{"/v2/hub/library/alpine/blobs/sha256:" + strings.Repeat("a", 64), remoteCall{"docker", "v2/library/alpine/blobs/sha256:" + strings.Repeat("a", 64), "", f.tenantA}},
		{"/maven/central/org/slf4j/slf4j-api/2.0.13/slf4j-api-2.0.13.jar",
			remoteCall{"maven", "org/slf4j/slf4j-api/2.0.13/slf4j-api-2.0.13.jar", "/maven/central", f.tenantA}},
	} {
		remote.calls = nil
		w := f.expect(f.do(http.MethodGet, tc.url, "key-a:ro", nil), http.StatusOK)
		if w.Body.String() != "from upstream" || len(remote.calls) != 1 || remote.calls[0] != tc.want {
			t.Errorf("%s: calls %+v, want %+v", tc.url, remote.calls, tc.want)
		}
	}
}

func TestRemoteRepositoryRefusals(t *testing.T) {
	f, remote := remoteFixture(t)

	// credentials are still required, and tenants stay apart
	f.expect(f.do(http.MethodGet, "/pypi/pypi-remote/simple/requests/", "", nil), http.StatusUnauthorized)
	f.expect(f.do(http.MethodGet, "/pypi/pypi-remote/simple/requests/", "key-b:rw", nil), http.StatusNotFound)

	// no project list from upstream PyPI
	f.expect(f.do(http.MethodGet, "/pypi/pypi-remote/simple/", "key-a:ro", nil), http.StatusNotFound)

	// pushes are refused
	body, ctype := twineUpload("demo", "1.0.0", "demo-1.0.0.tar.gz", testTGZ("x"), "")
	w := f.expect(f.do(http.MethodPost, "/pypi/pypi-remote/", "key-a:rw", body, "Content-Type", ctype), http.StatusMethodNotAllowed)
	if !strings.Contains(w.Body.String(), "remote repository") {
		t.Errorf("push message: %s", w.Body.String())
	}
	f.expect(f.do(http.MethodPut, "/npm/npm-remote/demo", "key-a:rw", bytes.NewReader([]byte("{}"))), http.StatusMethodNotAllowed)

	// an upstream the proxy does not serve
	w = f.expect(f.do(http.MethodGet, "/pypi/mirror/simple/requests/", "key-a:ro", nil), http.StatusBadGateway)
	if !strings.Contains(w.Body.String(), "https://pypi.org") {
		t.Errorf("unsupported upstream message: %s", w.Body.String())
	}

	// a hosted Maven repository answers only for what it has
	f.expect(f.do(http.MethodGet, "/maven/libs/org/x/1.0/x-1.0.jar", "key-a:ro", nil), http.StatusNotFound)

	// proxy turned off
	f.svc.Remote = nil
	f.expect(f.do(http.MethodGet, "/npm/npm-remote/lodash", "key-a:ro", nil), http.StatusServiceUnavailable)

	if len(remote.calls) != 0 {
		t.Errorf("proxy called for refused requests: %+v", remote.calls)
	}
}

func TestLocalRepositoriesStillServeStoredArtifacts(t *testing.T) {
	f, remote := remoteFixture(t)
	f.expect(f.do(http.MethodGet, "/pypi/py/simple/", "key-a:ro", nil), http.StatusOK)
	if len(remote.calls) != 0 {
		t.Errorf("local repository went to the proxy: %+v", remote.calls)
	}
}

func TestIsRemote(t *testing.T) {
	for _, tc := range []struct {
		repo models.Repository
		want bool
	}{
		{models.Repository{RepositoryType: "remote", RemoteURL: "https://pypi.org"}, true},
		{models.Repository{RepositoryType: "local"}, false},
		{models.Repository{RepositoryType: "cloud", RemoteURL: "https://bucket"}, false},
		{models.Repository{RemoteURL: "https://pypi.org"}, true}, // type not loaded: the URL decides
	} {
		if got := IsRemote(&tc.repo); got != tc.want {
			t.Errorf("%+v: %v", tc.repo, got)
		}
	}
}
