package registry

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

// Every format obeys the status of the client's tenant, on every route.
func TestTenantStatus(t *testing.T) {
	f := newFixture(t)
	for _, register := range []func(){
		func() { f.svc.RegisterMaven(f.router) }, func() { f.svc.RegisterNuGet(f.router) }, func() { f.svc.RegisterGo(f.router) },
		func() { f.svc.RegisterCargo(f.router) }, func() { f.svc.RegisterAPT(f.router) }, func() { f.svc.RegisterRPM(f.router) },
		func() { f.svc.RegisterConan(f.router) }, func() { f.svc.RegisterHuggingFace(f.router) },
		func() { f.svc.RegisterTerraform(f.router) },
	} {
		register()
	}
	type request struct{ method, path string }
	formats := map[string]struct{ reads, writes []request }{
		"docker": {
			reads:  []request{{"GET", "/v2/"}, {"GET", "/v2/t-docker/app/tags/list"}, {"HEAD", "/v2/t-docker/app/manifests/1"}, {"GET", "/v2/t-docker/app/blobs/sha256:" + strings.Repeat("0", 64)}},
			writes: []request{{"POST", "/v2/t-docker/app/blobs/uploads/"}, {"PATCH", "/v2/t-docker/app/blobs/uploads/x"}, {"PUT", "/v2/t-docker/app/manifests/1"}, {"DELETE", "/v2/t-docker/app/manifests/1"}},
		},
		"npm": {
			reads:  []request{{"GET", "/npm/t-npm/util"}, {"GET", "/npm/t-npm/util/-/util-1.0.0.tgz"}, {"GET", "/npm/t-npm/-/whoami"}, {"GET", "/npm/t-npm/-/ping"}, {"GET", "/npm/t-npm/-/v1/search"}},
			writes: []request{{"PUT", "/npm/t-npm/util"}},
		},
		"pypi": {
			reads:  []request{{"GET", "/pypi/t-pypi/simple/"}, {"GET", "/pypi/t-pypi/simple/util/"}},
			writes: []request{{"POST", "/pypi/t-pypi/"}},
		},
		"maven": {
			reads:  []request{{"GET", "/maven/t-maven/a/b/1/b-1.jar"}, {"HEAD", "/maven/t-maven/a/b/maven-metadata.xml"}},
			writes: []request{{"PUT", "/maven/t-maven/a/b/1/b-1.jar"}},
		},
		"nuget": {
			reads:  []request{{"GET", "/nuget/t-nuget/v3/index.json"}, {"GET", "/nuget/t-nuget/v3/flatcontainer/a/index.json"}},
			writes: []request{{"PUT", "/nuget/t-nuget/api/v2/package"}, {"DELETE", "/nuget/t-nuget/api/v2/package/a/1.0.0"}},
		},
		"go": {
			reads:  []request{{"GET", "/go/t-go/example.com/a/@v/list"}},
			writes: []request{{"PUT", "/go/t-go/example.com/a/@v/v1.0.0.zip"}},
		},
		"cargo": {
			reads:  []request{{"GET", "/cargo/t-cargo/index/config.json"}, {"GET", "/cargo/t-cargo/api/v1/crates?q=a"}},
			writes: []request{{"PUT", "/cargo/t-cargo/api/v1/crates/new"}, {"DELETE", "/cargo/t-cargo/api/v1/crates/a/1.0.0/yank"}},
		},
		"apt": {
			reads:  []request{{"GET", "/apt/t-apt/key.asc"}, {"GET", "/apt/t-apt/dists/stable/InRelease"}},
			writes: []request{{"PUT", "/apt/t-apt/pool/stable/main/a.deb"}},
		},
		"rpm": {
			reads:  []request{{"GET", "/rpm/t-rpm/key.asc"}, {"GET", "/rpm/t-rpm/el9/repodata/repomd.xml"}},
			writes: []request{{"PUT", "/rpm/t-rpm/el9/a.rpm"}},
		},
		"conan": {
			reads:  []request{{"GET", "/conan/t-conan/v1/ping"}, {"GET", "/conan/t-conan/v2/users/check_credentials"}, {"GET", "/conan/t-conan/v2/conans/search?q=*"}, {"GET", "/conan/t-conan/v2/conans/a1/1/_/_/latest"}},
			writes: []request{{"PUT", "/conan/t-conan/v2/conans/a1/1/_/_/revisions/ab/files/conanfile.py"}},
		},
		"hf": {
			reads:  []request{{"GET", "/hf/t-hf/api/whoami-v2"}, {"GET", "/hf/t-hf/api/models"}, {"GET", "/hf/t-hf/api/models/a/b/revision/main"}, {"GET", "/hf/t-hf/a/b/resolve/main/x"}},
			writes: []request{{"POST", "/hf/t-hf/api/repos/create"}, {"POST", "/hf/t-hf/api/models/a/b/commit/main"}, {"POST", "/hf/t-hf/a/b.git/info/lfs/objects/batch"}, {"DELETE", "/hf/t-hf/api/models/a/b/tag/v1"}},
		},
		"terraform": {
			reads:  []request{{"GET", "/terraform/t-terraform/a/aws/versions"}, {"GET", "/terraform/t-terraform/a/aws/1.0.0/download"}},
			writes: []request{{"PUT", "/terraform/t-terraform/a/aws/1.0.0.tar.gz"}},
		},
	}
	// A new format needs a line above
	for _, r := range f.router.Routes() {
		prefix := strings.Split(r.Path, "/")[1]
		if _, ok := formats[prefix]; !ok && prefix != "v2" && r.Path != "/.well-known/terraform.json" { // the same for everybody
			t.Errorf("no requests for %s", r.Path)
		}
	}
	f.svc.SigningKeys = &memKeys{keys: map[uuid.UUID][]byte{}}
	for prefix := range formats {
		typ := prefix
		if prefix == "hf" {
			typ = hfModel
		}
		f.mem.repos = append(f.mem.repos, &models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "t-" + prefix, Type: typ, RepositoryType: "local"})
	}

	var status string
	var lookupErr error
	f.svc.TenantStatus = func(_ context.Context, tenant uuid.UUID) (string, error) {
		if tenant == f.tenantB {
			return "active", nil
		}
		return status, lookupErr
	}
	check := func(name string, refused int, message string, refuseReads, refuseWrites bool) {
		t.Helper()
		for _, rs := range formats {
			for i, r := range slices.Concat(rs.reads, rs.writes) {
				want := refuseReads
				if i >= len(rs.reads) {
					want = refuseWrites
				}
				w := f.do(r.method, r.path, "key-a:rw", strings.NewReader("{}"))
				got := w.Code == refused && (r.method == "HEAD" || strings.Contains(w.Body.String(), message))
				if got != want || w.Code == http.StatusUnauthorized {
					t.Errorf("%s: %s %s: %d %s", name, r.method, r.path, w.Code, w.Body)
				}
			}
		}
	}
	status = "active"
	check("active", http.StatusForbidden, "your organization", false, false)
	status = "suspended"
	check("suspended", http.StatusForbidden, "is suspended", true, true)
	login := `{"name":"ci","password":"key-a:rw"}`
	f.expect(f.do("PUT", "/npm/t-npm/-/user/org.couchdb.user:ci", "", strings.NewReader(login)), http.StatusForbidden)
	f.expect(f.do("GET", "/v2/", "key-b:rw", nil), http.StatusOK) // another tenant
	f.expect(f.do("GET", "/v2/", "wrong:key", nil), http.StatusUnauthorized)
	status = "pending_deletion"
	check("pending deletion", http.StatusForbidden, "scheduled for deletion", false, true)
	f.expect(f.do("PUT", "/npm/t-npm/-/user/org.couchdb.user:ci", "", strings.NewReader(login)), http.StatusCreated)
	status, lookupErr = "", errors.New("no database")
	check("unknown", http.StatusServiceUnavailable, "try again", true, true)

	status, lookupErr = "suspended", nil
	f.principal("key-a:rw").SuperAdmin = true
	check("platform administrator", http.StatusForbidden, "your organization", false, false)
}

// A refused publish is in the audit log.
func TestTenantStatusIsAudited(t *testing.T) {
	f := newFixture(t)
	f.svc.TenantStatus = func(context.Context, uuid.UUID) (string, error) { return "suspended", nil }
	var events []AuditEvent
	f.svc.Audit = func(_ context.Context, ev AuditEvent) { events = append(events, ev) }
	f.expect(f.do("PUT", "/npm/js/util", "key-a:rw", strings.NewReader("{}")), http.StatusForbidden)
	if len(events) != 1 || events[0].Action != "registry.denied" || events[0].Success || events[0].TenantID != f.tenantA || !strings.Contains(events[0].Reason, "suspended") {
		t.Errorf("events = %+v", events)
	}
}

// Handlers sign clients in with Service.authenticate, which checks the tenant, and not directly.
func TestOnlyOnePlaceAuthenticates(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for range strings.Count(string(src), ".Auth.Authenticate(") {
			found = append(found, file)
		}
	}
	if !slices.Equal(found, []string{"backend.go"}) {
		t.Errorf("Auth.Authenticate is called in %v; use Service.authenticate", found)
	}
}
