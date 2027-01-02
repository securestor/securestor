package registry

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

// publicFixture has a remote repository per format, and a virtual one of it and a hosted one.
func publicFixture(t *testing.T) (*fixture, *fakeRemote) {
	f, remote := remoteFixture(t)
	f.svc.DownloadKey = []byte("0123456789abcdef0123456789abcdef")
	v := &fakeVirtual{members: map[uuid.UUID][]*models.Repository{}}
	for format, up := range map[string]string{"conan": "https://center2.conan.io", "model": "https://huggingface.co", "dataset": "https://huggingface.co", "terraform": "https://registry.opentofu.org", "go": "https://proxy.golang.org", "cargo": "https://index.crates.io"} {
		add := func(kind, remoteURL string) *models.Repository {
			r := &models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: format + "-" + kind, Type: format, RepositoryType: kind, RemoteURL: remoteURL}
			f.mem.repos = append(f.mem.repos, r)
			return r
		}
		local, public := add("local", ""), add("remote", up)
		v.members[add("virtual", "").ID] = []*models.Repository{local, public}
	}
	f.svc.Virtual, f.svc.Backend = v, WithVirtual(f.mem)
	f.svc.RegisterConan(f.router)
	f.svc.RegisterHuggingFace(f.router)
	f.svc.RegisterTerraform(f.router)
	f.svc.RegisterGo(f.router)
	f.svc.RegisterCargo(f.router)
	return f, remote
}

func TestPublicRegistriesReadThroughProxy(t *testing.T) {
	f, remote := publicFixture(t)
	const commit = "0123456789012345678901234567890123456789"
	for _, tc := range []struct{ url, format, path string }{
		{"/conan/conan-remote/v2/conans/search?q=zlib*", "conan", "v2/conans/search"},
		{"/conan/conan-remote/v2/conans/search?q=*", "conan", "v2/conans/search"},
		{"/conan/conan-remote/v2/conans/zlib/1.3.1/_/_/latest", "conan", "v2/conans/zlib/1.3.1/_/_/latest"},
		{"/conan/conan-virtual/v2/conans/zlib/1.3.1/_/_/revisions/ab/files/conanfile.py", "conan", "v2/conans/zlib/1.3.1/_/_/revisions/ab/files/conanfile.py"},
		{"/conan/conan-virtual/v2/conans/search?q=zlib*", "conan", "v2/conans/search"},
		{"/hf/model-remote/api/models", "model", "list"},
		{"/hf/model-remote/api/models/acme/m", "model", "acme%2Fm/info"},
		{"/hf/model-remote/api/models/acme/m/revision/refs%2Fpr%2F1", "model", "acme%2Fm/info/refs%2Fpr%2F1"},
		{"/hf/model-remote/api/models/gpt2/tree/main/a/b", "model", "gpt2/tree/main/a/b"},
		{"/hf/model-virtual/acme/m/resolve/" + commit + "/a%20b/c.bin", "model", "acme%2Fm/resolve/" + commit + "/a%20b/c.bin"},
		{"/hf/dataset-remote/datasets/acme/d/resolve/main/x.csv", "dataset", "acme%2Fd/resolve/main/x.csv"},
		{"/terraform/terraform-remote/acme/vpc/aws/versions", "terraform", "registry.opentofu.org/modules/acme/vpc/aws/versions"},
		{"/terraform/terraform-virtual/acme/vpc/aws/1.0.0/download", "terraform", "registry.opentofu.org/modules/acme/vpc/aws/1.0.0/download"},
		{"/go/go-remote/github.com/!acme/lib/@v/list", "go", "github.com/!acme/lib/@v/list"},
		{"/go/go-virtual/github.com/!acme/lib/@latest", "go", "github.com/!acme/lib/@latest"},
		{"/go/go-virtual/github.com/!acme/lib/@v/v1.0.0.zip", "go", "github.com/!acme/lib/@v/v1.0.0.zip"},
		{"/go/go-virtual/sumdb/sum.golang.org/supported", "go", "sumdb/sum.golang.org/supported"},
		{"/go/go-virtual/sumdb/sum.golang.org/tile/8/0/001", "go", "sumdb/sum.golang.org/tile/8/0/001"},
		{"/go/go-virtual/sumdb/sum.golang.org/lookup/github.com/!acme/lib@v1.0.0", "go", "sumdb/sum.golang.org/lookup/github.com/!acme/lib@v1.0.0"},
		{"/cargo/cargo-remote/index/se/rd/serde", "cargo", "index/se/rd/serde"},
		{"/cargo/cargo-virtual/index/se/rd/serde", "cargo", "index/se/rd/serde"},
		{"/cargo/cargo-virtual/api/v1/crates/serde/1.0.0/download", "cargo", "api/v1/crates/serde/1.0.0/download"},
		{"/cargo/cargo-remote/api/v1/crates?q=serde", "cargo", "api/v1/crates"},
		{"/terraform/terraform-remote/-/providers/hashicorp/random/versions", "terraform", "registry.opentofu.org/providers/hashicorp/random/versions"},
	} {
		remote.calls = nil
		f.expect(f.do("GET", tc.url, "key-a:ro", nil), http.StatusOK)
		if len(remote.calls) != 1 || remote.calls[0].format != tc.format || remote.calls[0].path != tc.path || remote.calls[0].tenant != f.tenantA {
			t.Errorf("%s: %+v, want %s", tc.url, remote.calls, tc.path)
		}
	}
	remote.calls = nil
	for _, u := range []string{"/conan/conan-remote/v2/conans/zlib/1.3.1/_/_/latest", "/hf/model-remote/api/models/acme/m", "/terraform/terraform-remote/acme/vpc/aws/versions"} {
		f.expect(f.do("GET", u, "", nil), http.StatusUnauthorized)
		f.expect(f.do("GET", u, "key-b:rw", nil), http.StatusNotFound)
	}
	f.expect(f.do("PUT", "/conan/conan-remote/v2/conans/zlib/1.3.1/_/_/revisions/ab/files/conanfile.py", "key-a:rw", strings.NewReader("x")), http.StatusMethodNotAllowed)
	f.expect(f.do("POST", "/hf/model-remote/api/models/acme/m/commit/main", "key-a:rw", strings.NewReader("{}")), http.StatusMethodNotAllowed)
	f.expect(f.do("PUT", "/go/go-remote/example.com/m/@v/v1.0.0.zip", "key-a:rw", strings.NewReader("x")), http.StatusMethodNotAllowed)
	f.expect(f.do("PUT", "/cargo/cargo-remote/api/v1/crates/new", "key-a:rw", strings.NewReader("x")), http.StatusMethodNotAllowed)
	f.expect(f.do("GET", "/cargo/cargo-remote/index/config.json", "key-a:ro", nil), http.StatusOK)
	f.expect(f.do("GET", "/cargo/cargo-virtual/api/v1/crates?q=private-name", "key-a:ro", nil), http.StatusOK)
	f.expect(f.do("GET", "/go/go-local/sumdb/sum.golang.org/supported", "key-a:ro", nil), http.StatusNotFound)
	f.expect(f.do("GET", "/conan/conan-remote/v1/ping", "key-a:ro", nil), http.StatusOK) // SecureStor's own answer
	f.expect(f.do("GET", "/terraform/terraform-local/acme/vpc/aws/versions", "key-a:ro", nil), http.StatusNotFound)
	f.expect(f.do("GET", "/terraform/terraform-remote/vpc/aws/versions", "key-a:ro", nil), http.StatusNotFound)
	if len(remote.calls) != 0 {
		t.Errorf("the proxy was asked: %+v", remote.calls)
	}
}

// A public package must not take the place of a private one, not even with a version or file that
// the private one does not have.
func TestHostedNameKeepsPublicPackagesOut(t *testing.T) {
	f, remote := publicFixture(t)
	for format, name := range map[string]string{"conan": "ours", "model": "acme/ours", "go": "example.com/Team/ours", "cargo": "ours"} {
		repo := f.repo(format + "-local")
		f.mem.artifacts = append(f.mem.artifacts, &models.Artifact{ID: uuid.New(), TenantID: f.tenantA, RepositoryID: repo.ID, Name: name, Version: "1", Type: format})
	}
	for _, u := range []string{"/conan/conan-virtual/v2/conans/ours/9.9/_/_/latest", "/hf/model-virtual/api/models/acme/ours/revision/other", "/hf/model-virtual/acme/ours/resolve/main/extra.bin",
		"/go/go-virtual/example.com/!team/ours/@v/v9.9.9.zip", "/go/go-virtual/example.com/!team/ours/v2/@v/list", "/go/go-virtual/example.com/!team/ours/secret/@latest",
		"/go/go-virtual/sumdb/sum.golang.org/lookup/example.com/!team/ours@v1.0.0", "/go/go-virtual/sumdb/sum.golang.org/lookup/example.com/!team/ours/secret@v1.0.0",
		"/cargo/cargo-virtual/index/ou/rs/ours", "/cargo/cargo-virtual/api/v1/crates/Ours/9.9.9/download"} {
		f.expect(f.do("GET", u, "key-a:ro", nil), http.StatusNotFound)
	}
	f.expect(f.do("GET", "/conan/conan-virtual/v2/conans/search?q=ours*", "key-a:ro", nil), http.StatusOK)
	if len(remote.calls) != 0 {
		t.Errorf("the proxy was asked: %+v", remote.calls)
	}
}

func TestTerraformRemoteLinks(t *testing.T) {
	f, remote := publicFixture(t)
	repo := f.repo("terraform-remote")
	f.expect(f.do("GET", "/terraform/terraform-remote/acme/vpc/aws/1.0.0/download", "key-a:ro", nil), http.StatusOK)
	link := remote.link("registry.opentofu.org/modules/acme/vpc/aws/1.0.0/module.tar.gz")
	if !strings.HasPrefix(link, "/terraform/terraform-remote/-/files/registry.opentofu.org/modules/") {
		t.Fatalf("link %s", link)
	}
	remote.calls = nil
	f.expect(f.do("GET", link, "", nil), http.StatusOK) // without credentials
	if len(remote.calls) != 1 || remote.calls[0].tenant != repo.TenantID || remote.calls[0].path != "registry.opentofu.org/modules/acme/vpc/aws/1.0.0/module.tar.gz" {
		t.Errorf("calls %+v", remote.calls)
	}
	u, _ := url.Parse(link)
	for what, change := range map[string]func(url.Values){
		"tenant":     func(q url.Values) { q.Set("tenant", f.tenantB.String()) },
		"repository": func(q url.Values) { q.Set("repository", uuid.NewString()) },
		"expires":    func(q url.Values) { q.Set("expires", "99999999999") },
		"signature":  func(q url.Values) { q.Del("signature") },
	} {
		q := u.Query()
		change(q)
		if w := f.do("GET", u.Path+"?"+q.Encode(), "", nil); w.Code != http.StatusForbidden {
			t.Errorf("changed %s: %d", what, w.Code)
		}
	}
	if w := f.do("GET", strings.Replace(link, "vpc", "other", 1), "", nil); w.Code != http.StatusForbidden {
		t.Errorf("another file: %d", w.Code)
	}
	f.svc.TenantStatus = func(context.Context, uuid.UUID) (string, error) { return "suspended", nil }
	f.expect(f.do("GET", link, "", nil), http.StatusForbidden)
}
