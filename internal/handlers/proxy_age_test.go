package handlers

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/downloadgate"
)

// ageProxy is a proxy where new versions wait three days. ago makes a date in a registry's format.
func ageProxy(t *testing.T, change func(*downloadgate.Policy)) (*upstreamFake, *imageProxy, func(days int, format string) string) {
	u := newUpstream(t)
	p := remoteProxy(t, u)
	p.SetDownloadGate(downloadgate.New(nil, waiting(change)))
	return u, p, func(days int, format string) string {
		return time.Now().Add(-time.Duration(days)*24*time.Hour - time.Hour).UTC().Format(format)
	}
}

func TestNewConanRevisionsWait(t *testing.T) {
	u, p, ago := ageProxy(t, func(p *downloadgate.Policy) { p.Exceptions = []string{"conan:ours"} })
	tenant := uuid.New()
	revisions := func(list ...string) string { // name, days ago
		out := []string{}
		for i := 0; i+1 < len(list); i += 2 {
			var days int
			_, _ = fmt.Sscan(list[i+1], &days)
			out = append(out, fmt.Sprintf(`{"revision":%q,"time":%q}`, list[i], ago(days, conanTime)))
		}
		return `{"revisions":[` + strings.Join(out, ",") + `]}`
	}
	const zlib, pkg = "/v2/conans/zlib/1.3.1/_/_/", "revisions/old/packages/p1/"
	u.set(zlib+"latest", `{"revision":"new"}`)
	u.set(zlib+"revisions", revisions("new", "0", "old", "10", "older", "20"))
	u.set(zlib+pkg+"latest", `{"revision":"b2"}`)
	u.set(zlib+pkg+"revisions", revisions("b2", "1"))
	for _, r := range []string{"new", "old"} {
		u.set(zlib+"revisions/"+r+"/files/conanfile.py", r)
	}
	u.set(zlib+pkg+"revisions/b2/files/conan_package.tgz", "binary")

	if got := p.get(200, "conan", zlib+"latest", tenant); !strings.Contains(got, `"revision":"old"`) {
		t.Errorf("latest: %s", got)
	}
	got := p.get(200, "conan", zlib+"revisions", tenant)
	if strings.Contains(got, `"new"`) || strings.Index(got, `"old"`) > strings.Index(got, `"older"`) {
		t.Errorf("revisions: %s", got)
	}
	p.get(200, "conan", zlib+"revisions/old/files/conanfile.py", tenant)
	if got := p.get(403, "conan", zlib+"revisions/new/files/conanfile.py", tenant); !strings.Contains(got, "zlib 1.3.1 is too new") {
		t.Errorf("refusal: %s", got)
	}
	if n := u.count(zlib + "revisions/new/files/conanfile.py"); n != 0 {
		t.Errorf("a refused file was downloaded %d times", n)
	}
	// An old recipe with a new binary: Conan can build it
	if got := p.get(404, "conan", zlib+pkg+"latest", tenant); !strings.Contains(got, "the binary of zlib 1.3.1 is too new") {
		t.Errorf("binary: %s", got)
	}
	p.get(403, "conan", zlib+pkg+"revisions/b2/files/conan_package.tgz", tenant)

	// Nothing that is old enough
	const fresh = "/v2/conans/fresh/1.0/_/_/"
	u.set(fresh+"latest", `{"revision":"a"}`)
	u.set(fresh+"revisions", revisions("a", "1"))
	if got := p.get(403, "conan", fresh+"latest", tenant); !strings.Contains(got, "fresh 1.0 is too new") {
		t.Errorf("latest of a new library: %s", got)
	}
	// An exception, and a server whose dates cannot be read
	const ours = "/v2/conans/ours/1.0/_/_/"
	u.set(ours+"latest", `{"revision":"a"}`)
	u.set(ours+"revisions", revisions("a", "0"))
	u.set(ours+"revisions/a/files/conanfile.py", "x")
	if got := p.get(200, "conan", ours+"latest", tenant); got != `{"revision":"a"}` {
		t.Errorf("exception: %s", got)
	}
	p.get(200, "conan", ours+"revisions/a/files/conanfile.py", tenant)
	const undated = "/v2/conans/undated/1.0/_/_/"
	u.set(undated+"latest", `{"revision":"a"}`)
	u.set(undated+"revisions/a/files/conanfile.py", "x")
	p.get(200, "conan", undated+"latest", tenant)
	if got := p.get(403, "conan", undated+"revisions/a/files/conanfile.py", tenant); !strings.Contains(got, "could not be read") {
		t.Errorf("no date: %s", got)
	}
}

func TestNewModelCommitsWait(t *testing.T) {
	u, p, ago := ageProxy(t, nil)
	tenant := uuid.New()
	head, old := strings.Repeat("a", 40), strings.Repeat("b", 40)
	describe := func(name, revision, commit string, days int) {
		u.set("/api/models/"+name+"/revision/"+revision+"?blobs=true", fmt.Sprintf(`{"sha":%q,"lastModified":%q,"siblings":[{"rfilename":"w.bin","blobId":%q,"size":1,"lfs":{"sha256":%q,"size":1}}]}`,
			commit, ago(days, time.RFC3339), strings.Repeat("d", 40), hexSHA256(commit[:1])))
		u.set("/"+name+"/resolve/"+commit+"/w.bin", commit[:1])
	}
	describe("acme/m", "main", head, 0)
	describe("acme/m", "v2", head, 0)
	describe("acme/m", head, head, 0)
	describe("acme/m", old, old, 10)
	u.set("/api/models/acme/m/refs", `{"branches":[{"name":"main"}],"tags":[{"name":"v2"}]}`)
	u.set("/api/models/acme/m/commits/main", fmt.Sprintf(`[{"id":%q,"date":%q},{"id":%q,"date":%q}]`, head, ago(0, time.RFC3339), old, ago(10, time.RFC3339)))

	const m = "acme%2Fm"
	// Everything about the branch is from one commit
	w := p.remote("GET", "model", m+"/info/main", tenant)
	if w.Code != 200 || !strings.Contains(w.Body.String(), old) || w.Header().Get(headerWithheld) != head {
		t.Errorf("info: %d %v %s", w.Code, w.Header(), w.Body)
	}
	w = p.remote("GET", "model", m+"/resolve/main/w.bin", tenant)
	if w.Code != 200 || w.Body.String() != "b" || w.Header().Get("X-Repo-Commit") != old {
		t.Errorf("branch: %d %v %s", w.Code, w.Header(), w.Body)
	}
	for _, revision := range []string{head, "v2"} { // another commit would not be that release
		if got := p.get(403, "model", m+"/resolve/"+revision+"/w.bin", tenant); !strings.Contains(got, "is too new") {
			t.Errorf("%s: %s", revision, got)
		}
	}
	if n := u.count("/acme/m/resolve/" + head + "/w.bin"); n != 0 {
		t.Errorf("a refused file was downloaded %d times", n)
	}
	// A model without an older commit
	only := strings.Repeat("c", 40)
	describe("acme/new", "main", only, 1)
	describe("acme/new", only, only, 1)
	u.set("/api/models/acme/new/refs", `{"branches":[{"name":"main"}]}`)
	u.set("/api/models/acme/new/commits/main", fmt.Sprintf(`[{"id":%q,"date":%q}]`, only, ago(1, time.RFC3339)))
	p.get(200, "model", "acme%2Fnew/info/main", tenant)
	p.get(403, "model", "acme%2Fnew/resolve/main/w.bin", tenant)

	excepted := remoteProxy(t, u)
	excepted.SetDownloadGate(downloadgate.New(nil, waiting(func(p *downloadgate.Policy) { p.Exceptions = []string{"model:acme/*"} })))
	if w := excepted.remote("GET", "model", m+"/resolve/main/w.bin", tenant); w.Code != 200 || w.Body.String() != "a" {
		t.Errorf("exception: %d %s", w.Code, w.Body)
	}
}

func TestNewTerraformVersionsWait(t *testing.T) {
	u, p, ago := ageProxy(t, nil)
	tenant := uuid.New()
	dated := func(kind string) string {
		return fmt.Sprintf(`{"included":[{"type":%[1]q,"attributes":{"version":"1.0.0","published-at":%[2]q}},{"type":%[1]q,"attributes":{"version":"1.1.0","published-at":%[3]q}}]}`,
			kind+"-versions", ago(10, time.RFC3339), ago(0, time.RFC3339))
	}
	u.set("/v1/modules/acme/vpc/aws/versions", `{"modules":[{"source":"acme/vpc/aws","versions":[{"version":"1.0.0"},{"version":"1.1.0"},{"version":"1.2.0"}]}]}`)
	u.set("/v2/modules/acme/vpc/aws?include=module-versions", dated("module"))
	u.set("/v1/providers/acme/cloud/versions", `{"versions":[{"version":"1.0.0","protocols":["5.0"]},{"version":"1.1.0","protocols":["5.0"]}]}`)
	u.set("/v2/providers/acme/cloud?include=provider-versions", dated("provider"))
	u.set("/tofu/v1/modules/Acme/vpc/aws/versions", fmt.Sprintf(`{"modules":[{"versions":[{"version":"1.1.0","discovered":%q},{"version":"1.0.0","discovered":%q}]}]}`, ago(10, time.RFC3339Nano), ago(0, time.RFC3339Nano)))
	u.set("/tofu/v1/providers/acme/cloud/versions", fmt.Sprintf(`{"versions":[{"version":"1.1.0","discovered":%q},{"version":"1.0.0","discovered":%q}]}`, ago(10, time.RFC3339Nano), ago(0, time.RFC3339Nano)))

	for path, want := range map[string][2]string{ // what stays, and what does not
		"registry.terraform.io/modules/acme/vpc/aws/versions": {`"1.0.0"`, `"1.1.0"`},
		"registry.terraform.io/providers/acme/cloud/versions": {`"1.0.0"`, `"1.1.0"`},
		"registry.opentofu.org/modules/Acme/vpc/aws/versions": {`"1.1.0"`, `"1.0.0"`}, // its own dates
		"registry.opentofu.org/providers/acme/cloud/versions": {`"1.1.0"`, `"1.0.0"`},
	} {
		if got := p.get(200, "terraform", path, tenant); !strings.Contains(got, want[0]) || strings.Contains(got, want[1]) || strings.Contains(got, "1.2.0") {
			t.Errorf("%s: %s", path, got)
		}
	}

	// A module by its version: Terraform shows the reason of this answer
	commit := strings.Repeat("a", 40)
	for _, v := range []string{"1.0.0", "1.1.0"} {
		u.set("/v1/modules/acme/vpc/aws/"+v+"/download", "", "X-Terraform-Get", "git::https://github.com/acme/vpc?ref="+commit)
	}
	u.set("/github/acme/vpc/tar.gz/"+commit, repositoryArchive(map[string]string{"main.tf": ""}))
	const module = "registry.terraform.io/modules/acme/vpc/aws/"
	if w := p.remote("GET", "terraform", module+"1.0.0/download", tenant); w.Code != http.StatusNoContent {
		t.Errorf("old module: %d %s", w.Code, w.Body)
	}
	if got := p.get(403, "terraform", module+"1.1.0/download", tenant); !strings.Contains(got, "acme/vpc/aws 1.1.0 is too new") {
		t.Errorf("new module: %s", got)
	}
	p.get(403, "terraform", module+"1.1.0/module.tar.gz", tenant)

	const file = "terraform-provider-cloud_1.1.0_linux_amd64.zip"
	u.set("/v1/providers/acme/cloud/1.1.0/download/linux/amd64", fmt.Sprintf(`{"filename":%q,"download_url":%q,"shasum":%q}`, file, u.url+"/dl", hexSHA256("x")))
	u.set("/dl", "x")
	if got := p.get(403, "terraform", "registry.terraform.io/providers/acme/cloud/1.1.0/linux/amd64/"+file, tenant); !strings.Contains(got, "acme/cloud 1.1.0 is too new") || u.count("/dl") != 0 {
		t.Errorf("new provider: %s, downloaded %d times", got, u.count("/dl"))
	}
}

// Without a minimum age, or with a policy that only warns, the answers are those of the registries.
func TestOtherFormatsDoNotWaitByDefault(t *testing.T) {
	for name, change := range map[string]func(*downloadgate.Policy){
		"no age": func(p *downloadgate.Policy) { p.MinAge = 0 },
		"warn":   func(p *downloadgate.Policy) { p.Mode = downloadgate.ModeWarn },
	} {
		u, p, ago := ageProxy(t, change)
		const zlib = "/v2/conans/zlib/1.3.1/_/_/"
		u.set(zlib+"latest", `{"revision":"new"}`)
		u.set(zlib+"revisions", fmt.Sprintf(`{"revisions":[{"revision":"new","time":%q}]}`, ago(0, conanTime)))
		u.set(zlib+"revisions/new/files/conanfile.py", "x")
		if got := p.get(200, "conan", zlib+"latest", uuid.New()); got != `{"revision":"new"}` {
			t.Errorf("%s: %s", name, got)
		}
		w := p.remote("GET", "conan", zlib+"revisions/new/files/conanfile.py", uuid.New())
		if warned := strings.Contains(w.Header().Get("X-SecureStor-Policy-Warning"), "too new"); w.Code != 200 || warned != (name == "warn") {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
	}
}
