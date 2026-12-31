package handlers

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/registry"
)

// upstreamFake is a registry with fixed answers.
type upstreamFake struct {
	url string
	mu  sync.Mutex
	// by path with query
	answers map[string]func(http.ResponseWriter)
	asked   map[string]int
}

func newUpstream(t *testing.T) *upstreamFake {
	u := &upstreamFake{answers: map[string]func(http.ResponseWriter){}, asked: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.RequestURI()
		u.mu.Lock()
		u.asked[key]++
		answer := u.answers[key]
		u.mu.Unlock()
		if answer == nil {
			http.NotFound(w, r)
			return
		}
		answer(w)
	}))
	t.Cleanup(srv.Close)
	u.url = srv.URL
	return u
}

func (u *upstreamFake) set(path, body string, headers ...string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.answers[path] = func(w http.ResponseWriter) {
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		_, _ = io.WriteString(w, body)
	}
}

func (u *upstreamFake) count(path string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.asked[path]
}

// remoteProxy serves like a remote repository's endpoint does.
func remoteProxy(t *testing.T, u *upstreamFake) *imageProxy {
	p := newImageProxy(t, unusedUpstream, strictPolicy)
	p.cfg.upstreams.conan, p.cfg.upstreams.huggingFace = u.url, u.url
	p.cfg.upstreams.terraform, p.cfg.upstreams.openTofu, p.cfg.upstreams.githubArchive = u.url, u.url+"/tofu", u.url+"/github"
	p.cfg.maxModelBytes = 1 << 20
	p.hostRules = buildProxyHostRules(p.cfg.upstreams)
	return p
}

func (p *imageProxy) remote(method, format, path string, tenant uuid.UUID) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	path, query, _ := strings.Cut(path, "?")
	c.Request = httptest.NewRequest(method, "/x?"+query, nil)
	c.Set(registry.RemoteLinkKey, registry.RemoteLink(func(path string) string { return "/files/" + path + "?signed=1" }))
	p.ServeRemote(c, format, path, "", tenant, uuid.New())
	c.Writer.WriteHeaderNow()
	return w
}

func (p *imageProxy) get(status int, format, path string, tenant uuid.UUID) string {
	p.t.Helper()
	w := p.remote("GET", format, path, tenant)
	if w.Code != status {
		p.t.Fatalf("%s: %d %s, want %d", path, w.Code, w.Body, status)
	}
	return w.Body.String()
}

func (p *imageProxy) lastScan() (string, map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.scans) == 0 {
		return "", nil
	}
	return p.scans[len(p.scans)-1], p.entries[len(p.entries)-1]
}

func hexSHA256(s string) string { d := sha256.Sum256([]byte(s)); return hex.EncodeToString(d[:]) }

func TestProxyConan(t *testing.T) {
	u := newUpstream(t)
	p := remoteProxy(t, u)
	tenant := uuid.New()
	const ref = "/v2/conans/zlib/1.3.1/_/_/"
	u.set(ref+"latest", `{"revision":"abc"}`)
	u.set("/v2/conans/search?q=zlib%2A", `{"results":["zlib/1.3.1@_/_"]}`)
	u.set(ref+"revisions/abc/files/conanfile.py", "class Zlib: pass", "X-Checksum-Sha256", hexSHA256("class Zlib: pass"))
	u.set(ref+"revisions/abc/files/conanmanifest.txt", "1\n")
	u.set(ref+"revisions/abc/packages/p1/revisions/r1/files/conan_package.tgz", "binary", "X-Checksum-Sha256", hexSHA256("other"))

	if got := p.get(200, "conan", ref+"latest", tenant); got != `{"revision":"abc"}` {
		t.Errorf("latest: %s", got)
	}
	if got := p.get(200, "conan", "v2/conans/search?q=zlib*", tenant); !strings.Contains(got, "zlib/1.3.1") {
		t.Errorf("search: %s", got)
	}
	p.get(200, "conan", ref+"revisions/abc/files/conanmanifest.txt", tenant)
	if n := p.scanCount(); n != 0 {
		t.Fatalf("%d scans of lists and text", n)
	}
	// The scan is told which library it is
	p.get(200, "conan", ref+"revisions/abc/files/conanfile.py", tenant)
	scan, files := p.lastScan()
	if scan != "conan zlib/1.3.1/_/_/revisions/abc/files/conanfile.py" || files["conanfile.py"] != "class Zlib: pass" || !strings.Contains(files["conan.lock"], `"zlib/1.3.1"`) {
		t.Errorf("scanned %s: %v", scan, files)
	}
	// Not what the server sent
	if got := p.get(502, "conan", ref+"revisions/abc/packages/p1/revisions/r1/files/conan_package.tgz", tenant); !strings.Contains(got, "integrity") {
		t.Errorf("damaged file: %s", got)
	}
	// A refusal is text, which Conan shows
	p.mu.Lock()
	p.found.Counts.Critical = 1
	p.mu.Unlock()
	if got := p.get(403, "conan", ref+"revisions/abc/files/conanfile.py", uuid.New()); !strings.HasPrefix(got, "download blocked by security policy: 1 critical") {
		t.Errorf("refusal: %s", got)
	}
	for _, path := range []string{"v2/conans/zlib/1.3.1/_/_/revisions/abc/files/other.txt", "v2/conans/zlib/1.3.1/_/_/revisions/a.b/files", "v2/conans/zlib/1.3.1/_/_/x", "v2/users/authenticate", "v2/conans/zlib"} {
		p.get(404, "conan", path, tenant)
	}
	p.get(400, "conan", "v2/conans/zl%ib/1/_/_/latest", tenant)
	p.get(400, "conan", "v2/conans/search?q=a%0Ab", tenant)
}

// repositoryArchive is what GitHub sends for a commit.
func repositoryArchive(files map[string]string) string {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, text := range files {
		_ = tw.WriteHeader(&tar.Header{Name: "repo-abc/" + name, Mode: 0o644, Size: int64(len(text)), Typeflag: tar.TypeReg})
		_, _ = io.WriteString(tw, text)
	}
	_, _ = tw.Close(), gz.Close()
	return buf.String()
}

func TestProxyTerraformModule(t *testing.T) {
	u := newUpstream(t)
	p := remoteProxy(t, u)
	tenant := uuid.New()
	commit := strings.Repeat("a", 40)
	u.set("/v1/modules/acme/vpc/aws/versions", `{"modules":[{"versions":[{"version":"1.0.0"}]}]}`)
	u.answers["/v1/modules/acme/vpc/aws/1.0.0/download"] = func(w http.ResponseWriter) {
		w.Header().Set("X-Terraform-Get", "git::https://github.com/acme/terraform-aws-vpc?ref="+commit)
		w.WriteHeader(http.StatusNoContent)
	}
	u.set("/github/acme/terraform-aws-vpc/tar.gz/"+commit, repositoryArchive(map[string]string{"main.tf": "# vpc"}))
	u.set("/tofu/v1/modules/acme/sub/aws/2.0.0/download", `{"location":"git::https://github.com/acme/infra//modules/sub?ref=v2.0.0"}`)
	u.set("/github/acme/infra/tar.gz/refs/tags/v2.0.0", repositoryArchive(map[string]string{"modules/sub/main.tf": "# sub"}))
	u.set("/v1/modules/acme/elsewhere/aws/1.0.0/download", "", "X-Terraform-Get", "https://example.com/module.zip")

	const module = "registry.terraform.io/modules/acme/vpc/aws/"
	p.get(200, "terraform", module+"versions", tenant)
	w := p.remote("GET", "terraform", module+"1.0.0/download", tenant)
	if got := w.Header().Get("X-Terraform-Get"); w.Code != 204 || got != "/files/"+module+"1.0.0/module.tar.gz?archive=tar.gz&signed=1" {
		t.Fatalf("%d %q %s", w.Code, got, w.Body)
	}
	if scan, _ := p.lastScan(); scan != "terraform "+module+"1.0.0/module.tar.gz" { // before the client asks for the file
		t.Errorf("scanned %q", scan)
	}
	gz, err := gzip.NewReader(strings.NewReader(p.get(200, "terraform", module+"1.0.0/module.tar.gz", tenant)))
	if err != nil {
		t.Fatal(err)
	}
	if h, err := tar.NewReader(gz).Next(); err != nil || h.Name != "main.tf" { // without GitHub's folder
		t.Errorf("first file %+v, %v", h, err)
	}

	const sub = "registry.opentofu.org/modules/acme/sub/aws/2.0.0/"
	if got := p.remote("GET", "terraform", sub+"download", tenant).Header().Get("X-Terraform-Get"); got != "/files/"+sub+"module.tar.gz//modules/sub?archive=tar.gz&signed=1" {
		t.Errorf("a module in a folder is at %q", got)
	}
	if got := p.get(502, "terraform", "registry.terraform.io/modules/acme/elsewhere/aws/1.0.0/download", tenant); !strings.Contains(got, "from GitHub only") {
		t.Errorf("module at another place: %s", got)
	}

	// The answer that Terraform shows has the reason
	p.mu.Lock()
	p.found.Counts.Critical = 3
	p.mu.Unlock()
	if got := p.get(403, "terraform", module+"1.0.0/download", uuid.New()); !strings.HasPrefix(got, `{"errors":["download blocked by security policy: 3 critical`) {
		t.Errorf("refusal: %s", got)
	}
	for _, path := range []string{"example.com/modules/a/b/c/versions", "registry.terraform.io/modules/a/b/versions", "registry.terraform.io/policies/a/b/versions",
		"registry.terraform.io/modules/a/b/c/x/download", "registry.terraform.io/modules/a/b/c/1.0.0/other", "registry.terraform.io/modules/a/b/c/1.0.0"} {
		p.get(404, "terraform", path, tenant)
	}
}

func TestProxyTerraformProvider(t *testing.T) {
	u := newUpstream(t)
	p := remoteProxy(t, u)
	tenant := uuid.New()
	const file = "terraform-provider-random_3.6.0_linux_amd64.zip"
	doc := map[string]any{"filename": file, "download_url": u.url + "/dl/" + file, "shasum": hexSHA256("program"), "shasums_url": u.url + "/dl/sums",
		"shasums_signature_url": u.url + "/dl/sums.sig", "signing_keys": map[string]any{"gpg_public_keys": []any{map[string]any{"key_id": "K"}}}}
	body, _ := json.Marshal(doc)
	u.set("/v1/providers/hashicorp/random/3.6.0/download/linux/amd64", string(body))
	u.set("/dl/"+file, "program")
	u.set("/dl/sums", "sums")

	const provider = "registry.terraform.io/providers/hashicorp/random/3.6.0/"
	var got map[string]any
	if err := json.Unmarshal([]byte(p.get(200, "terraform", provider+"download/linux/amd64", tenant)), &got); err != nil {
		t.Fatal(err)
	}
	if got["download_url"] != "/files/"+provider+"linux/amd64/"+file+"?signed=1" || got["shasums_url"] != "/files/"+provider+"linux/amd64/SHA256SUMS?signed=1" ||
		got["shasums_signature_url"] != "/files/"+provider+"linux/amd64/SHA256SUMS.sig?signed=1" || got["signing_keys"] == nil {
		t.Errorf("description: %v", got)
	}
	if s := p.get(200, "terraform", provider+"linux/amd64/SHA256SUMS", tenant); s != "sums" {
		t.Errorf("checksums: %q", s)
	}
	if s := p.get(200, "terraform", provider+"linux/amd64/"+file, tenant); s != "program" {
		t.Errorf("provider: %q", s)
	}
	if scan, _ := p.lastScan(); scan != "generic "+provider+"linux/amd64/"+file { // a program, not a module
		t.Errorf("scanned as %q", scan)
	}
	p.get(404, "terraform", provider+"linux/amd64/other.zip", tenant)

	u.set("/dl/"+file, "changed")
	p.InvalidateCacheKey("terraform:" + provider + "linux/amd64/" + file)
	p.get(502, "terraform", provider+"linux/amd64/"+file, tenant)
}

// Terraform asks for the headers, then at once for the file, before the scan's result is stored.
func TestOneScanForQuickRequests(t *testing.T) {
	u := newUpstream(t)
	p := remoteProxy(t, u)
	p.gateRecordScan = func(context.Context, uuid.UUID, string, downloadgate.Counts, bool, bool, string) error { return nil }
	const file = "v2/conans/zlib/1.3.1/_/_/revisions/abc/files/conanfile.py"
	u.set("/"+file, "x")
	tenant := uuid.New()
	for _, method := range []string{"HEAD", "GET"} {
		if w := p.remote(method, "conan", file, tenant); w.Code != 200 {
			t.Errorf("%s: %d", method, w.Code)
		}
	}
	if n := p.scanCount(); n != 1 {
		t.Errorf("%d scans", n)
	}
	p.get(200, "conan", file, uuid.New()) // another tenant has its own
	if n := p.scanCount(); n != 2 {
		t.Errorf("%d scans for two tenants", n)
	}
}

func TestParseTFSource(t *testing.T) {
	commit := strings.Repeat("0", 40)
	for in, want := range map[string]tfSource{
		"git::https://github.com/a/b?ref=" + commit:            {"/a/b", commit, ""},
		"git::https://github.com/a/b.git//x/y?ref=v1.0":        {"/a/b", "refs/tags/v1.0", "x/y"},
		"git::https://gitlab.com/a/b?ref=" + commit:            {},
		"git::ssh://git@github.com/a/b?ref=" + commit:          {},
		"git::https://github.com/a/b":                          {},
		"git::https://github.com/a/../b?ref=" + commit:         {},
		"git::https://github.com/a/b?ref=../../x":              {},
		"git::https://github.com/a/b//../../etc?ref=" + commit: {},
		"git::https://github.com.evil.com/a/b?ref=" + commit:   {},
		"git::https://user:pass@github.com/a/b?ref=" + commit:  {},
		"git::https://github.com/a/b/c?ref=" + commit:          {},
		"git::https://github.com/a/b?ref=v1%3Fx":               {},
	} {
		if got, err := parseTFSource(in); got != want || (err != nil) != (want == tfSource{}) {
			t.Errorf("%s: %+v, %v", in, got, err)
		}
	}
}

func TestProxyHuggingFace(t *testing.T) {
	u := newUpstream(t)
	p := remoteProxy(t, u)
	tenant := uuid.New()
	commit := strings.Repeat("c", 40)
	config := `{"a":1}`
	oid := fmt.Sprintf("%x", sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s", len(config), config))))
	describe := func(gated string) string {
		return fmt.Sprintf(`{"sha":%q,"gated":%s,"siblings":[{"rfilename":"config.json","blobId":%q,"size":%d},
			{"rfilename":"sub dir/weights.bin","blobId":%q,"size":7,"lfs":{"sha256":%q,"size":7,"pointerSize":120}}]}`,
			commit, gated, oid, len(config), strings.Repeat("d", 40), hexSHA256("weights"))
	}
	u.set("/api/models/acme/m/revision/main?blobs=true", describe("false"))
	u.set("/api/models/acme/m/revision/"+commit+"?blobs=true", describe("false"))
	u.set("/api/models/acme/m/revision/refs%2Fpr%2F1?blobs=true", describe("false"))
	u.set("/api/models/acme/gated/revision/main?blobs=true", describe(`"manual"`))
	u.set("/acme/m/resolve/"+commit+"/config.json", config)
	weights := "/acme/m/resolve/" + commit + "/sub%20dir/weights.bin"
	u.set(weights, "weights", "X-Xet-Hash", "x")

	const m = "acme%2Fm"
	if got := p.get(200, "model", m+"/info/main", tenant); !strings.Contains(got, commit) {
		t.Errorf("info: %s", got)
	}
	p.get(200, "model", m+"/info/refs%2Fpr%2F1", tenant)
	if got := p.get(200, "model", m+"/tree/main/sub%20dir", tenant); !strings.Contains(got, `"path":"sub dir/weights.bin"`) || strings.Contains(got, "config.json") {
		t.Errorf("tree: %s", got)
	}

	// The question before a download is answered without the file
	w := p.remote("HEAD", "model", m+"/resolve/main/sub%20dir/weights.bin", tenant)
	if h := w.Header(); w.Code != 200 || h.Get("X-Repo-Commit") != commit || h.Get("ETag") != `"`+hexSHA256("weights")+`"` || h.Get("Content-Length") != "7" || h.Get("X-Xet-Hash") != "" {
		t.Errorf("HEAD: %d %v", w.Code, h)
	}
	if n := u.count(weights); n != 0 || p.scanCount() != 0 {
		t.Errorf("HEAD downloaded the file %d times", n)
	}

	w = p.remote("GET", "model", m+"/resolve/main/sub%20dir/weights.bin", tenant)
	if h := w.Header(); w.Code != 200 || w.Body.String() != "weights" || h.Get("ETag") != `"`+hexSHA256("weights")+`"` || h.Get("Cache-Control") != "no-cache" {
		t.Fatalf("GET: %d %s %v", w.Code, w.Body, h)
	}
	if scan, _ := p.lastScan(); scan != "model acme/m/resolve/"+commit+"/sub dir/weights.bin" {
		t.Errorf("scanned %q", scan)
	}
	// By commit it is the same file, which stays the same
	w = p.remote("GET", "model", m+"/resolve/"+commit+"/sub%20dir/weights.bin", tenant)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") || u.count(weights) != 1 {
		t.Errorf("by commit: %d %v, downloaded %d times", w.Code, w.Header(), u.count(weights))
	}
	if got := p.get(200, "model", m+"/resolve/main/config.json", tenant); got != config || p.scanCount() != 1 {
		t.Errorf("config: %s, %d scans", got, p.scanCount())
	}

	for path, code := range map[string]string{
		"acme%2Fnone/info/main":                 "RevisionNotFound",
		m + "/resolve/main/none.bin":            "EntryNotFound",
		m + "/tree/main/none":                   "EntryNotFound",
		"acme%2Fgated/resolve/main/config.json": "GatedRepo",
		"acme%2F..%2F..%2Fx/info/main":          "RepoNotFound",
	} {
		if w := p.remote("GET", "model", path, tenant); w.Code < 400 || w.Header().Get("X-Error-Code") != code {
			t.Errorf("%s: %d %q %s", path, w.Code, w.Header().Get("X-Error-Code"), w.Body)
		}
	}
	p.get(400, "model", m+"/resolve/main/..%2Fx/..", tenant)
	for _, name := range []string{"a%2F..", "a..b", "a%2Fb%2Fc", "a%3Fx", "a%40evil.example", "%2Fevil.example"} {
		p.get(404, "model", name+"/info/main", tenant)
	}

	// Damaged on the way, small and large
	for path, key := range map[string]string{"/config.json": "config.json", "/sub%20dir/weights.bin": "sub dir/weights.bin"} {
		u.set("/acme/m/resolve/"+commit+path, "damaged")
		p.InvalidateCacheKey("model:acme/m/resolve/" + commit + "/" + key)
		p.get(502, "model", m+"/resolve/main"+path, tenant)
	}
}

func TestProxyRefusesModel(t *testing.T) {
	u := newUpstream(t)
	p := remoteProxy(t, u)
	commit, text := strings.Repeat("c", 40), "a,b\n"
	oid := fmt.Sprintf("%x", sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s", len(text), text))))
	u.set("/api/datasets/d/revision/main?blobs=true", fmt.Sprintf(`{"sha":%q,"gated":false,"siblings":[{"rfilename":"x.json","blobId":%q,"size":%d}]}`, commit, oid, len(text)))
	u.set("/datasets/d/resolve/"+commit+"/x.json", text)
	p.found.Counts.Critical = 1
	w := p.remote("GET", "dataset", "d/resolve/main/x.json", uuid.New())
	if w.Code != 403 || !strings.Contains(w.Header().Get("X-Error-Message"), "1 critical") { // the header is what the client shows
		t.Errorf("%d %v %s", w.Code, w.Header(), w.Body)
	}
}

func TestSoonDoesNotWaitForASlowScan(t *testing.T) {
	u := newUpstream(t)
	p := remoteProxy(t, u)
	u.set("/file", "x")
	release := make(chan struct{})
	scan := p.scanFile
	p.scanFile = func(ctx context.Context, typ, name, file string) (proxyScanResult, error) {
		<-release
		return scan(ctx, typ, name, file)
	}
	tenant := uuid.New()
	spec := func() *proxySpec {
		return &proxySpec{artifactType: "terraform", artifactPath: "a.tar.gz", remoteURL: u.url + "/file", maxBytes: 10}
	}
	p.found.Counts.Critical = 1
	if v := p.soon(tenant, spec(), 20*time.Millisecond); v.Blocked {
		t.Error("an answer before the scan ended")
	}
	close(release)
	if v := p.soon(tenant, spec(), 5*time.Second); !v.Blocked {
		t.Error("not blocked after the scan")
	}
}
