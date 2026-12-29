package registry

import (
	"archive/tar"
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/conan"
	"github.com/securestor/securestor/internal/models"
)

const (
	conanRev  = "f52e03ae3d251dec704634230cd806a2"
	conanPkg  = "b647c43bfefae3f830561ca202b6cfd935b56205"
	conanPrev = "6b307bbcbae23635c4006543ffdbf3ef"
	zlibURL   = "cpp/v2/conans/zlib/1.3.1/_/_"
	zlibRev   = zlibURL + "/revisions/" + conanRev
	zlibPkg   = zlibRev + "/packages/" + conanPkg + "/revisions/" + conanPrev
)

func conanFixture(t *testing.T) *fixture {
	f := newFixture(t)
	f.mem.repos = append(f.mem.repos,
		&models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "cpp", Type: "conan", RepositoryType: "local"},
		&models.Repository{ID: uuid.New(), TenantID: f.tenantB, Name: "cpp", Type: "conan", RepositoryType: "local"},
	)
	f.svc.RegisterConan(f.router)
	return f
}

func (f *fixture) conanDo(method, path, key, body string, headers ...string) *httptest.ResponseRecorder {
	if key != "" {
		headers = append(headers, "Authorization", "Bearer "+key)
	}
	return f.do(method, "/conan/"+path, "", strings.NewReader(body), headers...)
}

func (f *fixture) conanPut(path, body string, status int) *httptest.ResponseRecorder {
	f.t.Helper()
	sum := sha1.Sum([]byte(body))
	return f.expect(f.conanDo("PUT", path, "key-a:rw", body, "X-Checksum-Sha1", hex.EncodeToString(sum[:])), status)
}

func (f *fixture) conanGet(path string) string {
	f.t.Helper()
	return f.expect(f.conanDo("GET", path, "key-a:ro", ""), 200).Body.String()
}

const conanRecipe = "from conan import ConanFile\n\nclass Z(ConanFile):\n    name = \"zlib\"\n    license = \"Zlib\"\n    description = \"A compression library\"\n"

func (f *fixture) conanZlib() {
	f.t.Helper()
	f.conanPut(zlibRev+"/files/conan_export.tgz", "export", 201)
	f.conanPut(zlibRev+"/files/conanfile.py", conanRecipe, 201)
	f.conanPut(zlibRev+"/files/conanmanifest.txt", "1700000000\nconanfile.py: aa\n", 201)
	f.conanPut(zlibPkg+"/files/conan_package.tgz", "binary", 201)
	f.conanPut(zlibPkg+"/files/conaninfo.txt", "[settings]\nos=Linux\n[requires]\nbzip2/1.0.8#ab:cd\nxz_utils/5.Y.Z\n", 201)
	f.conanPut(zlibPkg+"/files/conanmanifest.txt", "1700000000\nlib/libz.a: bb\n", 201)
}

func TestConanPublishAndRead(t *testing.T) {
	f := conanFixture(t)
	f.conanPut(zlibRev+"/files/conanfile.py", conanRecipe, 201)
	f.expect(f.conanDo("GET", zlibURL+"/latest", "key-a:ro", ""), 404) // not before the manifest
	if len(f.mem.blobs) != 0 || len(f.scanned) != 0 {
		t.Fatal("an unfinished upload is stored")
	}
	f.conanZlib()
	if len(f.scanned) != 2 || f.scanned[0].Name != "zlib" || f.scanned[0].Version != "1.3.1#"+conanRev ||
		f.scanned[1].Version != "1.3.1#"+conanRev+":"+conanPkg+"#"+conanPrev {
		t.Fatalf("scanned = %+v", f.scanned)
	}
	if m := f.scanned[0].Metadata; m["license"] != "Zlib" || m["description"] != "A compression library" || m["purl"] != "pkg:conan/zlib@1.3.1" {
		t.Errorf("metadata = %v", m)
	}
	if left, _ := os.ReadDir(f.svc.UploadDir); len(left) != 0 {
		t.Errorf("%d uploaded files are left", len(left))
	}

	if got := f.conanGet(zlibPkg + "/files"); got != `{"files":{"conan_package.tgz":{},"conaninfo.txt":{},"conanmanifest.txt":{}}}` {
		t.Errorf("files = %s", got)
	}
	for file, want := range map[string]string{"/files/conan_package.tgz": "binary", "/files/conanmanifest.txt": "1700000000\nlib/libz.a: bb\n"} {
		if got := f.conanGet(zlibPkg + file); got != want {
			t.Errorf("%s = %q", file, got)
		}
	}
	if got := f.conanGet(zlibRev + "/files/conanfile.py"); got != conanRecipe {
		t.Errorf("conanfile.py = %q", got)
	}
	f.expect(f.conanDo("GET", zlibRev+"/files/conan.lock", "key-a:ro", ""), 404) // only for the scan
	w := f.expect(f.conanDo("GET", zlibPkg+"/files/conan_package.tgz", "key-a:ro", "", "Range", "bytes=2-3"), 206)
	if w.Body.String() != "na" {
		t.Errorf("range = %q", w.Body)
	}

	var latest struct{ Revision, Time string }
	for path, want := range map[string]string{zlibURL + "/latest": conanRev, zlibRev + "/packages/" + conanPkg + "/latest": conanPrev} {
		if err := json.Unmarshal([]byte(f.conanGet(path)), &latest); err != nil || latest.Revision != want || latest.Time == "" {
			t.Errorf("%s = %+v, %v", path, latest, err)
		}
	}
	if got := f.conanGet(zlibRev + "/search"); !strings.Contains(got, `"`+conanPkg+`":{"content":"[settings]\nos=Linux`) {
		t.Errorf("packages = %s", got)
	}

	// The stored file is one tar, with the lock file that the scan reads
	blob, err := f.mem.OpenBlob(t.Context(), f.mem.repos[len(f.mem.repos)-2], f.scanned[1].Metadata["storage_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(io.NewSectionReader(blob, 0, blob.Size()))
	var names []string
	for h, err := tr.Next(); err == nil; h, err = tr.Next() {
		names = append(names, h.Name)
		if data, _ := io.ReadAll(tr); h.Name == "conan.lock" && (!bytes.Contains(data, []byte(`"zlib/1.3.1"`)) || !bytes.Contains(data, []byte(`"bzip2/1.0.8"`)) || bytes.Contains(data, []byte("xz_utils"))) {
			t.Errorf("lock = %s", data)
		}
	}
	if got := strings.Join(names, " "); got != "conan.lock conanmanifest.txt conaninfo.txt conan_package.tgz" {
		t.Errorf("tar = %s", got)
	}
}

func TestConanRevisionsAndSearch(t *testing.T) {
	f := conanFixture(t)
	f.conanZlib()
	const second = zlibURL + "/revisions/aaaa"
	f.conanPut(second+"/files/conanfile.py", conanRecipe+"#2", 201)
	f.conanPut(second+"/files/conanmanifest.txt", "1\nconanfile.py: cc\n", 201)
	if got := f.conanGet(zlibURL + "/revisions"); strings.Index(got, "aaaa") < 0 || strings.Index(got, "aaaa") > strings.Index(got, conanRev) {
		t.Errorf("revisions = %s", got)
	}
	if got := f.conanGet(zlibURL + "/latest"); !strings.Contains(got, `"aaaa"`) {
		t.Errorf("latest = %s", got)
	}
	if got := f.conanGet(zlibURL + "/search"); got != "{}" { // the latest revision has no packages
		t.Errorf("packages = %s", got)
	}
	const fmtRev = "cpp/v2/conans/fmt/11.0/acme/stable/revisions/bb"
	f.conanPut(fmtRev+"/files/conanfile.py", "x", 201)
	f.conanPut(fmtRev+"/files/conanmanifest.txt", "1\n", 201)
	for q, want := range map[string]string{
		"*":            `{"results":["fmt/11.0@acme/stable","zlib/1.3.1"]}`,
		"zlib":         `{"results":["zlib/1.3.1"]}`,
		"zlib/*":       `{"results":["zlib/1.3.1"]}`,
		"ZL*":          `{"results":["zlib/1.3.1"]}`,
		"zl":           `{"results":[]}`,
		"fmt/1?.0@*":   `{"results":["fmt/11.0@acme/stable"]}`,
		"zlib/1.3.1|x": `{"results":[]}`,
		"(":            `{"results":[]}`,
	} {
		w := f.expect(f.conanDo("GET", "cpp/v2/conans/search?q="+url.QueryEscape(q), "key-a:ro", ""), 200)
		if w.Body.String() != want {
			t.Errorf("search %s = %s", q, w.Body)
		}
	}
	if got := f.conanGet("cpp/v2/conans/search?q=ZL*&ignorecase=False"); got != `{"results":[]}` {
		t.Errorf("exact case = %s", got)
	}
}

func TestConanImmutable(t *testing.T) {
	f := conanFixture(t)
	f.conanZlib()
	blobs := len(f.mem.blobs)
	// conan upload --force of the same package, exported at another time
	f.conanPut(zlibPkg+"/files/conan_package.tgz", "binary, packed again", 200)
	f.conanPut(zlibPkg+"/files/conanmanifest.txt", "1800000000\nlib/libz.a: bb\n", 200)
	if got := f.conanGet(zlibPkg + "/files/conan_package.tgz"); got != "binary" {
		t.Errorf("package = %q", got)
	}
	if w := f.conanPut(zlibPkg+"/files/conanmanifest.txt", "1800000000\nlib/libz.a: evil\n", 400); !strings.Contains(w.Body.String(), "immutable") {
		t.Errorf("other content: %s", w.Body)
	}
	if len(f.mem.blobs) != blobs || len(f.scanned) != 2 {
		t.Error("a refused upload changed something")
	}
	f.expect(f.conanDo("DELETE", zlibRev, "key-a:rw", ""), 405)
}

func TestConanMetadata(t *testing.T) {
	f := conanFixture(t)
	f.conanPut(zlibRev+"/files/metadata/logs/build.log", "early", 400)
	f.conanZlib()
	blobs := len(f.mem.blobs)
	f.conanPut(zlibPkg+"/files/metadata/logs/build.log", "one", 201)
	f.conanPut(zlibPkg+"/files/metadata/sign/a.sig", "sig", 201)
	f.conanPut(zlibPkg+"/files/metadata/logs/build.log", "two", 201)
	f.conanPut(zlibPkg+"/files/metadata/logs/build.log", "two", 200)
	for file, want := range map[string]string{"metadata/logs/build.log": "two", "metadata/sign/a.sig": "sig", "conan_package.tgz": "binary"} {
		if got := f.conanGet(zlibPkg + "/files/" + file); got != want {
			t.Errorf("%s = %q", file, got)
		}
	}
	if len(f.mem.blobs) != blobs {
		t.Errorf("%d stored files, want %d", len(f.mem.blobs), blobs)
	}
	if got := f.conanGet(zlibRev + "/search"); !strings.Contains(got, "os=Linux") {
		t.Errorf("the settings are lost: %s", got)
	}
	for _, bad := range []string{"metadata/", "metadata/../x", "metadata//x", "conan.lock", "other.txt", "conan_export.tgz", "conan_package.zip"} {
		if w := f.conanDo("PUT", zlibPkg+"/files/"+bad, "key-a:rw", "x"); w.Code != 400 && w.Code != 404 {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
}

func TestConanAccessAndErrors(t *testing.T) {
	f := conanFixture(t)
	if w := f.expect(f.conanDo("GET", "cpp/v1/ping", "", ""), 401); !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Basic ") {
		t.Error("no challenge")
	}
	if w := f.expect(f.conanDo("GET", "cpp/v1/ping", "key-a:ro", ""), 200); w.Header().Get("X-Conan-Server-Capabilities") != "revisions" {
		t.Error("no capabilities")
	}
	if got := f.expect(f.do("GET", "/conan/cpp/v2/users/authenticate", "key-a:ro", nil), 200).Body.String(); got != "key-a:ro" {
		t.Errorf("token = %q", got)
	}
	f.expect(f.do("GET", "/conan/cpp/v2/users/authenticate", "wrong:key", nil), 401)
	if w := f.expect(f.do("GET", "/conan/cpp/v2/users/authenticate", "password", nil), 401); !strings.Contains(w.Body.String(), "API key") {
		t.Errorf("password: %s", w.Body)
	}
	f.expect(f.conanDo("PUT", zlibRev+"/files/conanfile.py", "", "x"), 401)
	f.expect(f.conanDo("PUT", zlibRev+"/files/conanfile.py", "key-a:ro", "x"), 403)
	if w := f.expect(f.conanDo("PUT", zlibRev+"/files/conanfile.py", "key-a:rw", "x", "X-Checksum-Sha1", strings.Repeat("0", 40)), 400); !strings.Contains(w.Body.String(), "damaged") {
		t.Errorf("checksum: %s", w.Body)
	}
	f.conanPut(zlibRev+"/files/conanmanifest.txt", "1\n", 400) // without a recipe
	if w := f.conanPut(zlibRev+"/files/conan_sources.tgz", strings.Repeat("x", 1<<20+1), 400); !strings.Contains(w.Body.String(), "REGISTRY_MAX_BLOB_MB") {
		t.Errorf("too large: %s", w.Body)
	}
	f.conanPut(zlibPkg+"/files/conaninfo.txt", "[settings]\n", 201)
	f.conanPut(zlibPkg+"/files/conanmanifest.txt", "1\n", 400) // without an archive
	f.conanPut(zlibPkg+"/files/conan_package.tzst", "p", 201)
	if w := f.conanPut(zlibPkg+"/files/conanmanifest.txt", "1\n", 400); !strings.Contains(w.Body.String(), "recipe before") {
		t.Errorf("without a recipe: %s", w.Body)
	}
	if n := len(f.mem.blobs); n != 0 {
		t.Errorf("%d files stored by refused requests", n)
	}
	f.conanZlib()
	f.expect(f.conanDo("GET", zlibURL+"/latest", "key-b:rw", ""), 404) // another tenant
	for _, p := range []string{"cpp/v2/conans/zlib/1.3.1/_/_", zlibURL + "/latest/x", "cpp/v2/conans/none/1.0/_/_/latest", zlibURL + "/revisions/zz/files", zlibURL + "/revisions/zz/search", zlibRev + "/files/none", "cpp/v1/conans/search", "js/v1/ping"} {
		f.expect(f.conanDo("GET", p, "key-a:ro", ""), 404)
	}
	f.expect(f.conanDo("GET", "cpp/v2/conans/a%20b/1/_/_/latest", "key-a:ro", ""), 400)
	f.blocked["zlib@"+f.scanned[1].Version] = true
	if w := f.expect(f.conanDo("GET", zlibPkg+"/files/conan_package.tgz", "key-a:ro", ""), 403); w.Header().Get("X-SecureStor-Policy") != "blocked" {
		t.Error("no policy header")
	}
	f.expect(f.conanDo("GET", zlibRev+"/files/conanfile.py", "key-a:ro", ""), 200)
}

func TestConanVirtual(t *testing.T) {
	f := conanFixture(t)
	hosted := f.repo("cpp")
	all := &models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "cppall", Type: "conan", RepositoryType: "virtual"}
	f.mem.repos = append(f.mem.repos, all)
	f.svc.Virtual = &fakeVirtual{
		members: map[uuid.UUID][]*models.Repository{all.ID: {hosted}},
		deploy:  map[uuid.UUID]*models.Repository{all.ID: hosted},
	}
	f.svc.Backend = WithVirtual(f.mem)
	viaAll := strings.Replace(zlibRev, "cpp/", "cppall/", 1)
	f.conanPut(viaAll+"/files/conanfile.py", conanRecipe, 201)
	f.conanPut(viaAll+"/files/conanmanifest.txt", "1\n", 201)
	f.conanPut(viaAll+"/files/metadata/a.log", "log", 201)
	if f.scanned[0].RepositoryID != hosted.ID {
		t.Error("not stored in the deploy repository")
	}
	for _, p := range []string{zlibRev, viaAll} {
		if got := f.conanGet(p+"/files/conanfile.py") + f.conanGet(p+"/files/metadata/a.log"); got != conanRecipe+"log" {
			t.Errorf("%s: %q", p, got)
		}
	}
	if got := f.conanGet("cppall/v2/conans/search?q=*"); got != `{"results":["zlib/1.3.1"]}` {
		t.Errorf("search = %s", got)
	}
}

func TestConanOnDatabase(t *testing.T) {
	f := newFixture(t)
	f.svc.RegisterConan(f.router)
	onDatabase(t, f, "cpp", "conan")
	f.conanZlib()
	f.conanPut(zlibPkg+"/files/metadata/build.log", "log", 201)
	if got := f.conanGet(zlibPkg + "/files/metadata/build.log"); got != "log" {
		t.Errorf("metadata = %q", got)
	}
	if got := f.conanGet("cpp/v2/conans/search?q=zlib%2F*"); got != `{"results":["zlib/1.3.1"]}` {
		t.Errorf("search = %s", got)
	}
	if got := f.conanGet(zlibRev + "/search"); !strings.Contains(got, "os=Linux") {
		t.Errorf("packages = %s", got)
	}
	f.conanPut(zlibPkg+"/files/conanmanifest.txt", "1\nother: 1\n", http.StatusBadRequest)
}

// TestConanCommand publishes and uses packages with the real Conan 2.
func TestConanCommand(t *testing.T) {
	conanBin, err := exec.LookPath("conan")
	if err != nil {
		t.Skip("conan is not installed")
	}
	f := conanFixture(t)
	srv := httptest.NewServer(f.router)
	defer srv.Close()
	dir := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(home string, args ...string) (string, error) {
		cmd := exec.Command(conanBin, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CONAN_HOME="+filepath.Join(dir, home), "NO_COLOR=1")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	must := func(home string, args ...string) string {
		t.Helper()
		out, err := run(home, args...)
		if err != nil {
			t.Fatalf("conan %v: %v\n%s", args, err, out)
		}
		return out
	}
	setup := func(home, key string) {
		t.Helper()
		write(filepath.Join(dir, home, "profiles/default"), "[settings]\nos=Linux\narch=x86_64\nbuild_type=Release\n")
		write(filepath.Join(dir, home, "global.conf"), "core.net.http:max_retries=0\ncore.upload:retry=0\ncore.download:retry=0\n")
		must(home, "remote", "remove", "*")
		must(home, "remote", "add", "mine", srv.URL+"/conan/cpp", "--insecure")
		if key != "" {
			must(home, "remote", "login", "mine", "ci", "-p", key)
		}
	}
	recipe := func(name, body string) string {
		return "from conan import ConanFile\nfrom conan.tools.files import save, copy\nimport os\n\nclass R(ConanFile):\n    name = \"" + name + "\"\n    settings = \"os\", \"arch\"\n    exports_sources = \"*.h\"\n" + body +
			"\n    def package(self):\n        copy(self, \"*.h\", self.source_folder, os.path.join(self.package_folder, \"include\"))\n"
	}
	write(filepath.Join(dir, "base/conanfile.py"), recipe("base", "    license = \"MIT\"\n"))
	write(filepath.Join(dir, "base/base.h"), "#define BASE 1\n")
	write(filepath.Join(dir, "app/conanfile.py"), recipe("app", "    requires = \"base/[>=1.0 <2]@acme/stable\"\n"))
	write(filepath.Join(dir, "app/app.h"), "#include <base.h>\n")

	setup("dev", "key-a:rw")
	must("dev", "create", "base", "--version=1.0", "--user=acme", "--channel=stable")
	must("dev", "create", "base", "--version=1.4", "--user=acme", "--channel=stable")
	must("dev", "create", "base", "--version=2.0", "--user=acme", "--channel=stable")
	must("dev", "create", "app", "--version=0.1")
	must("dev", "upload", "*", "-r", "mine", "-c")
	must("dev", "upload", "*", "-r", "mine", "-c", "--force")
	if n := len(f.scanned); n != 8 { // 4 recipes and 4 packages
		t.Errorf("%d artifacts published", n)
	}

	// A program records the exact version of the static library in it: the scan needs that
	write(filepath.Join(dir, "stat/conanfile.py"), recipe("stat", "    package_type = \"static-library\"\n"))
	write(filepath.Join(dir, "tool/conanfile.py"), recipe("tool", "    package_type = \"application\"\n    requires = \"stat/3.2.1\"\n"))
	must("dev", "create", "stat", "--version=3.2.1")
	must("dev", "create", "tool", "--version=1.0")
	must("dev", "upload", "tool/1.0", "-r", "mine", "-c")
	tool := f.scanned[len(f.scanned)-1]
	if info, _ := tool.Metadata[conanInfo].(string); tool.Name != "tool" || !strings.Contains(fmt.Sprint(conan.Requires(info)), "stat/3.2.1") {
		t.Errorf("%s %s: conaninfo.txt = %s", tool.Name, tool.Version, info)
	}

	// Another machine gets everything from the server
	setup("ci", "key-a:ro")
	if out := must("ci", "install", "--requires=app/[*]", "-r", "mine"); !strings.Contains(out, "base/1.4@acme/stable") {
		t.Errorf("install: %s", out)
	}
	if found, _ := filepath.Glob(filepath.Join(dir, "ci/p/*/p/include/*.h")); len(found) != 2 {
		t.Errorf("installed = %v", found)
	}
	if out := must("ci", "list", "base/*:*", "-r", "mine"); strings.Count(out, "os: Linux") != 3 {
		t.Errorf("list: %s", out)
	}
	if out := must("ci", "search", "bas*", "-r", "mine"); !strings.Contains(out, "base/2.0@acme/stable") {
		t.Errorf("search: %s", out)
	}
	must("ci", "download", "base/2.0@acme/stable:*", "-r", "mine")
	if out, err := run("ci", "upload", "base/*", "-r", "mine", "-c", "--force"); err == nil || !strings.Contains(out, "ermission denied") {
		t.Errorf("upload with a read key: %v\n%s", err, out)
	}
	if out, err := run("ci", "remove", "base/1.0@acme/stable", "-r", "mine", "-c"); err == nil {
		t.Errorf("remove: %s", out)
	}
	setup("bad", "")
	if out, err := run("bad", "remote", "login", "mine", "ci", "-p", "wrong:key"); err == nil {
		t.Errorf("login with a wrong key: %s", out)
	}

	// Credentials from the environment, as in CI
	t.Setenv("CONAN_LOGIN_USERNAME", "ci")
	t.Setenv("CONAN_PASSWORD", "key-a:ro")
	setup("env", "")
	must("env", "install", "--requires=base/1.0@acme/stable", "-r", "mine")
	os.Unsetenv("CONAN_LOGIN_USERNAME") // t.Setenv restores it at the end
	os.Unsetenv("CONAN_PASSWORD")

	// Metadata of a published package
	path := strings.TrimSpace(must("dev", "cache", "path", "app/0.1", "--folder=metadata"))
	path = path[strings.LastIndex(path, "\n")+1:]
	write(filepath.Join(path, "logs/build.log"), "built")
	must("dev", "upload", "app/0.1", "-r", "mine", "-c", "--metadata=*")
	var app *models.Artifact
	f.mem.mu.Lock()
	for _, a := range f.mem.artifacts {
		if a.Name == "app" && !strings.Contains(a.Version, ":") {
			app = a
		}
		if a.Name == "base" && strings.HasPrefix(a.Version, "1.4@") && strings.Contains(a.Version, ":") {
			f.blocked[a.Name+"@"+a.Version] = true
		}
	}
	f.mem.mu.Unlock()
	if n := len(conanFilesOf(app)); n != 4 { // manifest, recipe, sources and the log
		t.Errorf("files of the recipe = %+v", conanFilesOf(app))
	}

	setup("late", "key-a:ro")
	if out, err := run("late", "install", "--requires=app/0.1", "-r", "mine"); err == nil {
		t.Errorf("install of a blocked package: %s", out)
	} else {
		t.Logf("a blocked package shows: %s", out[max(0, len(out)-400):])
	}
}
