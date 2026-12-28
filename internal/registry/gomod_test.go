package registry

import (
	"archive/zip"
	"bytes"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

func goZip(t *testing.T, modPath, version, goMod string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range map[string]string{"go.mod": goMod, "m.go": "package m\n\nconst Version = \"" + version + "\"\n"} {
		w, _ := zw.Create(modPath + "@" + version + "/" + name)
		_, _ = w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func goFixture(t *testing.T) *fixture {
	f := newFixture(t)
	f.mem.repos = append(f.mem.repos,
		&models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "mods", Type: "go", RepositoryType: "local"},
		&models.Repository{ID: uuid.New(), TenantID: f.tenantB, Name: "mods", Type: "go", RepositoryType: "local"},
	)
	f.svc.RegisterGo(f.router)
	return f
}

// goPut publishes with the path escaped as the go command does.
func (f *fixture) goPut(key, modPath, version, goMod string) *httptest.ResponseRecorder {
	esc := strings.NewReplacer("B", "!b", "S", "!s").Replace(modPath)
	return f.do(http.MethodPut, "/go/mods/"+esc+"/@v/"+version+".zip", key, bytes.NewReader(goZip(f.t, modPath, version, goMod)))
}

func TestGoPublishAndRead(t *testing.T) {
	f := goFixture(t)
	const m = "example.com/BurntSushi/toml"
	mod := "module " + m + "\n"
	for _, v := range []string{"v1.10.0", "v1.2.0", "v2.0.0-0"} {
		want := http.StatusCreated
		if v == "v2.0.0-0" { // needs a path that ends in /v2
			want = http.StatusBadRequest
		}
		f.expect(f.goPut("key-a:rw", m, v, mod), want)
	}
	if len(f.scanned) != 2 || f.scanned[0].Type != "go" || f.scanned[0].Name != m || f.scanned[0].Version != "v1.10.0" {
		t.Fatalf("scanned = %+v", f.scanned)
	}
	f.expect(f.goPut("key-a:rw", m, "v1.2.0", mod), http.StatusConflict)

	base := "/go/mods/example.com/!burnt!sushi/toml/"
	if got := f.expect(f.do("GET", base+"@v/list", "key-a:ro", nil), 200).Body.String(); got != "v1.2.0\nv1.10.0\n" {
		t.Errorf("list = %q", got)
	}
	var info struct{ Version, Time string }
	decodeJSON(t, f.expect(f.do("GET", base+"@latest", "key-a:ro", nil), 200).Body.Bytes(), &info)
	if info.Version != "v1.10.0" || info.Time == "" {
		t.Errorf("latest = %+v", info)
	}
	if got := f.expect(f.do("GET", base+"@v/v1.2.0.mod", "key-a:ro", nil), 200).Body.String(); got != mod {
		t.Errorf("mod = %q", got)
	}
	f.expect(f.do("HEAD", base+"@v/v1.2.0.zip", "key-a:ro", nil), 200)

	for path, status := range map[string]int{
		base + "@v/v9.0.0.info":                          404,
		base + "@v/main.info":                            404,
		"/go/mods/example.com/BurntSushi/toml/@v/list":   404, // not escaped
		"/go/mods/example.com/other/@v/list":             404,
		"/go/mods/sumdb/sum.golang.org/supported":        404, // the client then asks it directly
		"/go/none/example.com/!burnt!sushi/toml/@v/list": 404,
		"/go/js/example.com/!burnt!sushi/toml/@v/list":   404, // an npm repository
	} {
		f.expect(f.do("GET", path, "key-a:ro", nil), status)
	}
	f.expect(f.do("DELETE", base+"@v/v1.2.0.zip", "key-a:rw", nil), http.StatusMethodNotAllowed)
}

func TestGoAccessAndPolicy(t *testing.T) {
	f := goFixture(t)
	const m = "example.com/m"
	f.expect(f.goPut("", m, "v1.0.0", "module "+m+"\n"), 401)
	f.expect(f.goPut("key-a:ro", m, "v1.0.0", "module "+m+"\n"), 403)
	f.expect(f.goPut("key-a:rw", m, "v1.0.0", "module example.com/other\n"), 400)
	f.expect(f.goPut("key-a:rw", m, "v1.0.0", "module "+m+"\n"), 201)
	if w := f.expect(f.do("GET", "/go/mods/example.com/m/@v/list", "", nil), 401); w.Header().Get("WWW-Authenticate") == "" {
		t.Error("no WWW-Authenticate header")
	}
	f.expect(f.do("GET", "/go/mods/example.com/m/@v/v1.0.0.zip", "key-b:rw", nil), 404) // another tenant

	// 403, not 404: the go command must not go on to the next proxy
	f.blocked[m+"@v1.0.0"] = true
	f.expect(f.do("GET", "/go/mods/example.com/m/@v/v1.0.0.zip", "key-a:ro", nil), 403)

	big := bytes.Repeat([]byte("x"), 1<<20+1) // the fixture's limit is 1 MiB
	f.expect(f.do("PUT", "/go/mods/example.com/m/@v/v1.1.0.zip", "key-a:rw", bytes.NewReader(big)), http.StatusRequestEntityTooLarge)
	if n := len(f.mem.blobs); n != 1 {
		t.Errorf("%d stored files, want 1", n)
	}
}

// TestGoCommand installs a published module with the real go command.
func TestGoCommand(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go command is not installed")
	}
	f := goFixture(t)
	const lib, app = "example.com/Big/lib", "example.com/Big/app/v2"
	f.do("PUT", "/go/mods/example.com/!big/lib/@v/v1.2.0.zip", "key-a:rw", bytes.NewReader(goZip(t, lib, "v1.2.0", "module "+lib+"\n\ngo 1.21\n")))
	w := f.expect(f.do("PUT", "/go/mods/example.com/!big/app/v2/@v/v2.0.1.zip", "key-a:rw",
		bytes.NewReader(goZip(t, app, "v2.0.1", "module "+app+"\n\ngo 1.21\n\nrequire "+lib+" v1.2.0\n"))), 201)

	srv := httptest.NewTLSServer(f.router)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	home, dir := t.TempDir(), t.TempDir()
	cert := filepath.Join(home, "ca.pem")
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	write(filepath.Join(home, ".netrc"), "machine "+u.Host+" login ci password key-a:ro\n")
	write(filepath.Join(dir, "go.mod"), "module example.com/test\n\ngo 1.21\n")
	write(filepath.Join(dir, "main.go"), "package main\n\nimport m \""+app+"\"\n\nfunc main() { println(m.Version) }\n")

	run := func(proxy string, args ...string) (string, error) {
		cmd := exec.Command(goBin, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "HOME="+home, "SSL_CERT_FILE="+cert, "GOPROXY="+proxy, "GONOSUMDB=example.com/Big",
			"GOPRIVATE=", "GONOPROXY=", "GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local", "GOFLAGS=-modcacherw",
			"GOMODCACHE="+t.TempDir(), "GOVCS=*:off")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run(srv.URL+"/go/mods", "get", app+"@latest"); err != nil {
		t.Fatalf("go get: %v\n%s", err, out)
	}
	sums, _ := os.ReadFile(filepath.Join(dir, "go.sum"))
	for _, line := range strings.Split(strings.TrimSpace(w.Body.String()), "\n")[1:] {
		if !strings.Contains(string(sums), line+"\n") {
			t.Errorf("go.sum has no %q:\n%s", line, sums)
		}
	}
	if out, err := run(srv.URL+"/go/mods", "run", "."); err != nil || !strings.Contains(out, "v2.0.1") {
		t.Errorf("go run: %v\n%s", err, out)
	}
	// Credentials in the URL
	withKey := strings.Replace(srv.URL, "://", "://ci:"+url.QueryEscape("key-a:ro")+"@", 1) + "/go/mods"
	out, err := run(withKey, "list", "-mod=mod", "-m", "-versions", lib)
	if err != nil || !strings.Contains(out, lib+" v1.2.0") {
		t.Errorf("go list: %v\n%s", err, out)
	}
	// A blocked version stops the build and does not reach the next proxy
	f.mem.mu.Lock() // the server reads it in its own goroutines
	f.blocked[app+"@v2.0.1"] = true
	f.mem.mu.Unlock()
	next := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the next proxy was asked for %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	defer next.Close()
	if out, err := run(srv.URL+"/go/mods,"+next.URL, "mod", "download", app); err == nil || !strings.Contains(out, "blocked by SecureStor security policy") {
		t.Errorf("blocked download: %v\n%s", err, out)
	}
}
