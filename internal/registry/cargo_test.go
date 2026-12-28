package registry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

func cargoFixture(t *testing.T) *fixture {
	f := newFixture(t)
	f.mem.repos = append(f.mem.repos,
		&models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "crates", Type: "cargo", RepositoryType: "local"},
		&models.Repository{ID: uuid.New(), TenantID: f.tenantB, Name: "crates", Type: "cargo", RepositoryType: "local"},
	)
	f.svc.RegisterCargo(f.router)
	return f
}

// cargoBody is what cargo publish sends for a crate without dependencies.
func cargoBody(name, version string) []byte {
	var file bytes.Buffer
	gz := gzip.NewWriter(&file)
	tw := tar.NewWriter(gz)
	manifest := fmt.Sprintf("[package]\nname = %q\nversion = %q\n", name, version)
	_ = tw.WriteHeader(&tar.Header{Name: name + "-" + version + "/Cargo.toml", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(manifest))})
	_, _ = tw.Write([]byte(manifest))
	tw.Close()
	gz.Close()

	meta := fmt.Sprintf(`{"name":%q,"vers":%q,"deps":[],"features":{},"description":"A crate","license":"MIT"}`, name, version)
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(meta)))
	b.WriteString(meta)
	_ = binary.Write(&b, binary.LittleEndian, uint32(file.Len()))
	b.Write(file.Bytes())
	return b.Bytes()
}

// cargoDo sends the token as cargo does: alone, without a scheme.
func (f *fixture) cargoDo(method, path, key string, body []byte, headers ...string) *httptest.ResponseRecorder {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	if key != "" {
		headers = append(headers, "Authorization", key)
	}
	return f.do(method, "/cargo/"+path, "", r, headers...)
}

func (f *fixture) crate(name, version string, status int) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.expect(f.cargoDo("PUT", "crates/api/v1/crates/new", "key-a:rw", cargoBody(name, version)), status)
}

func TestCargoPublishIndexAndYank(t *testing.T) {
	f := cargoFixture(t)
	f.crate("My_Lib", "1.10.0", 200)
	f.crate("My_Lib", "1.2.0", 200)
	if len(f.scanned) != 2 || f.scanned[0].Type != "cargo" || f.scanned[0].Name != "my_lib" || f.scanned[0].Version != "1.10.0" {
		t.Fatalf("scanned = %+v", f.scanned)
	}
	for _, taken := range [][2]string{{"My_Lib", "1.2.0"}, {"My_Lib", "1.2.0+build"}, {"my_lib", "3.0.0"}, {"my-lib", "3.0.0"}} {
		if w := f.crate(taken[0], taken[1], http.StatusConflict); !strings.Contains(w.Body.String(), `{"errors":[{"detail":"`) {
			t.Errorf("%v: %s", taken, w.Body)
		}
	}
	f.crate("My", "1.0.0", 200) // only starts the same

	w := f.expect(f.cargoDo("GET", "crates/index/config.json", "key-a:ro", nil), 200)
	if got := w.Body.String(); got != `{"api":"http://example.com/cargo/crates","auth-required":true,"dl":"http://example.com/cargo/crates/api/v1/crates"}` {
		t.Errorf("config.json = %s", got)
	}
	const index = "crates/index/my/_l/my_lib"
	w = f.expect(f.cargoDo("GET", index, "key-a:ro", nil), 200)
	lines := strings.Split(strings.TrimSpace(w.Body.String()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], `{"name":"My_Lib","vers":"1.2.0","deps":[],"cksum":"`) || !strings.Contains(lines[1], `"vers":"1.10.0"`) {
		t.Errorf("index = %s", w.Body)
	}
	etag := w.Header().Get("ETag")
	f.expect(f.cargoDo("GET", index, "key-a:ro", nil, "If-None-Match", etag), http.StatusNotModified)

	f.expect(f.cargoDo("DELETE", "crates/api/v1/crates/My_Lib/1.10.0/yank", "key-a:ro", nil), 403)
	f.expect(f.cargoDo("DELETE", "crates/api/v1/crates/My_Lib/9.0.0/yank", "key-a:rw", nil), 404)
	f.expect(f.cargoDo("DELETE", "crates/api/v1/crates/My_Lib/1.10.0/yank", "key-a:rw", nil), 200)
	w = f.expect(f.cargoDo("GET", index, "key-a:ro", nil, "If-None-Match", etag), 200)
	if strings.Count(w.Body.String(), `"yanked":true`) != 1 {
		t.Errorf("index after yank = %s", w.Body)
	}
	if got := f.expect(f.cargoDo("GET", "crates/api/v1/crates?q=my-l", "key-a:ro", nil), 200).Body.String(); got != `{"crates":[{"name":"My_Lib","max_version":"1.2.0","description":"A crate"}],"meta":{"total":1}}` {
		t.Errorf("search = %s", got)
	}
	f.expect(f.cargoDo("GET", "crates/api/v1/crates/My_Lib/1.10.0/download", "key-a:ro", nil), 200) // still there
	f.expect(f.cargoDo("PUT", "crates/api/v1/crates/My_Lib/1.10.0/unyank", "key-a:rw", nil), 200)
	if got := f.cargoDo("GET", index, "key-a:ro", nil).Header().Get("ETag"); got != etag {
		t.Errorf("ETag after unyank = %s, want %s", got, etag)
	}
}

func TestCargoAccessAndErrors(t *testing.T) {
	f := cargoFixture(t)
	body := cargoBody("lib", "1.0.0")
	if w := f.expect(f.cargoDo("GET", "crates/index/config.json", "", nil), 401); !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Cargo ") {
		t.Error("no Cargo challenge")
	}
	f.expect(f.cargoDo("PUT", "crates/api/v1/crates/new", "", body), 401)
	f.expect(f.cargoDo("PUT", "crates/api/v1/crates/new", "key-a:ro", body), 403)
	f.expect(f.cargoDo("PUT", "crates/api/v1/crates/new", "key-a:rw", body[:len(body)-5]), 400)
	f.expect(f.cargoDo("PUT", "crates/api/v1/crates/new", "key-a:rw", bytes.Replace(body, []byte(`"lib"`), []byte(`"bil"`), 1)), 400) // not what is in Cargo.toml
	if n := len(f.mem.blobs); n != 0 {
		t.Errorf("%d files stored by refused requests", n)
	}
	f.crate("lib", "1.0.0", 200)
	const download = "crates/api/v1/crates/lib/1.0.0/download"
	f.expect(f.cargoDo("GET", download, "key-b:rw", nil), 404) // another tenant
	for _, p := range []string{"crates/index/li/b/lib", "crates/index/3/l/LIB", "crates/index/no/ne/none", "crates/index", "crates/api/v1/crates/lib/owners", "js/index/config.json"} {
		f.expect(f.cargoDo("GET", p, "key-a:ro", nil), 404)
	}
	f.blocked["lib@1.0.0"] = true
	f.expect(f.cargoDo("GET", download, "key-a:ro", nil), 403)
}

// TestCargoCommand publishes and uses crates with the real cargo.
func TestCargoCommand(t *testing.T) {
	cargoBin, err := exec.LookPath("cargo")
	if err != nil {
		t.Skip("cargo is not installed")
	}
	f := cargoFixture(t)
	srv := httptest.NewTLSServer(f.router)
	defer srv.Close()
	home, dir := t.TempDir(), t.TempDir()
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cert := filepath.Join(home, "ca.pem")
	write(cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	write(filepath.Join(home, "config.toml"), "[registries.mine]\nindex = \"sparse+"+srv.URL+"/cargo/crates/index/\"\ncredential-provider = \"cargo:token\"\n")
	run := func(project, key string, args ...string) (string, error) {
		cmd := exec.Command(cargoBin, args...)
		cmd.Dir = filepath.Join(dir, project)
		cmd.Env = append(os.Environ(), "CARGO_HOME="+home, "CARGO_HTTP_CAINFO="+cert, "CARGO_REGISTRIES_MINE_TOKEN="+key, "CARGO_NET_RETRY=0", "CARGO_TERM_COLOR=never")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	must := func(project, key string, args ...string) string {
		t.Helper()
		out, err := run(project, key, args...)
		if err != nil {
			t.Fatalf("cargo %v: %v\n%s", args, err, out)
		}
		return out
	}
	manifest := func(name, version, deps string) string {
		return "[package]\nname = \"" + name + "\"\nversion = \"" + version + "\"\nedition = \"2021\"\nlicense = \"MIT\"\ndescription = \"test\"\n\n[features]\nextra = []\n\n[dependencies]\n" + deps
	}
	publish := []string{"publish", "--registry", "mine", "--allow-dirty"}

	write(filepath.Join(dir, "base/Cargo.toml"), manifest("Base_Lib", "1.0.0", ""))
	write(filepath.Join(dir, "base/src/lib.rs"), "#![allow(non_snake_case)]\npub fn one() -> u8 { 1 }\n")
	must("base", "key-a:rw", publish...)
	if out, err := run("base", "key-a:rw", publish...); err == nil || !strings.Contains(out, "already exists") {
		t.Errorf("publishing twice: %v\n%s", err, out)
	}
	write(filepath.Join(dir, "mid/Cargo.toml"), manifest("mid", "0.2.0", "renamed = { package = \"Base_Lib\", version = \"1\", registry = \"mine\", features = [\"extra\"] }\n"))
	write(filepath.Join(dir, "mid/src/lib.rs"), "pub fn two() -> u8 { renamed::one() + 1 }\n")
	must("mid", "key-a:rw", publish...) // builds it from the registry too

	write(filepath.Join(dir, "app/Cargo.toml"), manifest("app", "0.1.0", ""))
	write(filepath.Join(dir, "app/src/main.rs"), "fn main() { assert_eq!(mid::two(), 2) }\n")
	must("app", "key-a:ro", "add", "mid", "--registry", "mine")
	must("app", "key-a:ro", "check")
	if out := must("app", "key-a:ro", "search", "mid", "--registry", "mine"); !strings.Contains(out, `mid = "0.2.0"`) {
		t.Errorf("search: %s", out)
	}
	if out, err := run("app", "wrong:key", "search", "mid", "--registry", "mine"); err == nil {
		t.Errorf("search with a wrong key: %s", out)
	}

	// A yanked version still builds with the Cargo.lock that has it, but not without
	must("app", "key-a:rw", "yank", "mid@0.2.0", "--registry", "mine")
	must("app", "key-a:ro", "fetch", "--locked")
	if err := os.Remove(filepath.Join(dir, "app/Cargo.lock")); err != nil {
		t.Fatal(err)
	}
	if out, err := run("app", "key-a:ro", "fetch"); err == nil || !strings.Contains(out, "yanked") {
		t.Errorf("new lock file with a yanked version: %v\n%s", err, out)
	}
	must("app", "key-a:rw", "yank", "--undo", "mid@0.2.0", "--registry", "mine")

	f.mem.mu.Lock() // the server reads it in its own goroutines
	f.blocked["mid@0.2.0"] = true
	f.mem.mu.Unlock()
	if err := os.RemoveAll(filepath.Join(home, "registry")); err != nil { // the downloaded crates
		t.Fatal(err)
	}
	if out, err := run("app", "key-a:ro", "fetch"); err == nil || !strings.Contains(out, "blocked by SecureStor security policy") {
		t.Errorf("blocked download: %v\n%s", err, out)
	}
}
