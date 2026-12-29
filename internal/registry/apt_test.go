package registry

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/deb/debtest"
	"github.com/securestor/securestor/internal/models"
)

type memKeys struct {
	mu   sync.Mutex
	keys map[uuid.UUID][]byte
}

func (m *memKeys) SigningKey(_ context.Context, repo *models.Repository) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if k, ok := m.keys[repo.ID]; ok {
		return k, nil
	}
	return nil, ErrNotFound
}

func (m *memKeys) AddSigningKey(_ context.Context, repo *models.Repository, key []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.keys[repo.ID]; !ok {
		m.keys[repo.ID] = key
	}
	return nil
}

func aptFixture(t *testing.T) (*fixture, *memKeys) {
	f := newFixture(t)
	f.mem.repos = append(f.mem.repos,
		&models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "debs", Type: "apt", RepositoryType: "local"},
		&models.Repository{ID: uuid.New(), TenantID: f.tenantB, Name: "debs", Type: "apt", RepositoryType: "local"},
	)
	keys := &memKeys{keys: map[uuid.UUID][]byte{}}
	f.svc.SigningKeys, f.svc.Sealer = keys, testSealer()
	f.svc.RegisterAPT(f.router)
	return f, keys
}

func (f *fixture) deb(place, name, version, arch string, files map[string]string, status int) *httptest.ResponseRecorder {
	f.t.Helper()
	data := debtest.Build(debtest.Control(name, version, arch), files, "gz")
	return f.expect(f.do("PUT", "/apt/debs/pool/"+place+"/x.deb", "key-a:rw", bytes.NewReader(data)), status)
}

func (f *fixture) get(path string) string {
	f.t.Helper()
	return f.expect(f.do("GET", "/apt/debs/"+path, "key-a:ro", nil), 200).Body.String()
}

func TestAPTPublishAndIndex(t *testing.T) {
	f, keys := aptFixture(t)
	f.deb("stable/main", "hello", "1:1.0-1", "amd64", nil, 201)
	f.deb("stable/main", "hello", "1:1.0-1", "arm64", nil, 201)
	if len(f.scanned) != 2 || f.scanned[0].Type != "apt" || f.scanned[0].Name != "hello" || f.scanned[0].Version != "1:1.0-1_amd64" {
		t.Fatalf("scanned = %+v", f.scanned)
	}
	f.deb("stable/main", "hello", "1:1.0-1", "amd64", nil, 200) // the same file again
	f.deb("stable/main", "hello", "1:1.0-1", "amd64", map[string]string{"x": "other"}, http.StatusConflict)
	f.deb("testing/extra", "hello", "1:1.0-1", "amd64", nil, 200) // another suite
	if len(f.mem.artifacts) != 2 || len(f.mem.blobs) != 2 {
		t.Errorf("%d artifacts, %d files", len(f.mem.artifacts), len(f.mem.blobs))
	}

	// The index is signed with the key that the repository serves
	ring, err := openpgp.ReadArmoredKeyRing(strings.NewReader(f.get("key.asc")))
	if err != nil {
		t.Fatal(err)
	}
	signed := f.get("dists/stable/InRelease")
	block, rest := clearsign.Decode([]byte(signed))
	if block == nil || len(bytes.TrimSpace(rest)) > 0 {
		t.Fatalf("not signed inline: %s", signed)
	}
	if _, err := block.VerifySignature(ring, nil); err != nil {
		t.Error(err)
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(ring, strings.NewReader(f.get("dists/stable/Release")),
		strings.NewReader(f.get("dists/stable/Release.gpg")), nil); err != nil {
		t.Error(err)
	}
	for _, k := range keys.keys {
		if !isSealed(k) {
			t.Error("the signing key is stored unencrypted")
		}
	}

	packages := f.get("dists/stable/main/binary-amd64/Packages")
	if strings.Count(packages, "Package: ") != 1 || !strings.Contains(packages, "\nFilename: pool/hello/1/hello_1.0-1_amd64.deb\n") {
		t.Errorf("packages:\n%s", packages)
	}
	if got := f.get("dists/testing/extra/binary-amd64/Packages"); got != packages {
		t.Errorf("testing:\n%s", got)
	}
	if got := f.get("pool/hello/1/hello_1.0-1_amd64.deb"); !strings.HasPrefix(got, "!<arch>\n") {
		t.Errorf("package: %.20q", got)
	}

	// A client that has read the index before a package is added still gets the files it names
	hash := regexp.MustCompile(` ([0-9a-f]{64}) \d+ main/binary-amd64/Packages\n`).FindStringSubmatch(signed)[1]
	f.deb("stable/main", "second", "1.0", "all", nil, 201)
	if got := f.get("dists/stable/main/binary-amd64/by-hash/SHA256/" + hash); got != packages {
		t.Errorf("by hash after a publish:\n%s", got)
	}
	if got := f.get("dists/stable/main/binary-amd64/Packages"); !strings.Contains(got, "Package: second\n") {
		t.Errorf("packages after a publish:\n%s", got)
	}

	// Another replica reads the same key
	other := &Service{Backend: f.svc.Backend, SigningKeys: keys, Sealer: f.svc.Sealer}
	repo := f.repo("debs")
	a, err1 := f.svc.signingKey(context.Background(), repo)
	b, err2 := other.signingKey(context.Background(), repo)
	if err1 != nil || err2 != nil || !bytes.Equal(a.PrimaryKey.Fingerprint, b.PrimaryKey.Fingerprint) {
		t.Errorf("keys differ: %v %v", err1, err2)
	}
}

func TestAPTAccessAndErrors(t *testing.T) {
	f, _ := aptFixture(t)
	good := debtest.Build(debtest.Control("hello", "1.0", "amd64"), nil, "gz")
	put := func(path, key string, data []byte, status int) {
		t.Helper()
		f.expect(f.do("PUT", "/apt/debs/"+path, key, bytes.NewReader(data)), status)
	}
	if w := f.expect(f.do("GET", "/apt/debs/key.asc", "", nil), 401); !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Basic ") {
		t.Error("no challenge")
	}
	put("pool/stable/main/x.deb", "", good, 401)
	put("pool/stable/main/x.deb", "key-a:ro", good, 403)
	put("pool/stable/main/x.deb", "key-a:rw", []byte("not a package"), 400)
	put("pool/stable/main/x.deb", "key-a:rw", bytes.Repeat([]byte("x"), 2<<20), http.StatusRequestEntityTooLarge)
	for _, path := range []string{"pool/stable/x.deb", "pool/stable/main/x.rpm", "pool/sta%20ble/main/x.deb", "pool/../main/x.deb", "dists/stable/InRelease"} {
		put(path, "key-a:rw", good, 400)
	}
	if n := len(f.mem.blobs); n != 0 {
		t.Errorf("%d files stored by refused requests", n)
	}
	put("pool/stable/main/x.deb", "key-a:rw", good, 201)
	const file = "/apt/debs/pool/hello/0/hello_1.0_amd64.deb"
	f.expect(f.do("GET", file, "key-b:rw", nil), 404) // another tenant
	for _, path := range []string{"dists/other/InRelease", "dists/stable/main/binary-amd64/by-hash/SHA256/00", "dists/stable/nope", "pool/hello/0/hello_2.0_amd64.deb", ""} {
		f.expect(f.do("GET", "/apt/debs/"+path, "key-a:ro", nil), 404)
	}
	f.expect(f.do("DELETE", file, "key-a:rw", nil), 405)
	f.blocked["hello@1.0_amd64"] = true
	f.expect(f.do("GET", file, "key-a:ro", nil), 403)
}

func TestAPTVirtualRepository(t *testing.T) {
	f, _ := aptFixture(t)
	add := func(name, kind string) *models.Repository {
		r := &models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: name, Type: "apt", RepositoryType: kind}
		f.mem.repos = append(f.mem.repos, r)
		return r
	}
	more, all := add("more", "local"), add("all", "virtual")
	f.svc.Virtual = &fakeVirtual{
		members: map[uuid.UUID][]*models.Repository{all.ID: {f.repo("debs"), more}},
		deploy:  map[uuid.UUID]*models.Repository{all.ID: more},
	}
	f.svc.Backend = WithVirtual(f.mem)
	f.deb("stable/main", "hello", "1.0", "amd64", nil, 201)
	data := debtest.Build(debtest.Control("second", "1.0", "amd64"), nil, "gz")
	f.expect(f.do("PUT", "/apt/all/pool/stable/main/x.deb", "key-a:rw", bytes.NewReader(data)), 201)
	get := func(path string) string {
		t.Helper()
		return f.expect(f.do("GET", "/apt/"+path, "key-a:ro", nil), 200).Body.String()
	}
	if got := get("all/dists/stable/main/binary-amd64/Packages"); strings.Count(got, "Package: ") != 2 {
		t.Errorf("virtual:\n%s", got)
	}
	if got := get("more/dists/stable/main/binary-amd64/Packages"); !strings.HasPrefix(got, "Package: second\n") {
		t.Errorf("deploy repository:\n%s", got)
	}
	get("all/pool/hello/0/hello_1.0_amd64.deb")
	get("all/dists/stable/InRelease")
	if get("all/key.asc") == get("debs/key.asc") {
		t.Error("two repositories share a key")
	}
}

// TestAPTCommand installs from the repository with the real apt-get, as far as that works
// without root: it downloads and checks the packages, but does not run dpkg.
func TestAPTCommand(t *testing.T) {
	aptGet, err := exec.LookPath("apt-get")
	if err != nil {
		t.Skip("apt-get is not installed")
	}
	f, _ := aptFixture(t)
	srv := httptest.NewTLSServer(f.router)
	defer srv.Close()
	dir := t.TempDir()
	write := func(path, content string) string {
		t.Helper()
		path = filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	f.deb("stable/main", "app", "2:1.0+x~rc1-1", "all", map[string]string{"./usr/share/app": "x"}, 201)

	for _, d := range []string{"state/lists/partial", "cache/archives/partial", "etc/apt.conf.d", "etc/preferences.d", "etc/trusted.gpg.d"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	key := write("etc/keyrings/debs.asc", f.get("key.asc"))
	write("etc/auth.conf.d/debs.conf", "machine "+strings.TrimPrefix(srv.URL, "https://")+"/apt/debs login ci password key-a:ro\n")
	write("etc/sources.list.d/debs.sources", "Types: deb\nURIs: "+srv.URL+"/apt/debs\nSuites: stable\nComponents: main\nSigned-By: "+key+"\n")
	config := write("apt.conf", `
Dir::State "`+dir+`/state";
Dir::State::status "`+write("status", "")+`";
Dir::Cache "`+dir+`/cache";
Dir::Etc "`+dir+`/etc";
APT::Architecture "amd64";
APT::Architectures { "amd64"; };
APT::Sandbox::User "";
Acquire::https::CaInfo "`+write("ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))+`";
Acquire::Retries "0";
Debug::NoLocking "true";
`)
	run := func(args ...string) (string, error) {
		cmd := exec.Command(aptGet, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "APT_CONFIG="+config, "LC_ALL=C", "http_proxy=", "https_proxy=")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	update := func() {
		t.Helper()
		out, err := run("update", "--error-on=any")
		if err != nil || strings.Contains(out, "\nW:") || strings.Contains(out, "\nN:") || strings.Contains(out, "\nE:") {
			t.Fatalf("apt-get update: %v\n%s", err, out)
		}
	}
	update()
	if out, err := run("download", "app"); err != nil {
		t.Fatalf("apt-get download: %v\n%s", err, out)
	}
	if out, err := run("install", "-y", "--download-only", "app"); err != nil {
		t.Fatalf("apt-get install: %v\n%s", err, out)
	}

	// New packages are seen at once, also within the same second, and removed ones go
	f.deb("stable/main", "app", "2:1.1", "amd64", nil, 201)
	update()
	if out, err := run("install", "-s", "app"); err != nil || !strings.Contains(out, "Inst app (2:1.1 debs:stable [amd64])") {
		t.Errorf("after a publish: %v\n%s", err, out)
	}
	if err := f.mem.DeleteArtifact(context.Background(), f.mem.artifacts[1]); err != nil {
		t.Fatal(err)
	}
	update()
	if out, err := run("install", "-s", "app"); err != nil || !strings.Contains(out, "Inst app (2:1.0+x~rc1-1 ") {
		t.Errorf("after a removal: %v\n%s", err, out)
	}

	f.mem.mu.Lock() // the server reads it in its own goroutines
	f.blocked["app@2:1.0+x~rc1-1_all"] = true
	f.mem.mu.Unlock()
	if err := os.RemoveAll(filepath.Join(dir, "cache/archives")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "cache/archives/partial"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := run("install", "-y", "--download-only", "app"); err == nil || !strings.Contains(out, "403") {
		t.Errorf("blocked package: %v\n%s", err, out)
	}

	// An index that another key signed is refused
	other := *f.repo("debs")
	other.ID = uuid.New()
	e, err := f.svc.signingKey(context.Background(), &other)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := publicKey(e)
	if err != nil {
		t.Fatal(err)
	}
	write("etc/keyrings/debs.asc", string(wrong))
	if out, err := run("update", "--error-on=any"); err == nil {
		t.Errorf("accepted another key:\n%s", out)
	}
}
