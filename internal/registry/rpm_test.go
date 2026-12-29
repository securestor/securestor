package registry

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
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
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/rpm/rpmtest"
)

type memRPMEntries struct {
	mu   sync.Mutex
	data map[uuid.UUID][]byte
	fail bool
}

func (m *memRPMEntries) Entries(context.Context, uuid.UUID, []*models.Artifact) (map[uuid.UUID][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[uuid.UUID][]byte{}
	for k, v := range m.data {
		out[k] = v
	}
	return out, nil
}

func (m *memRPMEntries) SaveEntry(_ context.Context, a *models.Artifact, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errors.New("no database")
	}
	m.data[a.ID] = data
	return nil
}

func rpmFixture(t *testing.T) (*fixture, *memRPMEntries) {
	f := newFixture(t)
	f.mem.repos = append(f.mem.repos,
		&models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "pkgs", Type: "rpm", RepositoryType: "local"},
		&models.Repository{ID: uuid.New(), TenantID: f.tenantB, Name: "pkgs", Type: "rpm", RepositoryType: "local"},
	)
	entries := &memRPMEntries{data: map[uuid.UUID][]byte{}}
	f.svc.SigningKeys, f.svc.Sealer = &memKeys{keys: map[uuid.UUID][]byte{}}, testSealer()
	f.svc.RPMEntries = entries
	f.svc.RegisterRPM(f.router)
	return f, entries
}

func (f *fixture) rpm(channel, name, version, arch string, files map[string]string, status int) {
	f.t.Helper()
	data := rpmtest.Build(name, version, "1", arch, files, "gzip", nil)
	f.expect(f.do("PUT", "/rpm/pkgs/"+channel+"/x.rpm", "key-a:rw", bytes.NewReader(data)), status)
}

func (f *fixture) getRPM(path string) string {
	f.t.Helper()
	return f.expect(f.do("GET", "/rpm/pkgs/"+path, "key-a:ro", nil), 200).Body.String()
}

var primaryRe = regexp.MustCompile(`repodata/[0-9a-f]{64}-primary\.xml\.gz`)

func TestRPMPublishAndIndex(t *testing.T) {
	f, entries := rpmFixture(t)
	f.rpm("el9", "hello", "1.0", "x86_64", nil, 201)
	f.rpm("el9", "hello", "1.0", "aarch64", nil, 201)
	if len(f.scanned) != 2 || f.scanned[0].Type != "rpm" || f.scanned[0].Name != "hello" || f.scanned[0].Version != "1.0-1.x86_64" {
		t.Fatalf("scanned = %+v", f.scanned)
	}
	f.rpm("el9", "hello", "1.0", "x86_64", nil, 200) // the same file again
	f.rpm("el9", "hello", "1.0", "x86_64", map[string]string{"/x": "other"}, http.StatusConflict)
	f.rpm("testing", "hello", "1.0", "x86_64", nil, 200) // another channel
	if len(f.mem.artifacts) != 2 || len(f.mem.blobs) != 2 || len(entries.data) != 2 {
		t.Errorf("%d artifacts, %d files, %d entries", len(f.mem.artifacts), len(f.mem.blobs), len(entries.data))
	}

	// The index is signed with the key that the repository serves
	key := f.getRPM("key.asc")
	ring, err := openpgp.ReadArmoredKeyRing(strings.NewReader(key))
	if err != nil {
		t.Fatal(err)
	}
	if ring[0].PrimaryKey.PubKeyAlgo != packet.PubKeyAlgoRSA {
		t.Errorf("key algorithm %v, want RSA", ring[0].PrimaryKey.PubKeyAlgo)
	}
	if f.getRPM("el9/repodata/repomd.xml.key") != key {
		t.Error("another key below repodata")
	}
	repomd := f.getRPM("el9/repodata/repomd.xml")
	if _, err := openpgp.CheckArmoredDetachedSignature(ring, strings.NewReader(repomd), strings.NewReader(f.getRPM("el9/repodata/repomd.xml.asc")), nil); err != nil {
		t.Error(err)
	}
	if f.getRPM("testing/repodata/repomd.xml") == repomd {
		t.Error("two channels have the same index")
	}
	if got := f.getRPM("el9/Packages/0/hello-1.0-1.x86_64.rpm"); !strings.HasPrefix(got, "\xed\xab\xee\xdb") {
		t.Errorf("package: %.20q", got)
	}

	// A client that has read repomd.xml before a package is added still gets the files it names
	primary := primaryRe.FindString(repomd)
	before := f.getRPM("el9/" + primary)
	f.rpm("el9", "second", "1.0", "noarch", nil, 201)
	if f.getRPM("el9/repodata/repomd.xml") == repomd {
		t.Error("a publish does not change the index")
	}
	if f.getRPM("el9/"+primary) != before {
		t.Error("the old list changed")
	}

	// Without saved entries, or with damaged ones, the packages are read: the index is the same
	repomd = f.getRPM("el9/repodata/repomd.xml")
	for id := range entries.data {
		delete(entries.data, id)
		break
	}
	for id := range entries.data {
		entries.data[id] = []byte("damaged")
		break
	}
	entries.fail = true
	other := &Service{Backend: f.svc.Backend, Auth: f.svc.Auth, Sealer: f.svc.Sealer, SigningKeys: f.svc.SigningKeys, RPMEntries: entries}
	x, err := other.rpmIndex(context.Background(), f.repo("pkgs"), "el9")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := x.Get("repodata/repomd.xml"); string(got) != repomd {
		t.Errorf("index of another replica:\n%s\nwant\n%s", got, repomd)
	}
}

func TestRPMAccessAndErrors(t *testing.T) {
	f, _ := rpmFixture(t)
	good := rpmtest.Build("hello", "1.0", "1", "noarch", nil, "gzip", nil)
	put := func(path, key string, data []byte, status int) {
		t.Helper()
		f.expect(f.do("PUT", "/rpm/pkgs/"+path, key, bytes.NewReader(data)), status)
	}
	if w := f.expect(f.do("GET", "/rpm/pkgs/key.asc", "", nil), 401); !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Basic ") {
		t.Error("no challenge")
	}
	put("el9/x.rpm", "", good, 401)
	put("el9/x.rpm", "key-a:ro", good, 403)
	put("el9/x.rpm", "key-a:rw", []byte("not a package"), 400)
	put("el9/x.rpm", "key-a:rw", bytes.Repeat([]byte("x"), 2<<20), http.StatusRequestEntityTooLarge)
	for _, path := range []string{"x.rpm", "el9/x.deb", "el%209/x.rpm", "el9/a/x.rpm", "../x.rpm", "el9/repodata/repomd.xml"} {
		put(path, "key-a:rw", good, 400)
	}
	if n := len(f.mem.blobs); n != 0 {
		t.Errorf("%d files stored by refused requests", n)
	}
	put("el9/x.rpm", "key-a:rw", good, 201)
	const file = "/rpm/pkgs/el9/Packages/0/hello-1.0-1.noarch.rpm"
	f.expect(f.do("GET", file, "key-b:rw", nil), 404) // another tenant
	for _, path := range []string{"other/repodata/repomd.xml", "el9/repodata/00-primary.xml.gz", "el9/repodata/", "el9", "el9/Packages/0/hello-2.0-1.noarch.rpm", ""} {
		f.expect(f.do("GET", "/rpm/pkgs/"+path, "key-a:ro", nil), 404)
	}
	f.expect(f.do("DELETE", file, "key-a:rw", nil), 405)
	f.blocked["hello@1.0-1.noarch"] = true
	f.expect(f.do("GET", file, "key-a:ro", nil), 403)
}

func TestRPMVirtualRepository(t *testing.T) {
	f, _ := rpmFixture(t)
	add := func(name, kind string) *models.Repository {
		r := &models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: name, Type: "rpm", RepositoryType: kind}
		f.mem.repos = append(f.mem.repos, r)
		return r
	}
	more, all := add("more", "local"), add("all", "virtual")
	f.svc.Virtual = &fakeVirtual{
		members: map[uuid.UUID][]*models.Repository{all.ID: {f.repo("pkgs"), more}},
		deploy:  map[uuid.UUID]*models.Repository{all.ID: more},
	}
	f.svc.Backend = WithVirtual(f.mem)
	f.svc.RPMEntries = nil // each package is read from its own repository
	f.rpm("el9", "hello", "1.0", "x86_64", nil, 201)
	data := rpmtest.Build("second", "1.0", "1", "noarch", nil, "gzip", nil)
	f.expect(f.do("PUT", "/rpm/all/el9/x.rpm", "key-a:rw", bytes.NewReader(data)), 201)
	for _, path := range []string{"all/el9/repodata/repomd.xml.asc", "all/el9/Packages/0/hello-1.0-1.x86_64.rpm", "more/el9/Packages/0/second-1.0-1.noarch.rpm"} {
		f.expect(f.do("GET", "/rpm/"+path, "key-a:ro", nil), 200)
	}
}

// TestDNFCommand uses the repository with the real dnf. Installing needs root, or a user
// namespace in which dnf believes it has it.
func TestDNFCommand(t *testing.T) {
	if _, err := exec.LookPath("dnf"); err != nil {
		t.Skip("dnf is not installed")
	}
	prefix := []string{}
	if os.Geteuid() != 0 {
		prefix = []string{"unshare", "-r"}
		if err := exec.Command("unshare", "-r", "true").Run(); err != nil {
			t.Skip("neither root nor user namespaces")
		}
	}
	f, _ := rpmFixture(t)
	srv := httptest.NewTLSServer(f.router)
	defer srv.Close()
	dir, root := t.TempDir(), t.TempDir() // dnf keeps its cache and the keys it trusts below root
	write := func(name, content string) string {
		t.Helper()
		name = filepath.Join(dir, name)
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	publish := func(name, version, arch string, extra rpmtest.Tags) {
		t.Helper()
		data := rpmtest.Build(name, version, "1", arch, map[string]string{"/usr/share/" + name + "/x": version}, "gzip", extra)
		f.expect(f.do("PUT", "/rpm/pkgs/el9/x.rpm", "key-a:rw", bytes.NewReader(data)), 201)
	}
	// app needs a file that only the full file list has
	publish("app", "1.0~rc1^g+1", "noarch", rpmtest.Tags{1003: uint32(2), 1049: []string{"/usr/share/base/x"}, 1048: []uint32{0}, 1050: []string{""}})
	publish("base", "1.0", "noarch", nil)

	key := write("key.asc", f.getRPM("key.asc"))
	ca := write("ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	config := write("dnf.conf", "[main]\ncachedir="+dir+"/cache\nlogdir="+dir+"\npersistdir="+dir+"/persist\nreposdir="+dir+"/none\nvarsdir="+dir+
		"/none\npluginpath="+dir+"/none\nmodule_platform_id=platform:el9\nretries=1\n\n[pkgs]\nname=pkgs\nbaseurl="+srv.URL+"/rpm/pkgs/el9/\nusername=ci\npassword=key-a:ro\n"+
		"repo_gpgcheck=1\ngpgkey=file://"+key+"\ngpgcheck=0\nsslcacert="+ca+"\n")
	run := func(args ...string) (string, error) {
		all := append(append(prefix, "dnf", "-y", "--config="+config, "--installroot="+root, "--releasever=9", "--forcearch=x86_64", "--refresh"), args...)
		cmd := exec.Command(all[0], all[1:]...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "LC_ALL=C.UTF-8", "HOME="+dir, "http_proxy=", "https_proxy=", "no_proxy=127.0.0.1")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	expect := func(out string, err error, wants ...string) {
		t.Helper()
		if err != nil {
			t.Fatalf("dnf: %v\n%s", err, out)
		}
		for _, want := range wants {
			if !strings.Contains(out, want) {
				t.Errorf("no %q in:\n%s", want, out)
			}
		}
	}
	out, err := run("install", "--downloadonly", "app")
	expect(out, err, "2:1.0~rc1^g+1-1", "base", "Complete!")
	if found, _ := filepath.Glob(filepath.Join(root, dir, "cache/*/packages/*.rpm")); len(found) != 2 {
		t.Errorf("downloaded %v", found)
	}

	// New packages are seen at once
	publish("base", "1.1", "x86_64", nil)
	out, err = run("repoquery", "--qf", "%{name} %{evr}", "--latest-limit=1", "base")
	expect(out, err, "base 1.1-1")

	f.mem.mu.Lock() // the server reads it in its own goroutines
	f.blocked["base@1.1-1.x86_64"] = true
	f.mem.mu.Unlock()
	if out, err := run("install", "--downloadonly", "base"); err == nil || !strings.Contains(out, "403") {
		t.Errorf("blocked package: %v\n%s", err, out)
	}

	// An index that another key signed is refused
	other := *f.repo("pkgs")
	other.ID = uuid.New()
	e, err := f.svc.signingKey(context.Background(), &other)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := publicKey(e)
	if err != nil {
		t.Fatal(err)
	}
	write("key.asc", string(wrong))
	if err := os.RemoveAll(filepath.Join(root, dir)); err != nil {
		t.Fatal(err)
	}
	if out, err := run("makecache"); err == nil || !strings.Contains(out, "repomd.xml GPG signature verification error") {
		t.Errorf("another key: %v\n%s", err, out)
	}
}
