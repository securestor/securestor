package registry

// End-to-end tests of securestor-migrate (internal/migrate) against the real
// native registry handlers, with fake Artifactory and Nexus servers as sources.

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
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/migrate"
)

func npmTgz(t *testing.T, name, version string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	pj := []byte(fmt.Sprintf(`{"name":%q,"version":%q,"main":"index.js"}`, name, version))
	for _, f := range []struct {
		name string
		data []byte
	}{{"package/package.json", pj}, {"package/index.js", []byte("module.exports = 1\n")}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.data))}); err != nil {
			t.Fatal(err)
		}
		tw.Write(f.data)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

type fakeFile struct {
	path string
	data []byte
	sha1 string // overrides the real checksum when set
}

// fakeArtifactory serves the storage list API and downloads for one repository.
func fakeArtifactory(t *testing.T, repo string, files []fakeFile) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "ci" || p != "src-pass" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/artifactory/api/storage/"+repo {
			type entry struct {
				URI  string `json:"uri"`
				Size int64  `json:"size"`
				SHA1 string `json:"sha1"`
			}
			out := struct {
				Files []entry `json:"files"`
			}{}
			out.Files = append(out.Files, entry{URI: "/.npm/lib/package.json", Size: 2}) // metadata, skipped
			for _, f := range files {
				s := sha1.Sum(f.data)
				sum := hex.EncodeToString(s[:])
				if f.sha1 != "" {
					sum = f.sha1
				}
				out.Files = append(out.Files, entry{URI: "/" + f.path, Size: int64(len(f.data)), SHA1: sum})
			}
			json.NewEncoder(w).Encode(out)
			return
		}
		for _, f := range files {
			if r.URL.Path == "/artifactory/"+repo+"/"+f.path {
				w.Write(f.data)
				return
			}
		}
		http.NotFound(w, r)
	}))
}

func TestMigrateNPMFromArtifactory(t *testing.T) {
	f := newFixture(t)
	dst := httptest.NewServer(f.router)
	defer dst.Close()

	files := []fakeFile{
		{path: "lib/-/lib-2.0.0-beta.1.tgz", data: npmTgz(t, "lib", "2.0.0-beta.1")},
		{path: "lib/-/lib-1.10.0.tgz", data: npmTgz(t, "lib", "1.10.0")},
		{path: "lib/-/lib-1.9.0.tgz", data: npmTgz(t, "lib", "1.9.0")},
		{path: "@acme/util/-/util-0.1.0.tgz", data: npmTgz(t, "@acme/util", "0.1.0")},
		{path: "broken/-/broken-1.0.0.tgz", data: npmTgz(t, "broken", "1.0.0"), sha1: strings.Repeat("0", 40)},
	}
	src := fakeArtifactory(t, "npm-local", files)
	defer src.Close()

	statePath := filepath.Join(t.TempDir(), "state")
	run := func(state string) (migrate.Stats, error) {
		st, err := migrate.OpenState(state)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		return migrate.Run(context.Background(), migrate.Options{
			Format: migrate.FormatNPM, Concurrency: 3, State: st,
			Source: &migrate.Artifactory{BaseURL: src.URL + "/artifactory", Repo: "npm-local",
				Client: &migrate.Client{Creds: migrate.Credentials{User: "ci", Password: "src-pass"}}},
			Dest: &migrate.Dest{BaseURL: dst.URL, Repo: "js", APIKey: "key-a:rw", Client: &migrate.Client{}},
		})
	}

	stats, err := run(statePath)
	if err == nil || stats.Copied != 4 || stats.Failed != 1 {
		t.Fatalf("first run: %v, %v", stats, err)
	}

	// latest is the highest stable version, whatever order uploads finished in
	var doc struct {
		DistTags map[string]string          `json:"dist-tags"`
		Versions map[string]json.RawMessage `json:"versions"`
	}
	json.Unmarshal(f.expect(f.do("GET", "/npm/js/lib", "key-a:ro", nil), http.StatusOK).Body.Bytes(), &doc)
	if len(doc.Versions) != 3 || doc.DistTags["latest"] != "1.10.0" {
		t.Fatalf("packument: tags %v, %d versions", doc.DistTags, len(doc.Versions))
	}
	f.expect(f.do("GET", "/npm/js/@acme%2futil", "key-a:ro", nil), http.StatusOK)
	if got := f.expect(f.do("GET", "/npm/js/lib/-/lib-1.9.0.tgz", "key-a:ro", nil), http.StatusOK).Body.Bytes(); !bytes.Equal(got, files[2].data) {
		t.Fatal("tarball changed in migration")
	}

	// Rerun with the state file: nothing is copied again, the failure is retried
	stats, _ = run(statePath)
	if stats.Copied != 0 || stats.Existing != 4 || stats.Failed != 1 {
		t.Fatalf("resumed run: %v", stats)
	}
	// Without a state file, already published versions are recognized
	stats, _ = run("")
	if stats.Copied != 0 || stats.Existing != 4 {
		t.Fatalf("rerun without state: %v", stats)
	}
}

func TestMigratePyPIFromNexus(t *testing.T) {
	f := newFixture(t)
	dst := httptest.NewServer(f.router)
	defer dst.Close()

	wheel, sdist := testWheelRequiring(">=3.8"), testTGZ("sdist-bytes")
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/service/rest/v1/assets" && r.URL.Query().Get("continuationToken") == "":
			fmt.Fprintf(w, `{"items":[{"path":"packages/my-pkg/1.0/my_pkg-1.0-py3-none-any.whl","downloadUrl":"%s/repository/pypi/w","checksum":{"sha256":"%s"}},
			  {"path":"simple/my-pkg/","downloadUrl":"%s/repository/pypi/index"}],"continuationToken":"p2"}`, srv.URL, sum(wheel), srv.URL)
		case r.URL.Path == "/service/rest/v1/assets":
			fmt.Fprintf(w, `{"items":[{"path":"packages/my-pkg/1.0/my-pkg-1.0.tar.gz","downloadUrl":"%s/repository/pypi/s","checksum":{"sha256":"%s"}},
			  {"path":"packages/evil/1.0/evil-1.0.tar.gz","downloadUrl":"http://attacker.invalid/x"}],"continuationToken":null}`, srv.URL, sum(sdist))
		case r.URL.Path == "/repository/pypi/w":
			w.Write(wheel)
		case r.URL.Path == "/repository/pypi/s":
			w.Write(sdist)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	stats, err := migrate.Run(context.Background(), migrate.Options{
		Format: migrate.FormatPyPI,
		Source: &migrate.Nexus{BaseURL: srv.URL, Repo: "pypi", Client: &migrate.Client{}},
		Dest:   &migrate.Dest{BaseURL: dst.URL, Repo: "py", APIKey: "key-a:rw", Client: &migrate.Client{}},
	})
	// The index page is skipped; the off-host download URL is refused
	if stats.Copied != 2 || stats.Skipped != 1 || stats.Failed != 1 || err == nil {
		t.Fatalf("stats %v, err %v", stats, err)
	}
	page := f.expect(f.do("GET", "/pypi/py/simple/my-pkg/", "key-a:ro", nil), http.StatusOK).Body.String()
	for _, want := range []string{"my_pkg-1.0-py3-none-any.whl#sha256=" + sum(wheel), "my-pkg-1.0.tar.gz#sha256=" + sum(sdist),
		sum(wheel) + `" data-requires-python="&gt;=3.8"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("project page missing %s:\n%s", want, page)
		}
	}
}

func TestMigrateDockerBetweenRegistries(t *testing.T) {
	src := newFixture(t)
	cfgData := []byte(`{"os":"linux"}`)
	layer := []byte("layer-bytes")
	cfg := src.pushBlob("app", cfgData)
	layerD := src.pushBlob("app", layer)
	manifest := imageManifest(cfg, layerD, len(cfgData), len(layer))
	src.expect(src.do("PUT", "/v2/containers/app/manifests/1.0", "key-a:rw", bytes.NewReader(manifest)), http.StatusCreated)
	srcSrv := httptest.NewServer(src.router)
	defer srcSrv.Close()

	dst := newFixture(t)
	dstSrv := httptest.NewServer(dst.router)
	defer dstSrv.Close()

	opts := migrate.Options{
		Format: migrate.FormatDocker, Images: []string{"app"},
		SrcRegistry: &migrate.Registry{Root: srcSrv.URL, Prefix: "containers/", Client: &migrate.Client{Creds: migrate.Credentials{User: "ci", Password: "key-a:ro"}}},
		DstRegistry: &migrate.Registry{Root: dstSrv.URL, Prefix: "containers/", Client: &migrate.Client{Creds: migrate.Credentials{Token: "key-a:rw"}}},
	}
	stats, err := migrate.Run(context.Background(), opts)
	if err != nil || stats.Copied != 1 {
		t.Fatalf("stats %v, err %v", stats, err)
	}
	if got := dst.expect(dst.do("GET", "/v2/containers/app/manifests/1.0", "key-a:ro", nil), http.StatusOK).Body.Bytes(); !bytes.Equal(got, manifest) {
		t.Fatal("manifest differs after copy")
	}
	if got := dst.expect(dst.do("GET", "/v2/containers/app/blobs/"+layerD, "key-a:ro", nil), http.StatusOK).Body.Bytes(); !bytes.Equal(got, layer) {
		t.Fatal("layer differs after copy")
	}
	if len(dst.scanned) == 0 {
		t.Fatal("migrated image was not scanned")
	}
	// Copying again only re-puts the manifest: blobs are already there
	if n, err := migrate.CopyImage(context.Background(), opts.SrcRegistry, opts.DstRegistry, "app", "1.0"); err != nil || n != 0 {
		t.Fatalf("second copy uploaded %d blobs (%v)", n, err)
	}
}
