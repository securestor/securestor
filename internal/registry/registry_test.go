package registry

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

// --- in-memory backend ------------------------------------------------------

type memBackend struct {
	mu        sync.Mutex
	repos     []*models.Repository
	blobs     map[string][]byte
	artifacts []*models.Artifact
}

func newMem() *memBackend { return &memBackend{blobs: map[string][]byte{}} }

func (m *memBackend) key(repo *models.Repository, id string) string {
	return repo.TenantID.String() + "/" + repo.ID.String() + "/" + id
}

func (m *memBackend) Repository(_ context.Context, tenant uuid.UUID, name string) (*models.Repository, error) {
	for _, r := range m.repos {
		if r.TenantID == tenant && r.Name == name {
			return r, nil
		}
	}
	return nil, ErrNotFound
}
func (m *memBackend) PutBlob(_ context.Context, repo *models.Repository, id string, r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.blobs[m.key(repo, id)] = data
	return nil
}
func (m *memBackend) OpenBlob(_ context.Context, repo *models.Repository, id string) (Blob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.blobs[m.key(repo, id)]
	if !ok {
		return nil, ErrNotFound
	}
	return memBlob{bytes.NewReader(b)}, nil
}

type memBlob struct{ *bytes.Reader }

func (memBlob) Close() error { return nil }

// scanSource runs ScanSource into memory.
func scanSource(svc *Service, a *models.Artifact) ([]byte, bool, error) {
	var buf bytes.Buffer
	ok, err := svc.ScanSource(context.Background(), a, &buf)
	return buf.Bytes(), ok, err
}
func (m *memBackend) HoldBlobs(context.Context, *models.Repository, []string, bool) ([]string, error) {
	return nil, nil
}

func (m *memBackend) RemoveIfUnused(context.Context, *models.Repository, string) error { return nil }

func (m *memBackend) ImagesUsingBlob(_ context.Context, repo *models.Repository, digest string) ([]*models.Artifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*models.Artifact
	for _, a := range m.artifacts {
		if a.RepositoryID != repo.ID || a.TenantID != repo.TenantID {
			continue
		}
		layers, _ := a.Metadata["layer_digests"].([]string)
		for _, l := range layers {
			if l == digest {
				out = append(out, a)
				break
			}
		}
	}
	return out, nil
}
func (m *memBackend) FindArtifact(_ context.Context, repo *models.Repository, name, version string) (*models.Artifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.artifacts {
		if a.RepositoryID == repo.ID && a.TenantID == repo.TenantID && a.Name == name && a.Version == version {
			return a, nil
		}
	}
	return nil, ErrNotFound
}
func (m *memBackend) ListArtifacts(_ context.Context, repo *models.Repository, name string) ([]*models.Artifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*models.Artifact
	for _, a := range m.artifacts {
		if a.RepositoryID == repo.ID && a.TenantID == repo.TenantID && (name == "" || a.Name == name) {
			out = append(out, a)
		}
	}
	return out, nil
}
func (m *memBackend) ListRecords(ctx context.Context, repo *models.Repository, name string) ([]*models.Artifact, error) {
	return m.ListArtifacts(ctx, repo, name)
}
func (m *memBackend) ListNames(ctx context.Context, repo *models.Repository, prefix string) ([]string, error) {
	all, _ := m.ListArtifacts(ctx, repo, "")
	seen := map[string]bool{}
	var names []string
	for _, a := range all {
		if !seen[a.Name] && strings.HasPrefix(a.Name, prefix) {
			seen[a.Name] = true
			names = append(names, a.Name)
		}
	}
	return names, nil
}
func (m *memBackend) SaveArtifact(_ context.Context, a *models.Artifact) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, x := range m.artifacts {
		if x.RepositoryID == a.RepositoryID && x.Name == a.Name && x.Version == a.Version {
			a.ID, a.UploadedAt = x.ID, x.UploadedAt
			m.artifacts[i] = a
			return nil
		}
	}
	a.ID, a.UploadedAt = uuid.New(), time.Now()
	m.artifacts = append(m.artifacts, a)
	return nil
}
func (m *memBackend) CreateArtifact(ctx context.Context, a *models.Artifact) error {
	if _, err := m.FindArtifact(ctx, &models.Repository{ID: a.RepositoryID, TenantID: a.TenantID}, a.Name, a.Version); err == nil {
		return ErrExists
	}
	return m.SaveArtifact(ctx, a)
}
func (m *memBackend) DeleteBlob(_ context.Context, repo *models.Repository, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.blobs, m.key(repo, id))
	return nil
}
func (m *memBackend) SetModelFormat(_ context.Context, a *models.Artifact, format string) error {
	a.Metadata[models.MetaOCIModel] = format
	return nil
}
func (m *memBackend) DeleteArtifact(_ context.Context, a *models.Artifact) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, x := range m.artifacts {
		if x.ID == a.ID {
			m.artifacts = append(m.artifacts[:i], m.artifacts[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

// --- fixture ----------------------------------------------------------------

type fixture struct {
	t       *testing.T
	svc     *Service
	mem     *memBackend
	router  *gin.Engine
	tenantA uuid.UUID
	tenantB uuid.UUID
	scanned []*models.Artifact
	blocked map[string]bool // artifact name@version blocked by the gate
}

// Credentials: "key-a:rw" (tenant A, read/write), "key-a:ro" (tenant A, read only), "key-b:rw" (tenant B).
func newFixture(t *testing.T) *fixture {
	gin.SetMode(gin.TestMode)
	f := &fixture{t: t, mem: newMem(), tenantA: uuid.New(), tenantB: uuid.New(), blocked: map[string]bool{}}
	for _, r := range []struct{ name, typ string }{{"containers", "docker"}, {"js", "npm"}, {"py", "pypi"}} {
		f.mem.repos = append(f.mem.repos, &models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: r.name, Type: r.typ, RepositoryType: "local"})
	}
	f.mem.repos = append(f.mem.repos, &models.Repository{ID: uuid.New(), TenantID: f.tenantB, Name: "other", Type: "docker"})
	keys := map[string]*Principal{
		"key-a:rw":     {UserID: uuid.New(), TenantID: f.tenantA, Username: "alice", APIKey: true, Scopes: []string{"artifacts:write"}, RoleMayWrite: true},
		"key-a:ro":     {UserID: uuid.New(), TenantID: f.tenantA, Username: "reader", APIKey: true, Scopes: []string{"artifacts.read"}, RoleMayWrite: true},
		"key-b:rw":     {UserID: uuid.New(), TenantID: f.tenantB, Username: "bob", APIKey: true, Scopes: []string{"artifacts:write"}, RoleMayWrite: true},
		"key-a:viewer": {UserID: uuid.New(), TenantID: f.tenantA, Username: "viewer", APIKey: true, Scopes: []string{"artifacts:write"}},
	}
	dir := t.TempDir()
	f.svc = &Service{
		Backend: f.mem,
		Auth: CredentialChecks{APIKey: func(_ context.Context, k string) (*Principal, error) {
			if p, ok := keys[k]; ok {
				return p, nil
			}
			return nil, errors.New("bad key")
		}},
		Gate: func(_ context.Context, a *models.Artifact) error {
			f.mem.mu.Lock()
			defer f.mem.mu.Unlock()
			if f.blocked[a.Name+"@"+a.Version] {
				return errors.New("2 critical vulnerabilities")
			}
			return nil
		},
		MaxBlobBytes: 1 << 20,
		UploadDir:    dir,
	}
	f.svc.Scan = func(a *models.Artifact) {
		f.mem.mu.Lock()
		f.scanned = append(f.scanned, a)
		f.mem.mu.Unlock()
	}
	r := gin.New()
	f.svc.RegisterDocker(r)
	f.svc.RegisterNPM(r)
	f.svc.RegisterPyPI(r)
	f.router = r
	return f
}

func (f *fixture) do(method, path, key string, body io.Reader, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, body)
	if key != "" {
		req.SetBasicAuth("ci", key)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

func (f *fixture) expect(w *httptest.ResponseRecorder, status int) *httptest.ResponseRecorder {
	f.t.Helper()
	if w.Code != status {
		f.t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body.String())
	}
	return w
}

// pushBlob uploads data with a chunked upload (POST, PATCH x2, PUT) and returns its digest.
func (f *fixture) pushBlob(image string, data []byte) string {
	digest := sha256Digest(data)
	w := f.expect(f.do("POST", "/v2/containers/"+image+"/blobs/uploads/", "key-a:rw", nil), http.StatusAccepted)
	loc := w.Header().Get("Location")
	half := len(data) / 2
	f.expect(f.do("PATCH", loc, "key-a:rw", bytes.NewReader(data[:half])), http.StatusAccepted)
	f.expect(f.do("PATCH", loc, "key-a:rw", bytes.NewReader(data[half:])), http.StatusAccepted)
	f.expect(f.do("PUT", loc+"?digest="+digest, "key-a:rw", nil), http.StatusCreated)
	return digest
}

func imageManifest(config, layer string, configSize, layerSize int) []byte {
	m, _ := json.Marshal(map[string]interface{}{
		"schemaVersion": 2,
		"mediaType":     mtOCIManifest,
		"config":        descriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: config, Size: int64(configSize)},
		"layers":        []descriptor{{MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Digest: layer, Size: int64(layerSize)}},
	})
	return m
}

// --- Docker -----------------------------------------------------------------

func TestDockerPingRequiresCredentials(t *testing.T) {
	f := newFixture(t)
	w := f.expect(f.do("GET", "/v2/", "", nil), http.StatusUnauthorized)
	if !strings.Contains(w.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("missing Basic challenge: %v", w.Header())
	}
	f.expect(f.do("GET", "/v2/", "key-a:ro", nil), http.StatusOK)
	f.expect(f.do("GET", "/v2/", "wrong:key", nil), http.StatusUnauthorized)
}

func TestDockerPushAndPull(t *testing.T) {
	f := newFixture(t)
	config := []byte(`{"architecture":"amd64","os":"linux"}`)
	layer := bytes.Repeat([]byte("layer-bytes"), 100)
	cfgDigest := f.pushBlob("team/app", config)
	layerDigest := f.pushBlob("team/app", layer)

	// Monolithic upload of the same blob is accepted (idempotent)
	f.expect(f.do("POST", "/v2/containers/team/app/blobs/uploads/?digest="+layerDigest, "key-a:rw", bytes.NewReader(layer)), http.StatusCreated)

	manifest := imageManifest(cfgDigest, layerDigest, len(config), len(layer))
	w := f.expect(f.do("PUT", "/v2/containers/team/app/manifests/1.0", "key-a:rw", bytes.NewReader(manifest), "Content-Type", mtOCIManifest), http.StatusCreated)
	digest := w.Header().Get("Docker-Content-Digest")
	if digest != sha256Digest(manifest) {
		t.Fatalf("digest %q", digest)
	}
	if len(f.scanned) != 1 || f.scanned[0].Name != "team/app" || f.scanned[0].Version != "1.0" {
		t.Fatalf("pushed image was not queued for scanning: %+v", f.scanned)
	}

	for _, ref := range []string{"1.0", digest} {
		w = f.expect(f.do("GET", "/v2/containers/team/app/manifests/"+ref, "key-a:ro", nil), http.StatusOK)
		if !bytes.Equal(w.Body.Bytes(), manifest) || w.Header().Get("Content-Type") != mtOCIManifest || w.Header().Get("Docker-Content-Digest") != digest {
			t.Fatalf("pull %s: headers %v", ref, w.Header())
		}
	}
	f.expect(f.do("HEAD", "/v2/containers/team/app/blobs/"+layerDigest, "key-a:ro", nil), http.StatusOK)
	w = f.expect(f.do("GET", "/v2/containers/team/app/blobs/"+layerDigest, "key-a:ro", nil), http.StatusOK)
	if !bytes.Equal(w.Body.Bytes(), layer) {
		t.Fatal("layer content differs")
	}
	w = f.expect(f.do("GET", "/v2/containers/team/app/tags/list", "key-a:ro", nil), http.StatusOK)
	if !strings.Contains(w.Body.String(), `"tags":["1.0"]`) {
		t.Fatalf("tags: %s", w.Body.String())
	}

	// Re-pushing the same tag with the same content does not rescan
	f.expect(f.do("PUT", "/v2/containers/team/app/manifests/1.0", "key-a:rw", bytes.NewReader(manifest)), http.StatusCreated)
	if len(f.scanned) != 1 {
		t.Fatalf("unchanged manifest rescanned")
	}

	f.expect(f.do("DELETE", "/v2/containers/team/app/manifests/1.0", "key-a:rw", nil), http.StatusAccepted)
	f.expect(f.do("GET", "/v2/containers/team/app/manifests/1.0", "key-a:ro", nil), http.StatusNotFound)
}

func TestDockerManifestSubject(t *testing.T) {
	f := newFixture(t)
	config, layer := []byte(`{"os":"linux"}`), []byte("layer")
	cfgD, layerD := f.pushBlob("app", config), f.pushBlob("app", layer)
	base := imageManifest(cfgD, layerD, len(config), len(layer))
	const path = "/v2/containers/app/manifests/"
	f.expect(f.do("PUT", path+"base", "key-a:rw", bytes.NewReader(base)), http.StatusCreated)
	baseD := sha256Digest(base)
	for _, tc := range []struct {
		name    string
		subject any
		include bool
		want    string
	}{
		{name: "existing subject", subject: descriptor{MediaType: mtOCIManifest, Digest: baseD, Size: int64(len(base))}, include: true, want: baseD},
		{name: "subject pushed later", subject: descriptor{MediaType: mtOCIManifest, Digest: sha256Digest([]byte("later subject")), Size: 1}, include: true, want: sha256Digest([]byte("later subject"))},
		{name: "no subject"},
		{name: "null subject", include: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]interface{}
			if err := json.Unmarshal(base, &doc); err != nil {
				t.Fatal(err)
			}
			if tc.include {
				doc["subject"] = tc.subject
			}
			body, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			w := f.do("PUT", path+"subject-test", "key-a:rw", bytes.NewReader(body))
			if w.Code != http.StatusCreated {
				t.Fatalf("push status %d, want 201: %s", w.Code, w.Body)
			}
			if w.Header().Get("OCI-Subject") != "" {
				t.Fatal("referrers support must not be advertised yet")
			}
			a, err := f.mem.FindArtifact(context.Background(), f.mem.repos[0], "app", "subject-test")
			if err != nil {
				t.Fatal(err)
			}
			got, present := a.Metadata["subject_digest"]
			if tc.want == "" {
				if present {
					t.Fatal("subject metadata should be absent")
				}
			} else if !present || got != tc.want {
				t.Fatal("subject metadata does not match the declaration")
			}
		})
	}
	// Use a separate manifest for the subject so storing the child digest
	// in both fields would not pass the assertions below.
	indexCfg := []byte(`{"os":"linux","architecture":"arm64"}`)
	indexCfgD := f.pushBlob("app", indexCfg)
	subjectManifest := imageManifest(indexCfgD, layerD, len(indexCfg), len(layer))
	f.expect(f.do("PUT", path+"index-subject", "key-a:rw", bytes.NewReader(subjectManifest)), http.StatusCreated)
	indexSubjectD := sha256Digest(subjectManifest)
	if indexSubjectD == baseD {
		t.Fatal("index subject must differ from the child")
	}
	idx, err := json.Marshal(map[string]interface{}{
		"schemaVersion": 2, "mediaType": mtOCIIndex,
		"manifests": []descriptor{{MediaType: mtOCIManifest, Digest: baseD, Size: int64(len(base))}},
		"subject":   descriptor{MediaType: mtOCIManifest, Digest: indexSubjectD, Size: int64(len(subjectManifest))},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.expect(f.do("PUT", path+"subject-index", "key-a:rw", bytes.NewReader(idx)), http.StatusCreated)
	a, err := f.mem.FindArtifact(context.Background(), f.mem.repos[0], "app", "subject-index")
	if err != nil {
		t.Fatal(err)
	}
	children, _ := a.Metadata["child_digests"].([]string)
	if a.Metadata["subject_digest"] != indexSubjectD || len(children) != 1 || children[0] != baseD {
		t.Fatal("index subject or child metadata missing")
	}

	// Invalid subject metadata is rejected before either the blob or its record is stored.
	for name, subject := range map[string]any{
		"empty":     map[string]any{},
		"malformed": descriptor{MediaType: mtOCIManifest, Digest: "not-a-digest"},
	} {
		var doc map[string]any
		if err := json.Unmarshal(base, &doc); err != nil {
			t.Fatal(err)
		}
		doc["subject"] = subject
		body, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		w := f.expect(f.do("PUT", path+name, "key-a:rw", bytes.NewReader(body)), http.StatusBadRequest)
		if !strings.Contains(w.Body.String(), "MANIFEST_INVALID") {
			t.Fatalf("%s: expected manifest validation error", name)
		}
		if _, err := f.mem.FindArtifact(context.Background(), f.mem.repos[0], "app", name); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: invalid subject created an artifact", name)
		}
		if _, err := f.mem.OpenBlob(context.Background(), f.mem.repos[0], manifestID(sha256Digest(body))); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: invalid subject stored a manifest blob", name)
		}
	}
	w := f.expect(f.do("GET", "/v2/containers/app/referrers/"+baseD, "key-a:ro", nil), http.StatusNotFound)
	if !strings.Contains(w.Body.String(), "UNSUPPORTED") {
		t.Fatal("referrers lookup must remain unavailable before activation")
	}
}

func TestDockerRejectsBadPushes(t *testing.T) {
	f := newFixture(t)
	missing := sha256Digest([]byte("never uploaded"))
	cfg := f.pushBlob("app", []byte(`{}`))

	w := f.expect(f.do("PUT", "/v2/containers/app/manifests/v1", "key-a:rw", bytes.NewReader(imageManifest(cfg, missing, 2, 5))), http.StatusBadRequest)
	if !strings.Contains(w.Body.String(), "MANIFEST_BLOB_UNKNOWN") {
		t.Fatalf("got %s", w.Body.String())
	}
	// Content not matching the digest
	f.expect(f.do("POST", "/v2/containers/app/blobs/uploads/?digest="+missing, "key-a:rw", strings.NewReader("other")), http.StatusBadRequest)
	// Schema 1 / garbage manifests
	f.expect(f.do("PUT", "/v2/containers/app/manifests/v1", "key-a:rw", strings.NewReader(`{"schemaVersion":1}`)), http.StatusBadRequest)
	// Index pointing at a manifest that was never pushed
	idx, _ := json.Marshal(map[string]interface{}{"schemaVersion": 2, "mediaType": mtOCIIndex, "manifests": []descriptor{{MediaType: mtOCIManifest, Digest: missing}}})
	f.expect(f.do("PUT", "/v2/containers/app/manifests/v1", "key-a:rw", bytes.NewReader(idx)), http.StatusBadRequest)
	// Uppercase image names and paths without an image are invalid
	f.expect(f.do("GET", "/v2/containers/App/tags/list", "key-a:ro", nil), http.StatusNotFound)
	f.expect(f.do("GET", "/v2/containers/manifests/latest", "key-a:ro", nil), http.StatusNotFound)
	// An image name the database cannot hold is refused before any layer is sent
	long := strings.Repeat("a", 256)
	if w := f.expect(f.do("POST", "/v2/containers/"+long+"/blobs/uploads/", "key-a:rw", nil), http.StatusBadRequest); !strings.Contains(w.Body.String(), "NAME_INVALID") {
		t.Fatalf("long image name: %s", w.Body.String())
	}
	f.expect(f.do("POST", "/v2/containers/"+long[:255]+"/blobs/uploads/", "key-a:rw", nil), http.StatusAccepted)
	// Out-of-order chunk
	loc := f.expect(f.do("POST", "/v2/containers/app/blobs/uploads/", "key-a:rw", nil), http.StatusAccepted).Header().Get("Location")
	f.expect(f.do("PATCH", loc, "key-a:rw", strings.NewReader("abc"), "Content-Range", "5-7"), http.StatusRequestedRangeNotSatisfiable)
	// Too large
	f.expect(f.do("PATCH", loc, "key-a:rw", bytes.NewReader(make([]byte, 2<<20))), http.StatusRequestEntityTooLarge)
}

func TestDockerTenantIsolationAndScopes(t *testing.T) {
	f := newFixture(t)
	cfg := f.pushBlob("app", []byte(`{}`))

	// Tenant B cannot see tenant A's repository or its blobs
	f.expect(f.do("HEAD", "/v2/containers/app/blobs/"+cfg, "key-b:rw", nil), http.StatusNotFound)
	// Tenant B cannot continue tenant A's upload session even in its own repository
	loc := f.expect(f.do("POST", "/v2/containers/app/blobs/uploads/", "key-a:rw", nil), http.StatusAccepted).Header().Get("Location")
	id := loc[strings.LastIndex(loc, "/")+1:]
	f.expect(f.do("PATCH", "/v2/other/app/blobs/uploads/"+id, "key-b:rw", strings.NewReader("x")), http.StatusNotFound)
	// Path traversal in the session id is rejected
	f.expect(f.do("PATCH", "/v2/containers/app/blobs/uploads/..%2f..%2fetc", "key-a:rw", strings.NewReader("x")), http.StatusNotFound)
	// Read-only keys cannot push; anonymous clients get a challenge
	f.expect(f.do("POST", "/v2/containers/app/blobs/uploads/", "key-a:ro", nil), http.StatusForbidden)
	// A write-scoped key whose owner has a read-only role cannot push either
	f.expect(f.do("POST", "/v2/containers/app/blobs/uploads/", "key-a:viewer", nil), http.StatusForbidden)
	f.expect(f.do("HEAD", "/v2/containers/app/blobs/"+cfg, "", nil), http.StatusUnauthorized)
}

func TestDockerPolicyBlocksPull(t *testing.T) {
	f := newFixture(t)
	cfg := f.pushBlob("app", []byte(`{}`))
	layer := f.pushBlob("app", []byte("l"))
	manifest := imageManifest(cfg, layer, 2, 1)
	digest := f.expect(f.do("PUT", "/v2/containers/app/manifests/bad", "key-a:rw", bytes.NewReader(manifest)), http.StatusCreated).Header().Get("Docker-Content-Digest")
	f.blocked["app@bad"] = true
	for _, ref := range []string{"bad", digest} {
		w := f.expect(f.do("GET", "/v2/containers/app/manifests/"+ref, "key-a:ro", nil), http.StatusForbidden)
		if !strings.Contains(w.Body.String(), "DENIED") || w.Header().Get("X-SecureStor-Policy") != "blocked" {
			t.Fatalf("pull by %s: %s", ref, w.Body.String())
		}
	}
}

// A file uploaded in another way must not stand in for a blocked image.
func TestDockerServesPushedImagesOnly(t *testing.T) {
	f := newFixture(t)
	cfg, layer := f.pushBlob("app", []byte(`{}`)), f.pushBlob("app", []byte("l"))
	digest := f.expect(f.do("PUT", "/v2/containers/app/manifests/bad", "key-a:rw", bytes.NewReader(imageManifest(cfg, layer, 2, 1))), http.StatusCreated).Header().Get("Docker-Content-Digest")
	f.blocked["app@bad"] = true
	repo := f.mem.repos[0]
	f.mem.artifacts = append(f.mem.artifacts, &models.Artifact{ID: uuid.New(), Name: "app", Version: "clean", Type: "docker", TenantID: f.tenantA,
		RepositoryID: repo.ID, Checksum: digest, Metadata: map[string]interface{}{"layer_digests": []string{cfg, layer}}})
	f.expect(f.do("GET", "/v2/containers/app/manifests/clean", "key-a:ro", nil), http.StatusNotFound)
	f.expect(f.do("GET", "/v2/containers/app/manifests/"+digest, "key-a:ro", nil), http.StatusForbidden)
	f.expect(f.do("GET", "/v2/containers/app/blobs/"+layer, "key-a:ro", nil), http.StatusForbidden)
}

// URLs do not make a layer foreign: it is still checked and scanned.
func TestDockerLayerWithURLs(t *testing.T) {
	f := newFixture(t)
	cfg, layer := f.pushBlob("app", []byte(`{}`)), f.pushBlob("app", []byte("l"))
	put := func(tag, mediaType, digest string) *httptest.ResponseRecorder {
		m, _ := json.Marshal(map[string]interface{}{"schemaVersion": 2, "mediaType": mtOCIManifest,
			"config": descriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: cfg, Size: 2},
			"layers": []map[string]interface{}{{"mediaType": mediaType, "digest": digest, "size": 1, "urls": []string{"https://example.test/l"}}}})
		return f.do("PUT", "/v2/containers/app/manifests/"+tag, "key-a:rw", bytes.NewReader(m), "Content-Type", mtOCIManifest)
	}
	missing := "sha256:" + strings.Repeat("a", 64)
	f.expect(put("a", "application/vnd.oci.image.layer.v1.tar+gzip", missing), http.StatusBadRequest)
	f.expect(put("b", "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip", missing), http.StatusCreated)
	f.expect(put("c", "application/vnd.oci.image.layer.v1.tar+gzip", layer), http.StatusCreated)
	f.blocked["app@c"] = true
	f.expect(f.do("GET", "/v2/containers/app/blobs/"+layer, "key-a:ro", nil), http.StatusForbidden)
}

func TestDockerMultiArchAndScanSource(t *testing.T) {
	f := newFixture(t)
	cfg := []byte(`{"os":"linux"}`)
	layer := []byte("layer")
	cfgD, layerD := f.pushBlob("app", cfg), f.pushBlob("app", layer)
	child := imageManifest(cfgD, layerD, len(cfg), len(layer))
	childD := f.expect(f.do("PUT", "/v2/containers/app/manifests/"+sha256Digest(child), "key-a:rw", bytes.NewReader(child)), http.StatusCreated).Header().Get("Docker-Content-Digest")
	idx, _ := json.Marshal(map[string]interface{}{"schemaVersion": 2, "mediaType": mtOCIIndex, "manifests": []map[string]interface{}{
		{"mediaType": mtOCIManifest, "digest": childD, "size": len(child), "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
	}})
	f.expect(f.do("PUT", "/v2/containers/app/manifests/latest", "key-a:rw", bytes.NewReader(idx)), http.StatusCreated)
	w := f.expect(f.do("GET", "/v2/containers/app/manifests/latest", "key-a:ro", nil), http.StatusOK)
	if w.Header().Get("Content-Type") != mtOCIIndex {
		t.Fatalf("index media type %q", w.Header().Get("Content-Type"))
	}

	indexArtifact, _ := f.mem.FindArtifact(context.Background(), f.mem.repos[0], "app", "latest")
	archive, ok, err := scanSource(f.svc, indexArtifact)
	if err != nil || !ok {
		t.Fatalf("scan source: ok=%v err=%v", ok, err)
	}
	// The Trivy scanner detects image archives by the ustar magic
	if len(archive) < 262 || string(archive[257:262]) != "ustar" {
		t.Fatal("scan archive is not a ustar tarball")
	}
	entries := map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(archive))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		entries[h.Name], _ = io.ReadAll(tr)
	}
	for _, name := range []string{"oci-layout", "index.json", "blobs/sha256/" + strings.TrimPrefix(childD, "sha256:"),
		"blobs/sha256/" + strings.TrimPrefix(cfgD, "sha256:"), "blobs/sha256/" + strings.TrimPrefix(layerD, "sha256:")} {
		if _, ok := entries[name]; !ok {
			t.Fatalf("archive missing %s (have %v)", name, keysOf(entries))
		}
	}
	if !strings.Contains(string(entries["index.json"]), childD) {
		t.Fatalf("index.json should point at the platform manifest: %s", entries["index.json"])
	}
	// The `docker save` manifest Trivy needs to read the tar as an image
	var saved []struct {
		Config string
		Layers []string
	}
	if err := json.Unmarshal(entries["manifest.json"], &saved); err != nil || len(saved) != 1 {
		t.Fatalf("manifest.json: %v %s", err, entries["manifest.json"])
	}
	if saved[0].Config != "blobs/sha256/"+strings.TrimPrefix(cfgD, "sha256:") ||
		len(saved[0].Layers) != 1 || saved[0].Layers[0] != "blobs/sha256/"+strings.TrimPrefix(layerD, "sha256:") {
		t.Fatalf("manifest.json = %+v", saved)
	}
	for _, p := range append([]string{saved[0].Config}, saved[0].Layers...) {
		if _, ok := entries[p]; !ok {
			t.Fatalf("manifest.json points at %s, which is not in the archive", p)
		}
	}
	// Read it as Trivy does (go-containerregistry's docker-archive reader)
	img, err := tarball.Image(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(archive)), nil }, nil)
	if err != nil {
		t.Fatalf("not readable as a docker archive: %v", err)
	}
	if d, err := img.ConfigName(); err != nil || d.String() != cfgD {
		t.Fatalf("config %v %v, want %s", d, err, cfgD)
	}
	// Artifacts uploaded through the API are left to the normal scan path
	if _, ok, _ := scanSource(f.svc, &models.Artifact{Type: "npm", Metadata: map[string]interface{}{}}); ok {
		t.Fatal("non-registry artifact should not be handled")
	}
}

func keysOf(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestParseDockerPath(t *testing.T) {
	cases := map[string]dockerPath{
		"/containers/a/b/manifests/v1":        {"containers", "a/b", "manifest", "v1"},
		"/containers/app/blobs/sha256:ab":     {"containers", "app", "blob", "sha256:ab"},
		"/containers/app/blobs/uploads/":      {"containers", "app", "upload", ""},
		"/containers/app/blobs/uploads/u-1":   {"containers", "app", "upload", "u-1"},
		"/containers/app/tags/list":           {"containers", "app", "tags", ""},
		"/containers/x.y__z-w/manifests/v1.0": {"containers", "x.y__z-w", "manifest", "v1.0"},
	}
	for in, want := range cases {
		got, ok := parseDockerPath(in)
		if !ok || got != want {
			t.Errorf("%s: got %+v ok=%v", in, got, ok)
		}
	}
	for _, bad := range []string{"/containers/manifests/v1", "/containers/APP/manifests/v1", "/containers/a/../b/manifests/v1", "/containers/app/whatever"} {
		if _, ok := parseDockerPath(bad); ok {
			t.Errorf("%s should be rejected", bad)
		}
	}
}

// --- npm --------------------------------------------------------------------

func npmPublishBody(name, version string, tgz []byte, tags map[string]string) []byte {
	s1 := sha1.Sum(tgz)
	s512 := sha512.Sum512(tgz)
	body, _ := json.Marshal(map[string]interface{}{
		"_id": name, "name": name, "dist-tags": tags,
		"versions": map[string]interface{}{version: map[string]interface{}{
			"name": name, "version": version, "dependencies": map[string]string{"left-pad": "^1.0.0"},
			"dist": map[string]string{"shasum": hex.EncodeToString(s1[:]), "integrity": "sha512-" + base64.StdEncoding.EncodeToString(s512[:])},
		}},
		"_attachments": map[string]interface{}{name + "-" + version + ".tgz": map[string]interface{}{
			"content_type": "application/octet-stream", "data": base64.StdEncoding.EncodeToString(tgz), "length": len(tgz),
		}},
	})
	return body
}

func TestNPMPublishInstallAndTags(t *testing.T) {
	f := newFixture(t)
	tgz1, tgz2 := testTGZ("tarball-one"), testTGZ("tarball-two")
	pkg := "@acme/util"
	f.expect(f.do("PUT", "/npm/js/@acme%2futil", "key-a:rw", bytes.NewReader(npmPublishBody(pkg, "1.0.0", tgz1, map[string]string{"latest": "1.0.0"}))), http.StatusCreated)
	f.expect(f.do("PUT", "/npm/js/@acme%2futil", "key-a:rw", bytes.NewReader(npmPublishBody(pkg, "1.0.0", tgz1, map[string]string{"latest": "1.0.0"}))), http.StatusForbidden)
	f.expect(f.do("PUT", "/npm/js/@acme/util", "key-a:rw", bytes.NewReader(npmPublishBody(pkg, "2.0.0-beta.1", tgz2, map[string]string{"next": "2.0.0-beta.1"}))), http.StatusCreated)
	if len(f.scanned) != 2 {
		t.Fatalf("published versions not scanned: %d", len(f.scanned))
	}

	w := f.expect(f.do("GET", "/npm/js/@acme%2futil", "key-a:ro", nil), http.StatusOK)
	var doc struct {
		DistTags map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			Dependencies map[string]string `json:"dependencies"`
			Dist         struct{ Tarball, Shasum, Integrity string }
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.DistTags["latest"] != "1.0.0" || doc.DistTags["next"] != "2.0.0-beta.1" {
		t.Fatalf("dist-tags %v", doc.DistTags)
	}
	v1 := doc.Versions["1.0.0"]
	if v1.Dependencies["left-pad"] != "^1.0.0" || !strings.HasSuffix(v1.Dist.Tarball, "/npm/js/@acme/util/-/util-1.0.0.tgz") || v1.Dist.Shasum == "" {
		t.Fatalf("version doc %+v", v1)
	}
	tarPath := v1.Dist.Tarball[strings.Index(v1.Dist.Tarball, "/npm/"):]
	if got := f.expect(f.do("GET", tarPath, "key-a:ro", nil), http.StatusOK).Body.Bytes(); !bytes.Equal(got, tgz1) {
		t.Fatal("tarball differs")
	}

	// Promoting 2.0.0 to latest moves the tag off 1.0.0
	f.expect(f.do("PUT", "/npm/js/@acme/util", "key-a:rw", bytes.NewReader(npmPublishBody(pkg, "2.0.0", testTGZ("t3"), map[string]string{"latest": "2.0.0"}))), http.StatusCreated)
	w = f.expect(f.do("GET", "/npm/js/@acme/util", "key-a:ro", nil), http.StatusOK)
	json.Unmarshal(w.Body.Bytes(), &doc)
	if doc.DistTags["latest"] != "2.0.0" {
		t.Fatalf("latest not moved: %v", doc.DistTags)
	}

	// Policy block
	f.blocked[pkg+"@1.0.0"] = true
	f.expect(f.do("GET", tarPath, "key-a:ro", nil), http.StatusForbidden)
}

func TestNPMRejectsTamperingAndOtherTenants(t *testing.T) {
	f := newFixture(t)
	body := npmPublishBody("lib", "1.0.0", testTGZ("real"), nil)
	tampered := strings.Replace(string(body), base64.StdEncoding.EncodeToString(testTGZ("real")), base64.StdEncoding.EncodeToString(testTGZ("evil")), 1)
	f.expect(f.do("PUT", "/npm/js/lib", "key-a:rw", strings.NewReader(tampered)), http.StatusBadRequest)
	f.expect(f.do("PUT", "/npm/js/other-name", "key-a:rw", bytes.NewReader(body)), http.StatusBadRequest)
	f.expect(f.do("PUT", "/npm/js/lib", "key-a:ro", bytes.NewReader(body)), http.StatusForbidden)
	f.expect(f.do("PUT", "/npm/js/lib", "key-a:rw", bytes.NewReader(body)), http.StatusCreated)
	f.expect(f.do("GET", "/npm/js/lib", "key-b:rw", nil), http.StatusNotFound)
	f.expect(f.do("GET", "/npm/js/lib", "", nil), http.StatusUnauthorized)
	f.expect(f.do("DELETE", "/npm/js/lib", "key-a:rw", nil), http.StatusMethodNotAllowed)
}

func TestNPMLoginReturnsAPIKeyAsToken(t *testing.T) {
	f := newFixture(t)
	w := f.expect(f.do("PUT", "/npm/js/-/user/org.couchdb.user:alice", "", strings.NewReader(`{"name":"alice","password":"key-a:rw"}`)), http.StatusCreated)
	if !strings.Contains(w.Body.String(), `"token":"key-a:rw"`) {
		t.Fatalf("got %s", w.Body.String())
	}
	f.expect(f.do("PUT", "/npm/js/-/user/org.couchdb.user:alice", "", strings.NewReader(`{"name":"alice","password":"hunter2"}`)), http.StatusUnauthorized)
	req := httptest.NewRequest("GET", "/npm/js/-/whoami", nil)
	req.Header.Set("Authorization", "Bearer key-a:rw")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "alice") {
		t.Fatalf("whoami: %d %s", rec.Code, rec.Body.String())
	}
}

// --- PyPI -------------------------------------------------------------------

func twineUpload(name, version, filename string, data []byte, digest string) (io.Reader, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField(":action", "file_upload")
	mw.WriteField("name", name)
	mw.WriteField("version", version)
	mw.WriteField("filetype", "bdist_wheel")
	mw.WriteField("requires_python", ">=3.9")
	if digest != "" {
		mw.WriteField("sha256_digest", digest)
	}
	fw, _ := mw.CreateFormFile("content", filename)
	fw.Write(data)
	mw.Close()
	return &buf, mw.FormDataContentType()
}

func TestPyPIUploadIndexAndDownload(t *testing.T) {
	f := newFixture(t)
	wheel := testWheel("wheel-bytes")
	sum := strings.TrimPrefix(sha256Digest(wheel), "sha256:")
	body, ct := twineUpload("My_Package", "1.0.0", "my_package-1.0.0-py3-none-any.whl", wheel, sum)
	f.expect(f.do("POST", "/pypi/py/", "key-a:rw", body, "Content-Type", ct), http.StatusOK)
	body, ct = twineUpload("My_Package", "1.0.0", "my_package-1.0.0-py3-none-any.whl", wheel, sum)
	f.expect(f.do("POST", "/pypi/py/legacy/", "key-a:rw", body, "Content-Type", ct), http.StatusConflict)
	if len(f.scanned) != 1 || f.scanned[0].Name != "my-package" {
		t.Fatalf("scan queue %+v", f.scanned)
	}

	idx := f.expect(f.do("GET", "/pypi/py/simple/", "key-a:ro", nil), http.StatusOK).Body.String()
	if !strings.Contains(idx, `href="/pypi/py/simple/my-package/"`) {
		t.Fatalf("index: %s", idx)
	}
	f.expect(f.do("GET", "/pypi/py/simple/My_Package/", "key-a:ro", nil), http.StatusMovedPermanently)
	page := f.expect(f.do("GET", "/pypi/py/simple/my-package/", "key-a:ro", nil), http.StatusOK).Body.String()
	link := "/pypi/py/files/my-package/my_package-1.0.0-py3-none-any.whl#sha256=" + sum
	if !strings.Contains(page, link) || !strings.Contains(page, `data-requires-python="&gt;=3.9"`) {
		t.Fatalf("project page: %s", page)
	}
	got := f.expect(f.do("GET", strings.Split(link, "#")[0], "key-a:ro", nil), http.StatusOK).Body.Bytes()
	if !bytes.Equal(got, wheel) {
		t.Fatal("download differs")
	}
	f.blocked["my-package@my_package-1.0.0-py3-none-any.whl"] = true
	f.expect(f.do("GET", strings.Split(link, "#")[0], "key-a:ro", nil), http.StatusForbidden)
}

func TestPyPIRejectsBadUploads(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct{ name, file, digest string }{
		{"pkg", "../evil-1.0.tar.gz", ""},
		{"pkg", "other-1.0.tar.gz", ""},
		{"pkg", "pkg-1.0.exe", ""},
		{"pkg", "pkg-1.0.tar.gz", strings.Repeat("0", 64)},
	} {
		body, ct := twineUpload(tc.name, "1.0", tc.file, []byte("data"), tc.digest)
		f.expect(f.do("POST", "/pypi/py/", "key-a:rw", body, "Content-Type", ct), http.StatusBadRequest)
	}
	body, ct := twineUpload("pkg", "1.0", "pkg-1.0.tar.gz", []byte("data"), "")
	f.expect(f.do("POST", "/pypi/py/", "", body, "Content-Type", ct), http.StatusUnauthorized)
	body, ct = twineUpload("pkg", "1.0", "pkg-1.0.tar.gz", []byte("data"), "")
	f.expect(f.do("POST", "/pypi/js/", "key-a:rw", body, "Content-Type", ct), http.StatusNotFound) // wrong repo type
}

// --- auth -------------------------------------------------------------------

// When the license is expired, pushes over every protocol are refused while
// pulls keep working.
func TestWriteGateBlocksPushesButNotPulls(t *testing.T) {
	f := newFixture(t)
	tgz := testTGZ("tarball")
	f.expect(f.do("PUT", "/npm/js/util", "key-a:rw", bytes.NewReader(npmPublishBody("util", "1.0.0", tgz, map[string]string{"latest": "1.0.0"}))), http.StatusCreated)

	var gatedTenant uuid.UUID
	f.svc.WriteGate = func(_ context.Context, tenant uuid.UUID) error {
		gatedTenant = tenant
		return errors.New("the SecureStor license has expired")
	}
	w := f.expect(f.do("POST", "/v2/containers/team/app/blobs/uploads/", "key-a:rw", nil), http.StatusForbidden)
	if !strings.Contains(w.Body.String(), "DENIED") || !strings.Contains(w.Body.String(), "license has expired") {
		t.Fatalf("docker push error: %s", w.Body.String())
	}
	if gatedTenant != f.tenantA {
		t.Fatalf("gate saw tenant %s, want %s", gatedTenant, f.tenantA)
	}
	f.expect(f.do("PUT", "/npm/js/util", "key-a:rw", bytes.NewReader(npmPublishBody("util", "2.0.0", tgz, map[string]string{"latest": "2.0.0"}))), http.StatusForbidden)
	wheel := testWheel("wheel-bytes")
	sum := strings.TrimPrefix(sha256Digest(wheel), "sha256:")
	body, ct := twineUpload("pkg", "1.0.0", "pkg-1.0.0-py3-none-any.whl", wheel, sum)
	f.expect(f.do("POST", "/pypi/py/", "key-a:rw", body, "Content-Type", ct), http.StatusForbidden)

	// Reads are unaffected
	f.expect(f.do("GET", "/npm/js/util", "key-a:ro", nil), http.StatusOK)
	f.expect(f.do("GET", "/v2/", "key-a:ro", nil), http.StatusOK)
}

func TestCredentialChecks(t *testing.T) {
	keyID := strings.Repeat("a", 64)
	p := &Principal{Username: "ci", APIKey: true, Scopes: []string{"artifacts:read"}}
	checks := CredentialChecks{
		Token: func(tok string) (*Principal, error) {
			if tok == "h.p.s" {
				return &Principal{Username: "ui"}, nil
			}
			return nil, errors.New("bad")
		},
		APIKey: func(_ context.Context, k string) (*Principal, error) {
			if k == keyID+":secret" {
				return p, nil
			}
			return nil, errors.New("bad")
		},
		Password: func(_ context.Context, u, pw string) (*Principal, error) {
			if u == "alice" && pw == "pw" {
				return &Principal{Username: "alice"}, nil
			}
			return nil, errors.New("bad")
		},
	}
	try := func(header string) (*Principal, error) {
		r := httptest.NewRequest("GET", "/", nil)
		if header != "" {
			r.Header.Set("Authorization", header)
		}
		return checks.Authenticate(r)
	}
	basic := func(u, pw string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+pw)) }
	for name, h := range map[string]string{
		"basic key in password": basic("anything", keyID+":secret"),
		"basic key id + secret": basic(keyID, "secret"),
		"bearer key":            "Bearer " + keyID + ":secret",
		"bearer jwt":            "Bearer h.p.s",
		"password":              basic("alice", "pw"),
	} {
		if got, err := try(h); err != nil || got == nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, h := range map[string]string{
		"none": "", "wrong password": basic("alice", "nope"), "token user with password": basic("__token__", "pw"), "digest scheme": "Digest x",
	} {
		if _, err := try(h); err == nil {
			t.Errorf("%s should fail", name)
		}
	}
	if !p.CanRead() || p.CanWrite() {
		t.Fatal("read scope handling")
	}
	if (&Principal{}).CanWrite() {
		t.Fatal("a session whose role does not allow writes must not push")
	}
	if !(&Principal{RoleMayWrite: true}).CanWrite() {
		t.Fatal("sessions of contributor roles can write")
	}
	if (&Principal{APIKey: true, Scopes: []string{"artifacts:write"}}).CanWrite() {
		t.Fatal("an API key cannot push for a read-only owner")
	}
}

func TestMain(m *testing.M) {
	os.Unsetenv("PUBLIC_URL")
	os.Exit(m.Run())
}

func TestCredentialChecksAdmit(t *testing.T) {
	var admitted []string
	checks := CredentialChecks{
		Password: func(_ context.Context, u, pw string) (*Principal, error) {
			if pw == "pw" {
				return &Principal{Username: u}, nil
			}
			return nil, errors.New("bad")
		},
		Admit: func(_ *http.Request, p *Principal) error {
			admitted = append(admitted, p.Username)
			if p.Username == "outside" {
				return errors.New("network not allowed")
			}
			return nil
		},
	}
	try := func(u, pw string) (*Principal, error) {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u+":"+pw)))
		return checks.Authenticate(r)
	}
	if p, err := try("inside", "pw"); err != nil || p == nil {
		t.Fatalf("admitted principal refused: %v", err)
	}
	if p, err := try("outside", "pw"); err == nil || p != nil {
		t.Fatal("refused principal authenticated")
	}
	if _, err := try("inside", "wrong"); err == nil {
		t.Fatal("bad password accepted")
	}
	if len(admitted) != 2 {
		t.Fatalf("Admit must run only for authenticated principals: %v", admitted)
	}
}

// Every scope the server offers when an API key is created must mean the same
// thing to the registries (an admin:all key was refused pushes).
func TestAPIKeyScopes(t *testing.T) {
	for _, tc := range []struct {
		scopes      []string
		read, write bool
	}{
		{[]string{"admin:all"}, true, true},
		{[]string{"admin"}, true, true},
		{[]string{"*"}, true, true},
		{[]string{"write"}, true, true},
		{[]string{"read"}, true, false},
		{[]string{"artifacts:write"}, true, true},
		{[]string{"artifacts.write"}, true, true},
		{[]string{"artifacts:read"}, true, false},
		{[]string{"artifacts:admin"}, true, true},
		{[]string{"artifacts:delete"}, true, true},
		{[]string{"artifact:read", "artifact:write"}, true, true}, // the defaults offered at key creation
		{[]string{"artifact:write"}, true, true},
		{[]string{"repo:read", "repo:write", "security:read"}, false, false},
		{[]string{"repositories:write", "scans:write"}, false, false},
		{[]string{"artifact:delete"}, false, false},
		{nil, false, false},
	} {
		p := &Principal{APIKey: true, Scopes: tc.scopes, RoleMayWrite: true}
		if p.CanRead() != tc.read || p.CanWrite() != tc.write {
			t.Errorf("%v: read %v write %v, want %v %v", tc.scopes, p.CanRead(), p.CanWrite(), tc.read, tc.write)
		}
	}
	// The key cannot do more than its owner's role
	viewer := &Principal{APIKey: true, Scopes: []string{"admin:all"}, RoleMayWrite: false}
	if viewer.CanWrite() {
		t.Error("a read-only role's admin:all key must not push")
	}
}

// Both publishes pass the "already published" check before either is recorded.
func TestNPMConcurrentPublishKeepsOne(t *testing.T) {
	f := newFixture(t)
	const n = 16
	codes, bodies := make([]int, n), make([][]byte, n)
	var wg sync.WaitGroup
	for i := range n {
		bodies[i] = npmPublishBody("lib", "1.0.0", testTGZ(strings.Repeat("t", i+1)), map[string]string{"latest": "1.0.0"})
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = f.do("PUT", "/npm/js/lib", "key-a:rw", bytes.NewReader(bodies[i])).Code
		}()
	}
	wg.Wait()
	created := 0
	for _, c := range codes {
		if c == http.StatusCreated {
			created++
		} else if c != http.StatusForbidden {
			t.Errorf("status %d", c)
		}
	}
	if created != 1 || len(f.mem.artifacts) != 1 || len(f.mem.blobs) != 1 {
		t.Fatalf("%d created, %d artifacts, %d blobs; want 1 of each", created, len(f.mem.artifacts), len(f.mem.blobs))
	}
}

// testTGZ is an npm tarball holding content.
func testTGZ(content string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range [][2]string{{"package/index.js", content}, {"package/package.json", "{}"}} {
		_ = tw.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(f[1]))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// testWheel is a wheel holding content, uncompressed.
func testWheel(content string) []byte { return wheelWith(content, "Name: m\n") }

func testWheelRequiring(python string) []byte {
	return wheelWith("x", "Metadata-Version: 2.1\nName: m\nRequires-Python: "+python+"\nSummary: a test\n\nRequires-Python: not this\n")
}

func wheelWith(content, metadata string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range [][2]string{{"m/__init__.py", content}, {"m-1.0.dist-info/METADATA", metadata}} {
		w, _ := zw.CreateHeader(&zip.FileHeader{Name: f[0], Method: zip.Store})
		_, _ = w.Write([]byte(f[1]))
	}
	zw.Close()
	return buf.Bytes()
}

func TestNPMRefusesWhatIsNotAPackage(t *testing.T) {
	f := newFixture(t)
	put := func(version string, body []byte) *httptest.ResponseRecorder {
		return f.do("PUT", "/npm/js/lib", "key-a:rw", bytes.NewReader(body))
	}
	good := testTGZ("x")
	for _, v := range []string{"01.0.0", "1.0", "1.0.0-01", "1.0.0-", "1.0.0-a..b", "1.0.0+", "1.0.0-" + strings.Repeat("a", 255)} {
		f.expect(put(v, npmPublishBody("lib", v, good, nil)), http.StatusBadRequest)
	}
	for _, v := range []string{"0.0.0", "1.0.0-0", "1.0.0-alpha.1+build.05", "1.0.0-0a", "10.20.30"} {
		f.expect(put(v, npmPublishBody("lib", v, good, nil)), http.StatusCreated)
	}
	var plain bytes.Buffer
	gz := gzip.NewWriter(&plain)
	_, _ = gz.Write([]byte("not a tar, just some text that is compressed"))
	gz.Close()
	for _, tgz := range [][]byte{[]byte("not a tarball"), plain.Bytes(), good[:len(good)/2]} {
		f.expect(put("2.0.0", npmPublishBody("lib", "2.0.0", tgz, nil)), http.StatusBadRequest)
	}
	nullManifest := `{"name":"lib","versions":{"2.0.0":null},"_attachments":{"l.tgz":{"data":"` + base64.StdEncoding.EncodeToString(good) + `"}}}`
	f.expect(put("2.0.0", []byte(nullManifest)), http.StatusBadRequest)
}

func TestPyPIRefusesWhatIsNotAPackage(t *testing.T) {
	f := newFixture(t)
	wheel := testWheel("x")
	try := func(name, version, file string, data []byte, want int) {
		t.Helper()
		body, ct := twineUpload(name, version, file, data, "")
		if w := f.do("POST", "/pypi/py/", "key-a:rw", body, "Content-Type", ct); w.Code != want {
			t.Errorf("%s %s %s: %d %s, want %d", name, version, file, w.Code, w.Body, want)
		}
	}
	try("pkg", "1.0", "pkg-1.0-py3-none-any.whl", []byte("garbage"), 400)
	try("pkg", "1.0", "pkg-1.0.tar.gz", []byte("garbage"), 400)
	try("pkg", "9.9", "pkg-1.0-py3-none-any.whl", wheel, 400)
	try("pkg", "9.9", "pkg-1.0.tar.gz", testTGZ("x"), 400)
	try("pkg", "not!!version", "pkg-1.0-py3-none-any.whl", wheel, 400)
	try("pkg", "1.0", "pkg-1.0-"+strings.Repeat("p", 250)+"-none-any.whl", wheel, 400)
	try("pkg", "1.0", "pkg-1.0-py3-none-any.whl", wheel, 200)
	try("pkg", "1.0", "pkg-1.0.tar.gz", testTGZ("x"), 200)
	// A real name that is longer than the 100 characters once allowed
	try("opencv-contrib-python-headless", "4.10.0.84", "opencv_contrib_python_headless-4.10.0.84-cp37-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", wheel, 200)
}

func TestPyPIFileMatches(t *testing.T) {
	for _, c := range []struct {
		file, project, version string
		want                   bool
	}{
		{"my_pkg-1.0-py3-none-any.whl", "my-pkg", "1.0", true},
		{"my_pkg-1.0-1-py3-none-any.whl", "my-pkg", "1.0.0", true},
		{"torch-2.1.0+cu118-cp311-cp311-linux_x86_64.whl", "torch", "2.1.0+cu118", true},
		{"torch-2.1.0_cu118-cp311-cp311-linux_x86_64.whl", "torch", "2.1.0+cu118", true},
		{"pkg-1.0b1-py3-none-any.whl", "pkg", "1.0-beta1", true},
		{"pkg-1.0.post2.dev3.tar.gz", "pkg", "1.0.post2.dev3", true},
		{"pkg-1.0rc1.tar.gz", "pkg", "1.0.c1", true},
		{"pkg-1.0-1.tar.gz", "pkg", "1.0.post1", true},
		{"my-pkg-name-2.3.tar.gz", "my-pkg-name", "2.3", true},
		{"my.pkg-2.3.zip", "my-pkg", "2.3", true},
		{"pytz-2004d.tar.bz2", "pytz", "2004d", true},
		{"pkg-1!2.0.tar.gz", "pkg", "1!2.0", true},
		{"pkg-1.0.tar.gz", "pkg", "1.1", false},
		{"pkg-1.0b1.tar.gz", "pkg", "1.0", false},
		{"pkg-extra-1.0.tar.gz", "pkg", "1.0", false},
		{"pkg-1.0.whl", "pkg", "1.0", false},
	} {
		if got := pypiFileMatches(c.file, c.project, c.version); got != c.want {
			t.Errorf("pypiFileMatches(%q, %q, %q) = %v", c.file, c.project, c.version, got)
		}
	}
}
