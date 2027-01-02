package handlers

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/storage"
	"github.com/securestor/securestor/internal/virtualrepo"
)

type uploadEnv struct {
	db     *sql.DB
	tenant uuid.UUID
	h      *UploadDownloadHandler
	router *gin.Engine
}

func newUploadEnv(t *testing.T) *uploadEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := sbomTestDB(t)
	e := &uploadEnv{db: db}
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1,$1) RETURNING tenant_id`, "up-"+uuid.NewString()[:8]).Scan(&e.tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, e.tenant) })
	blobs, err := storage.NewBlobStorage(storage.StorageConfig{BasePath: t.TempDir(), DataShards: 2, ParityShards: 1})
	if err != nil {
		t.Fatal(err)
	}
	artifacts := service.NewArtifactService(repository.NewArtifactRepository(db), db)
	e.h = NewUploadDownloadHandler(artifacts, service.NewRepositoryService(repository.NewRepositoryRepository(db)),
		nil, nil, nil, nil, nil, blobs, &UploadDownloadConfig{ErasureDataShards: 2, ErasureParityShards: 1})
	e.h.SetVirtualRepositories(virtualrepo.NewStore(db))
	e.router = gin.New()
	e.router.Use(func(c *gin.Context) { c.Set("tenant_id", e.tenant) })
	e.h.RegisterRoutes(e.router.Group("/"))
	e.router.POST("/artifacts", NewArtifactHandler(artifacts, nil).CreateArtifact)
	return e
}

func (e *uploadEnv) repo(t *testing.T, typ, kind string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := e.db.QueryRow(`INSERT INTO repositories (tenant_id, name, type, settings)
		VALUES ($1, $2, $3, jsonb_build_object('repository_type', $4::text)) RETURNING repository_id`,
		e.tenant, typ+"-"+uuid.NewString()[:8], typ, kind).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *uploadEnv) upload(repo uuid.UUID, name, version, content string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range map[string]string{"name": name, "version": version, "repository_id": repo.String()} {
		_ = mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("file", "file.bin")
	_, _ = fw.Write([]byte(content))
	mw.Close()
	req := httptest.NewRequest("POST", "/artifacts/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	w := httptest.NewRecorder()
	e.router.ServeHTTP(w, req)
	return w
}

func (e *uploadEnv) download(id string) string {
	w := httptest.NewRecorder()
	e.router.ServeHTTP(w, httptest.NewRequest("GET", "/artifacts/"+id+"/download", nil))
	if w.Code != http.StatusOK {
		return w.Result().Status
	}
	return w.Body.String()
}

func uploadedID(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var r struct{ ID string }
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &r) != nil {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	return r.ID
}

func TestUploadDoesNotReplacePublishedPackageVersions(t *testing.T) {
	e := newUploadEnv(t)
	for _, typ := range []string{"npm", "pypi", "nuget"} {
		repo := e.repo(t, typ, "local")
		id := uploadedID(t, e.upload(repo, "lib", "1.0.0", "original"))
		if w := e.upload(repo, "lib", "1.0.0", "replaced"); w.Code != http.StatusConflict {
			t.Errorf("%s: replacing a version: %d %s", typ, w.Code, w.Body)
		}
		if got := e.download(id); got != "original" {
			t.Errorf("%s: content after a refused upload: %q", typ, got)
		}
		uploadedID(t, e.upload(repo, "lib", "1.0.1", "next"))
	}
	// Other types keep replacing, as documented
	repo := e.repo(t, "generic", "local")
	uploadedID(t, e.upload(repo, "lib", "1.0.0", "original"))
	if got := e.download(uploadedID(t, e.upload(repo, "lib", "1.0.0", "replaced"))); got != "replaced" {
		t.Errorf("generic content after replacing: %q", got)
	}
}

func TestUploadedNPMPackageHasHashes(t *testing.T) {
	e := newUploadEnv(t)
	id := uploadedID(t, e.upload(e.repo(t, "npm", "local"), "lib", "1.0.0", "abc"))
	var sum, integrity string
	if err := e.db.QueryRow(`SELECT metadata->>'npm_shasum', metadata->>'npm_integrity' FROM artifacts WHERE artifact_id = $1`, id).Scan(&sum, &integrity); err != nil {
		t.Fatal(err)
	}
	if sum != "a9993e364706816aba3e25717850c26c9cd0d89d" || !strings.HasPrefix(integrity, "sha512-3a81oZNherrMQXNJ") {
		t.Fatalf("shasum %s integrity %s", sum, integrity)
	}
}

func TestConcurrentUploadsKeepOneVersion(t *testing.T) {
	e := newUploadEnv(t)
	repo := e.repo(t, "npm", "local")
	const n = 12
	res := make([]*httptest.ResponseRecorder, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() { defer wg.Done(); res[i] = e.upload(repo, "lib", "1.0.0", strings.Repeat("x", i+1)) }()
	}
	wg.Wait()
	created := 0
	for i, w := range res {
		switch w.Code {
		case http.StatusCreated:
			created++
			if got := e.download(uploadedID(t, w)); got != strings.Repeat("x", i+1) {
				t.Errorf("the accepted upload's content is not what is served: %d bytes, want %d", len(got), i+1)
			}
		case http.StatusConflict:
		default:
			t.Errorf("upload %d: %d %s", i, w.Code, w.Body)
		}
	}
	if created != 1 {
		t.Fatalf("%d uploads succeeded, want 1", created)
	}
}

func TestUploadToVirtualRepositoryGoesToItsDeployRepository(t *testing.T) {
	e := newUploadEnv(t)
	virtual, local := e.repo(t, "npm", "virtual"), e.repo(t, "npm", "local")
	if w := e.upload(virtual, "lib", "1.0.0", "x"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("no deploy repository: %d %s", w.Code, w.Body)
	}
	if err := virtualrepo.NewStore(e.db).SetMembers(context.Background(), e.tenant, virtual, []uuid.UUID{local}, &local); err != nil {
		t.Fatal(err)
	}
	id := uploadedID(t, e.upload(virtual, "lib", "1.0.0", "content"))
	var in uuid.UUID
	if err := e.db.QueryRow(`SELECT repository_id FROM artifacts WHERE artifact_id = $1`, id).Scan(&in); err != nil {
		t.Fatal(err)
	}
	if in != local {
		t.Fatalf("stored in %s, want the deploy repository %s", in, local)
	}
	if got := e.download(id); got != "content" {
		t.Fatalf("download: %q", got)
	}
}

func TestCreateArtifactMetadataNeverReplaces(t *testing.T) {
	e := newUploadEnv(t)
	repo := e.repo(t, "generic", "local")
	id := uploadedID(t, e.upload(repo, "lib", "1.0.0", "original"))
	post := func(repo uuid.UUID, version string) int {
		body, _ := json.Marshal(map[string]any{"name": "lib", "version": version, "type": "generic", "repository_id": repo})
		w := httptest.NewRecorder()
		e.router.ServeHTTP(w, httptest.NewRequest("POST", "/artifacts", bytes.NewReader(body)))
		return w.Code
	}
	if got := post(repo, "1.0.0"); got != http.StatusConflict {
		t.Errorf("existing: %d", got)
	}
	if got := post(repo, "2.0.0"); got != http.StatusCreated {
		t.Errorf("new: %d", got)
	}
	if got := post(uuid.New(), "1.0.0"); got != http.StatusNotFound {
		t.Errorf("unknown repository: %d", got)
	}
	if got := e.download(id); got != "original" {
		t.Errorf("content: %q", got)
	}
}

func TestUploadRefusesFieldsTheDatabaseCannotHold(t *testing.T) {
	e := newUploadEnv(t)
	repo := e.repo(t, "generic", "local")
	long := strings.Repeat("n", 256)
	for what, f := range map[string][2]string{
		"blank name": {"   ", "1"}, "long name": {long, "1"}, "long version": {"lib", long}, "NUL": {"li\x00b", "1"},
	} {
		if w := e.upload(repo, f[0], f[1], "x"); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", what, w.Code, w.Body)
		}
	}
	if got := e.download(uploadedID(t, e.upload(repo, long[:255], long[:255], "x"))); got != "x" {
		t.Errorf("longest name and version: %q", got)
	}
}

func TestUploadRefusesZipBombUnderAnotherName(t *testing.T) {
	e := newUploadEnv(t)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("a.class")
	_, _ = w.Write(make([]byte, 20<<20))
	zw.Close()
	if w := e.upload(e.repo(t, "maven", "local"), "bomb", "1", buf.String()); w.Code != http.StatusBadRequest {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestUploadedGoModuleIsChecked(t *testing.T) {
	e := newUploadEnv(t)
	repo := e.repo(t, "go", "local")
	const mod = "module example.com/m\n"
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range [][2]string{{"go.mod", mod}, {"m.go", "package m\n"}, {"vendor/example.com/x/x.go", "package x\n"}} {
		w, _ := zw.Create("example.com/m@v1.0.0/" + f[0])
		_, _ = w.Write([]byte(f[1]))
	}
	zw.Close()
	if w := e.upload(repo, "example.com/m", "v1.0.1", buf.String()); w.Code != http.StatusBadRequest {
		t.Errorf("another version than in the zip: %d %s", w.Code, w.Body)
	}
	id := uploadedID(t, e.upload(repo, "example.com/m", "v1.0.0", buf.String()))
	var goMod, sum string
	if err := e.db.QueryRow(`SELECT metadata->>'go_mod', metadata->>'go_sum' FROM artifacts WHERE artifact_id = $1`, id).Scan(&goMod, &sum); err != nil {
		t.Fatal(err)
	}
	if goMod != mod || !strings.HasPrefix(sum, "h1:") {
		t.Errorf("go.mod %q, sum %q", goMod, sum)
	}
	stored := e.download(id)
	zr, err := zip.NewReader(strings.NewReader(stored), int64(len(stored)))
	if err != nil || len(zr.File) != 2 {
		t.Errorf("the stored zip still has the vendored file: %v", err)
	}
	if w := e.upload(repo, "example.com/m", "v1.0.0", buf.String()); w.Code != http.StatusConflict {
		t.Errorf("replacing a version: %d %s", w.Code, w.Body)
	}
}

func TestUploadedTerraformModuleIsChecked(t *testing.T) {
	e := newUploadEnv(t)
	repo := e.repo(t, "terraform", "local")
	pack := func(name string) string {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644})
		tw.Close()
		gz.Close()
		return buf.String()
	}
	module := pack("main.tf")
	for _, c := range [][3]string{{"vpc", "1.0.0", module}, {"vpc/aws", "latest", module}, {"vpc/aws", "1.0.0", pack("vpc/main.tf")}, {"vpc/aws", "1.0.0", "x"}} {
		if w := e.upload(repo, c[0], c[1], c[2]); w.Code != http.StatusBadRequest {
			t.Errorf("%s %s: %d %s", c[0], c[1], w.Code, w.Body)
		}
	}
	if got := e.download(uploadedID(t, e.upload(repo, "vpc/aws", "1.0.0", module))); got != module {
		t.Error("the stored module differs")
	}
	if w := e.upload(repo, "vpc/aws", "1.0.0", module); w.Code != http.StatusConflict {
		t.Errorf("replacing a version: %d %s", w.Code, w.Body)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	_, _ = zw.Create("terraform-provider-acme_v1.0.0")
	zw.Close()
	for _, c := range [][3]string{{"acme/linux_amd64", "1.0.0", module}, {"acme/linux_amd64", "latest", buf.String()}, {"other/linux_amd64", "1.0.0", buf.String()}, {"vpc/aws", "2.0.0", buf.String()}} {
		if w := e.upload(repo, c[0], c[1], c[2]); w.Code != http.StatusBadRequest {
			t.Errorf("%s %s: %d %s", c[0], c[1], w.Code, w.Body)
		}
	}
	if got := e.download(uploadedID(t, e.upload(repo, "acme/linux_amd64", "1.0.0", buf.String()))); got != buf.String() {
		t.Error("the stored provider differs")
	}
}

func TestUploadRefusesDistributionPackages(t *testing.T) {
	e := newUploadEnv(t)
	for _, typ := range []string{"apt", "rpm"} {
		if w := e.upload(e.repo(t, typ, "local"), "hello", "1.0", "x"); w.Code != http.StatusNotImplemented || !strings.Contains(w.Body.String(), "/"+typ+"/") {
			t.Errorf("%s package upload: %d %s", typ, w.Code, w.Body)
		}
	}
}

// An upload cannot take the place of a commit that a Hugging Face client made.
func TestUploadRefusesCommitVersions(t *testing.T) {
	e := newUploadEnv(t)
	for _, typ := range []string{"model", "dataset"} {
		repo := e.repo(t, typ, "local")
		if w := e.upload(repo, "acme/m", strings.Repeat("a1", 20), "x"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "commit") {
			t.Errorf("%s: %d %s", typ, w.Code, w.Body)
		}
		if w := e.upload(repo, "acme/m", "1.0", "x"); w.Code != http.StatusCreated {
			t.Errorf("%s: %d %s", typ, w.Code, w.Body)
		}
	}
}

func TestUploadRefusesConanPackages(t *testing.T) {
	e := newUploadEnv(t)
	if w := e.upload(e.repo(t, "conan", "local"), "zlib", "1.3.1", "x"); w.Code != http.StatusNotImplemented || !strings.Contains(w.Body.String(), "conan upload") {
		t.Errorf("package upload: %d %s", w.Code, w.Body)
	}
}

func TestUploadRefusesCrates(t *testing.T) {
	e := newUploadEnv(t)
	if w := e.upload(e.repo(t, "cargo", "local"), "lib", "1.0.0", "x"); w.Code != http.StatusNotImplemented || !strings.Contains(w.Body.String(), "cargo publish") {
		t.Errorf("crate upload: %d %s", w.Code, w.Body)
	}
}
