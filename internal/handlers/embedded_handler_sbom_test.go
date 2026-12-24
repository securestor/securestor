package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/sbom"
	"github.com/securestor/securestor/internal/service"
)

// These tests need a disposable PostgreSQL database (see internal/embedded/sbom_integration_test.go):
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_sbom_test?sslmode=disable go test ./internal/handlers/
var migrateOnce sync.Once

func sbomTestDB(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatalf("refusing to run: database name in TEST_DATABASE_URL must contain \"test\"")
	}
	db, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var migrateErr error
	migrateOnce.Do(func() { migrateErr = database.RunMigrations(db) })
	if migrateErr != nil {
		t.Fatalf("migrations: %v", migrateErr)
	}
	return db
}

type sbomEnv struct {
	db       *sql.DB
	h        *EmbeddedHandler
	tenantA  uuid.UUID
	tenantB  uuid.UUID
	artifact uuid.UUID
}

func newSBOMEnv(t *testing.T) *sbomEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := sbomTestDB(t)
	e := &sbomEnv{db: db, h: NewEmbeddedHandler(embedded.NewService(db, nil), nil, nil)}
	e.h.SetAuditLogService(service.NewAuditLogService(db))

	var repo uuid.UUID
	for _, tid := range []*uuid.UUID{&e.tenantA, &e.tenantB} {
		slug := "h-" + uuid.NewString()[:8]
		if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1,$1) RETURNING tenant_id`, slug).Scan(tid); err != nil {
			t.Fatal(err)
		}
		id := *tid
		t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, id) })
	}
	if err := db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1,$2,'firmware') RETURNING repository_id`,
		e.tenantA, "r-"+uuid.NewString()[:8]).Scan(&repo); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum)
		VALUES ($1,$2,'gateway-fw','1.0.0','firmware',1,'sha256:x') RETURNING artifact_id`, e.tenantA, repo).Scan(&e.artifact); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *sbomEnv) do(tenant uuid.UUID, method, path, contentType string, body []byte) *httptest.ResponseRecorder {
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("tenant_id", tenant) })
	e.h.RegisterRoutes(r.Group("/api/v1"))
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

const handlerSBOM = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
 {"type":"library","name":"openssl","version":"3.0.13","purl":"pkg:generic/openssl@3.0.13"},
 {"type":"library","name":"zlib","version":"1.3.1","purl":"pkg:generic/zlib@1.3.1"}]}`

func (e *sbomEnv) sbomPath(suffix string) string {
	return "/api/v1/embedded/artifacts/" + e.artifact.String() + "/sbom" + suffix
}

func decode(t *testing.T, w *httptest.ResponseRecorder, v interface{}) {
	t.Helper()
	if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
		t.Fatalf("response is not JSON: %v\n%s", err, w.Body.String())
	}
}

func TestSBOMEndpointsRoundTrip(t *testing.T) {
	e := newSBOMEnv(t)

	if w := e.do(e.tenantA, http.MethodGet, e.sbomPath(""), "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("GET before upload: %d", w.Code)
	}

	w := e.do(e.tenantA, http.MethodPut, e.sbomPath(""), "application/json", []byte(handlerSBOM))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT: %d %s", w.Code, w.Body.String())
	}
	var sum embedded.SBOMSummary
	decode(t, w, &sum)
	if sum.Format != "cyclonedx" || sum.ComponentCount != 2 || sum.Source != "uploaded" || sum.ArtifactID != e.artifact {
		t.Fatalf("summary = %+v", sum)
	}

	w = e.do(e.tenantA, http.MethodGet, e.sbomPath(""), "", nil)
	var got embedded.SBOMSummary
	decode(t, w, &got)
	if w.Code != http.StatusOK || got.ID != sum.ID {
		t.Fatalf("GET: %d %s", w.Code, w.Body.String())
	}

	w = e.do(e.tenantA, http.MethodGet, e.sbomPath("/download"), "", nil)
	if w.Code != http.StatusOK || w.Body.String() != handlerSBOM {
		t.Fatalf("download must return the original bytes: %d", w.Code)
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") || w.Header().Get("X-Content-Type-Options") != "nosniff" ||
		!strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Errorf("download headers = %v", w.Header())
	}

	w = e.do(e.tenantA, http.MethodGet, e.sbomPath("/components?q=ZLIB"), "", nil)
	var list struct {
		Components []sbom.Component `json:"components"`
		Total      int              `json:"total"`
	}
	decode(t, w, &list)
	if w.Code != http.StatusOK || list.Total != 1 || len(list.Components) != 1 || list.Components[0].Name != "zlib" {
		t.Fatalf("components: %d %+v", w.Code, list)
	}

	w = e.do(e.tenantA, http.MethodGet, "/api/v1/embedded/components?name=OpenSSL&version=3.0.13", "", nil)
	var hits struct {
		Artifacts []embedded.ComponentHit `json:"artifacts"`
	}
	decode(t, w, &hits)
	if w.Code != http.StatusOK || len(hits.Artifacts) != 1 || hits.Artifacts[0].ArtifactID != e.artifact {
		t.Fatalf("search: %d %s", w.Code, w.Body.String())
	}
	if w := e.do(e.tenantA, http.MethodGet, "/api/v1/embedded/components", "", nil); w.Code != http.StatusBadRequest {
		t.Errorf("search without a name: %d", w.Code)
	}
}

func TestSBOMUploadAcceptsMultipartFile(t *testing.T) {
	e := newSBOMEnv(t)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "bom.json")
	_, _ = fw.Write([]byte(handlerSBOM))
	_ = mw.Close()

	if w := e.do(e.tenantA, http.MethodPut, e.sbomPath(""), mw.FormDataContentType(), buf.Bytes()); w.Code != http.StatusOK {
		t.Fatalf("multipart upload: %d %s", w.Code, w.Body.String())
	}

	var noFile bytes.Buffer
	mw = multipart.NewWriter(&noFile)
	_ = mw.WriteField("other", "x")
	_ = mw.Close()
	if w := e.do(e.tenantA, http.MethodPut, e.sbomPath(""), mw.FormDataContentType(), noFile.Bytes()); w.Code != http.StatusBadRequest {
		t.Fatalf("multipart without a file field: %d", w.Code)
	}
}

func TestSBOMUploadRejections(t *testing.T) {
	e := newSBOMEnv(t)
	cases := map[string]struct {
		body []byte
		want int
	}{
		"empty body":     {nil, http.StatusBadRequest},
		"not an sbom":    {[]byte(`{"hello":"world"}`), http.StatusBadRequest},
		"no components":  {[]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`), http.StatusBadRequest},
		"just too large": {bytes.Repeat([]byte(" "), sbom.MaxDocumentBytes+1), http.StatusRequestEntityTooLarge},
		"far too large":  {bytes.Repeat([]byte(" "), sbom.MaxDocumentBytes+(4<<20)), http.StatusRequestEntityTooLarge},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := e.do(e.tenantA, http.MethodPut, e.sbomPath(""), "application/json", tc.body)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d (%s)", w.Code, tc.want, w.Body.String())
			}
			var resp map[string]string
			decode(t, w, &resp)
			if resp["error"] == "" {
				t.Error("rejections must explain why")
			}
		})
	}
	if w := e.do(e.tenantA, http.MethodGet, e.sbomPath(""), "", nil); w.Code != http.StatusNotFound {
		t.Errorf("rejected uploads must store nothing, GET = %d", w.Code)
	}
	if w := e.do(e.tenantA, http.MethodPut, "/api/v1/embedded/artifacts/not-a-uuid/sbom", "application/json", []byte(handlerSBOM)); w.Code != http.StatusBadRequest {
		t.Errorf("bad artifact id: %d", w.Code)
	}
}

func TestSBOMEndpointsAreTenantScoped(t *testing.T) {
	e := newSBOMEnv(t)
	if w := e.do(e.tenantA, http.MethodPut, e.sbomPath(""), "application/json", []byte(handlerSBOM)); w.Code != http.StatusOK {
		t.Fatalf("setup upload: %d", w.Code)
	}
	for _, p := range []string{"", "/download", "/components"} {
		if w := e.do(e.tenantB, http.MethodGet, e.sbomPath(p), "", nil); w.Code != http.StatusNotFound {
			t.Errorf("GET %q as another tenant: %d, want 404", p, w.Code)
		}
	}
	if w := e.do(e.tenantB, http.MethodPut, e.sbomPath(""), "application/json", []byte(handlerSBOM)); w.Code != http.StatusNotFound {
		t.Errorf("PUT as another tenant: %d, want 404", w.Code)
	}
	w := e.do(e.tenantB, http.MethodGet, "/api/v1/embedded/components?name=openssl", "", nil)
	var hits struct{ Total int }
	decode(t, w, &hits)
	if hits.Total != 0 {
		t.Errorf("component search leaked %d artifacts across tenants", hits.Total)
	}

	r := gin.New() // no tenant in the context at all
	e.h.RegisterRoutes(r.Group("/api/v1"))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, e.sbomPath(""), nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("without tenant context: %d, want 401", rec.Code)
	}
}

func TestSBOMUploadIsAudited(t *testing.T) {
	e := newSBOMEnv(t)
	if w := e.do(e.tenantA, http.MethodPut, e.sbomPath(""), "application/json", []byte(handlerSBOM)); w.Code != http.StatusOK {
		t.Fatalf("upload: %d", w.Code)
	}
	var meta []byte
	err := e.db.QueryRow(`SELECT metadata FROM audit_logs WHERE tenant_id = $1 AND resource_id = $2 AND action = 'sbom_upload'`,
		e.tenantA, e.artifact.String()).Scan(&meta)
	if err != nil {
		t.Fatalf("no audit record for the SBOM upload: %v", err)
	}
	var m map[string]interface{}
	_ = json.Unmarshal(meta, &m)
	if len(m["sha256"].(string)) != 64 || m["format"] != "cyclonedx" || m["component_count"] != float64(2) {
		t.Errorf("audit metadata = %v", m)
	}
}
