package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/artifactdata"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
)

func helmTestChart(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := "apiVersion: v2\nname: app\nversion: 1.0.0\n"
	if err := tw.WriteHeader(&tar.Header{Name: "app/Chart.yaml", Mode: 0600, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A chart comes back unchanged through the Helm addresses, with and without
// encryption, also from a repository named "charts".
func TestHelmChartUploadAndDownload(t *testing.T) {
	f := newRemovalFixture(t)
	gin.SetMode(gin.TestMode)
	chart := helmTestChart(t)

	for _, tc := range []struct {
		repo      string
		encrypted bool
	}{{"charts", true}, {"mine", true}, {"plain", false}} {
		t.Run(tc.repo, func(t *testing.T) {
			f.exec(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'helm')`, f.tenant, tc.repo)
			h := NewHelmHandler(t.TempDir(), nil, service.NewRepositoryService(repository.NewRepositoryRepository(f.db)),
				repository.NewArtifactRepository(f.db), nil)
			h.SetContentStore(&artifactdata.Store{Blobs: f.blobs, Encrypt: tc.encrypted,
				Encryption: encrypt.NewEncryptionService(encrypt.NewMockKMSClient()), KMSKeyID: "k"}, nil)
			tenant := f.tenant
			r := gin.New()
			h.RegisterRoutes(r.Group("/helm", func(c *gin.Context) { c.Set("tenant_id", tenant); c.Set("user_id", f.user) }))
			do := func(req *http.Request) *httptest.ResponseRecorder {
				w := httptest.NewRecorder()
				r.ServeHTTP(w, req)
				return w
			}

			var body bytes.Buffer
			mw := multipart.NewWriter(&body)
			part, err := mw.CreateFormFile("chart", "app-1.0.0.tgz")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := part.Write(chart); err != nil {
				t.Fatal(err)
			}
			if err := mw.Close(); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/helm/"+tc.repo+"/api/charts", &body)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			if w := do(req); w.Code != http.StatusCreated {
				t.Fatalf("upload: %d %s", w.Code, w.Body)
			}

			w := do(httptest.NewRequest(http.MethodGet, "/helm/"+tc.repo+"/index.yaml", nil))
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "charts/app-1.0.0.tgz") {
				t.Fatalf("index: %d %s", w.Code, w.Body)
			}
			w = do(httptest.NewRequest(http.MethodGet, "/helm/"+tc.repo+"/charts/app-1.0.0.tgz", nil))
			if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), chart) {
				t.Fatalf("download: %d, %d bytes, want %d", w.Code, w.Body.Len(), len(chart))
			}

			tenant = uuid.New()
			if w := do(httptest.NewRequest(http.MethodGet, "/helm/"+tc.repo+"/charts/app-1.0.0.tgz", nil)); w.Code != http.StatusNotFound {
				t.Errorf("another tenant: %d", w.Code)
			}
		})
	}
}
