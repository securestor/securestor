package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/storagemove"
)

func platformStorageCall(method, path, body string) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	h := NewPlatformHandler(nil, nil, nil, nil, nil, PlatformSources{
		Storage: func(context.Context) PlatformStorage {
			return PlatformStorage{Kind: "object_store", ObjectStore: "s3://b/"}
		},
	})
	h.RegisterRoutes(r.Group(""))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w
}

func TestPlatformStorageHidesSecrets(t *testing.T) {
	t.Setenv("BLOB_BACKEND", "azure")
	t.Setenv("BLOB_BUCKET", "artifacts")
	t.Setenv("BLOB_AZURE_CONNECTION_STRING", "AccountName=a;AccountKey=topsecret")
	t.Setenv("BLOB_S3_ENDPOINT", "https://user:topsecret@minio:9000")
	w := platformStorageCall(http.MethodGet, "/platform/storage", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "topsecret") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, want := range []string{`"backend":"azure"`, `"connection_string":true`, `"endpoint":"https://minio:9000"`, `"status":"healthy"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("no %s in %s", want, w.Body)
		}
	}
}

func TestPlatformStorageTest(t *testing.T) {
	t.Setenv("BLOB_BACKEND", "")
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	for body, want := range map[string]int{
		`{"current":true}`: 400, // artifacts are on the server's disk
		`{`:                400,
		`{"backend":"s3","bucket":"b","endpoint":"http://169.254.169.254"}`: 400,
		// The test ran and says why it failed
		`{"backend":"s3","bucket":"b","region":"us-east-1","endpoint":"` + closed.URL + `","access_key_id":"id","secret_access_key":"topsecret"}`: 200,
	} {
		w := platformStorageCall(http.MethodPost, "/platform/storage/test", body)
		if w.Code != want || strings.Contains(w.Body.String(), "topsecret") {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
		if want == 200 && !strings.Contains(w.Body.String(), `"code":"refused"`) {
			t.Errorf("%s", w.Body)
		}
	}
}

func TestStorageConnectionAnswers(t *testing.T) {
	// Without the manager, as in tools
	if w := platformStorageCall(http.MethodPost, "/platform/storage/connection/copy", ""); w.Code != http.StatusNotFound {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	NewPlatformHandler(nil, nil, nil, nil, nil, PlatformSources{Move: &storagemove.Manager{Store: storagemove.BySettings}}).RegisterRoutes(r.Group(""))
	for _, call := range [][3]string{
		{"POST", "/platform/storage/connection", `{"backend":"s3","bucket":"b","secret_access_key":"topsecret"}`},
		{"POST", "/platform/storage/connection/copy", ""},
		{"POST", "/platform/storage/connection/switch", `{}`},
		{"DELETE", "/platform/storage/connection", ""},
	} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(call[0], call[1], strings.NewReader(call[2])))
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "BLOB_ settings") || strings.Contains(w.Body.String(), "topsecret") {
			t.Errorf("%v: %d %s", call, w.Code, w.Body)
		}
	}
}
