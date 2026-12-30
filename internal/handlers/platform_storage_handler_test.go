package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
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
