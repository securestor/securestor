package openapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestHandlerServesDocumentWithETag(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	calls := 0
	r.GET("/api/v1/openapi.json", Handler(func() []gin.RouteInfo { calls++; return r.Routes() }, Info{Version: "9.9.9"}))
	// Registered after the handler: still in the document, built lazily.
	r.GET("/api/v1/repositories", func(*gin.Context) {})

	get := func(inm string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil)
		if inm != "" {
			req.Header.Set("If-None-Match", inm)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	w := get("")
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("Cache-Control = %q", cc)
	}
	etag := w.Header().Get("ETag")
	if len(etag) < 3 || etag[0] != '"' {
		t.Fatalf("ETag = %q", etag)
	}
	var doc Document
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Info.Version != "9.9.9" || doc.Paths["/api/v1/repositories"] == nil || doc.Paths["/api/v1/openapi.json"] == nil {
		t.Errorf("unexpected document: version %q, paths %d", doc.Info.Version, len(doc.Paths))
	}

	if w := get(etag); w.Code != http.StatusNotModified || w.Body.Len() != 0 {
		t.Errorf("If-None-Match: status %d", w.Code)
	}
	if w := get(`W/` + etag); w.Code != http.StatusNotModified {
		t.Errorf("weak If-None-Match: status %d", w.Code)
	}
	if w := get(`"other"`); w.Code != http.StatusOK || w.Header().Get("ETag") != etag {
		t.Errorf("stale If-None-Match: status %d", w.Code)
	}
	if calls != 1 {
		t.Errorf("document built %d times, want once", calls)
	}
}
