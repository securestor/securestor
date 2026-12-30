package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestStorageMoveGuard(t *testing.T) {
	gin.SetMode(gin.TestMode)
	paused := true
	r := gin.New()
	r.Use(StorageMoveGuard(func() bool { return paused }))
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	for _, p := range []string{"/api/v1/artifacts/upload", "/api/v1/artifacts/upload/:id/parts", "/api/v1/helm/:repo/api/charts", "/api/v1/repositories"} {
		r.POST(p, ok)
		r.GET(p, ok)
	}
	call := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w
	}
	for _, p := range []string{"/api/v1/artifacts/upload", "/api/v1/artifacts/upload/1/parts", "/api/v1/helm/r/api/charts"} {
		if w := call("POST", p); w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
			t.Errorf("%s: %d", p, w.Code)
		}
		if w := call("GET", p); w.Code != http.StatusOK {
			t.Errorf("GET %s: %d", p, w.Code)
		}
	}
	if w := call("POST", "/api/v1/repositories"); w.Code != http.StatusOK {
		t.Errorf("other changes go on: %d", w.Code)
	}
	paused = false
	if w := call("POST", "/api/v1/artifacts/upload"); w.Code != http.StatusOK {
		t.Errorf("not paused: %d", w.Code)
	}
}
