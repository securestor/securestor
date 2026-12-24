package middleware

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/logger"
)

func TestServerErrorsAreScrubbed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(logger.NewHandler(logger.Options{Output: &logs})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	r := gin.New()
	r.Use(RequestID(), ScrubServerErrors())
	r.GET("/boom", func(c *gin.Context) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errors.New(`pq: relation "secret_table" does not exist`).Error()})
	})
	r.GET("/bad", func(c *gin.Context) { c.JSON(http.StatusBadRequest, gin.H{"error": "name is required"}) })
	r.GET("/ok", func(c *gin.Context) { c.String(http.StatusOK, "fine") })
	r.GET("/stream", func(c *gin.Context) { c.Data(http.StatusBadGateway, "text/plain", []byte("upstream down")) })

	do := func(path, reqID string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if reqID != "" {
			req.Header.Set("X-Request-ID", reqID)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	w := do("/boom", "trace-12345678")
	if w.Code != 500 || strings.Contains(w.Body.String(), "secret_table") || !strings.Contains(w.Body.String(), `"request_id":"trace-12345678"`) {
		t.Fatalf("5xx not scrubbed: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(logs.String(), "secret_table") || !strings.Contains(logs.String(), "trace-12345678") {
		t.Fatalf("original error not logged: %s", logs.String())
	}
	if w := do("/bad", ""); w.Code != 400 || !strings.Contains(w.Body.String(), "name is required") {
		t.Fatalf("4xx changed: %s", w.Body)
	}
	if w := do("/ok", ""); w.Body.String() != "fine" {
		t.Fatalf("2xx changed: %s", w.Body)
	}
	if w := do("/stream", ""); w.Code != 502 || w.Body.String() != "upstream down" {
		t.Fatalf("non-JSON 5xx changed: %d %s", w.Code, w.Body)
	}
	// Malformed incoming IDs are replaced (no log injection)
	if w := do("/ok", "bad\nid"); strings.Contains(w.Header().Get("X-Request-ID"), "\n") || w.Header().Get("X-Request-ID") == "" {
		t.Fatal("malformed request ID echoed")
	}
}
