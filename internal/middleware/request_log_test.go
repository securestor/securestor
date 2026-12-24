package middleware

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/logger"
)

func TestRequestIDContinuesTraceAndAccessLogIsStructured(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(logger.NewHandler(logger.Options{Output: &buf})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	r := gin.New()
	r.Use(RequestID(), AccessLog())
	r.GET("/api/v1/users/:id", func(c *gin.Context) {
		setLogPrincipal(c, "tenant-1", "user-1")
		slog.InfoContext(c.Request.Context(), "handler ran")
		c.String(http.StatusNotFound, "nope")
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/alice@example.com?token=s3cret", nil)
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	req.RemoteAddr = "203.0.113.77:5555"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	tp := w.Header().Get("traceparent")
	if !strings.HasPrefix(tp, "00-4bf92f3577b34da6a3ce929d0e0e4736-") || strings.Contains(tp, "00f067aa0ba902b7") {
		t.Fatalf("response must continue the trace with a new span: %q", tp)
	}

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want handler + access records, got %d: %s", len(lines), buf.String())
	}
	if strings.Contains(buf.String(), "alice") || strings.Contains(buf.String(), "s3cret") || strings.Contains(buf.String(), "203.0.113.77") {
		t.Fatalf("logs leak the raw path, query or client IP: %s", buf.String())
	}
	var handler, access map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &handler)
	_ = json.Unmarshal([]byte(lines[1]), &access)
	for _, rec := range []map[string]any{handler, access} {
		if rec["trace_id"] != "4bf92f3577b34da6a3ce929d0e0e4736" || rec["request_id"] == nil || rec["tenant_id"] != "tenant-1" || rec["user_id"] != "user-1" {
			t.Errorf("record lacks request context: %v", rec)
		}
	}
	if access["msg"] != "http request" || access["level"] != "WARN" || access["route"] != "/api/v1/users/:id" ||
		access["status"] != float64(404) || access["client_net"] != "203.0.113.0/24" {
		t.Errorf("access record: %v", access)
	}
}

func TestTruncateIP(t *testing.T) {
	cases := map[string]string{"198.51.100.9": "198.51.100.0/24", "2001:db8:abcd:12::1": "2001:db8:abcd::/48", "garbage": ""}
	for in, want := range cases {
		if got := truncateIP(in); got != want {
			t.Errorf("truncateIP(%q) = %q, want %q", in, got, want)
		}
	}
}
