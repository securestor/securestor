package middleware

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// ScrubServerErrors replaces the body of every JSON 500 response with a
// generic message and the request ID, and logs the original. Handlers
// written as c.JSON(500, gin.H{"error": err.Error()}) otherwise send SQL,
// file paths and internal host names to the client (OWASP ASVS 7.4.1).
// 4xx, 502, 503 and 504 responses are left alone: they carry deliberate
// messages (what to fix, which dependency is down).
func ScrubServerErrors() gin.HandlerFunc {
	return func(c *gin.Context) {
		w := &scrubWriter{ResponseWriter: c.Writer}
		c.Writer = w
		c.Next()
		if !w.held {
			return
		}
		id := c.GetString("request_id")
		slog.ErrorContext(c.Request.Context(), "internal error response replaced",
			"method", c.Request.Method, "route", routeOf(c), "status", w.status, "body", clip(w.buf.String(), 2000))
		body := `{"error":"internal_error","message":"Something went wrong on our side. Quote this reference if you contact support.","request_id":"` + id + `"}`
		w.ResponseWriter.Header().Del("Content-Length")
		w.ResponseWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.ResponseWriter.Write([]byte(body))
	}
}

// scrubWriter decides at the first body write, when gin has set both the
// status and the content type (gin writes headers lazily).
type scrubWriter struct {
	gin.ResponseWriter
	status  int
	decided bool
	held    bool
	buf     bytes.Buffer
}

func (w *scrubWriter) decide() {
	if w.decided {
		return
	}
	w.decided = true
	if code := w.ResponseWriter.Status(); code == http.StatusInternalServerError && !w.ResponseWriter.Written() &&
		strings.HasPrefix(w.ResponseWriter.Header().Get("Content-Type"), "application/json") {
		w.status, w.held = code, true
	}
}

func (w *scrubWriter) Write(b []byte) (int, error) {
	w.decide()
	if w.held {
		return w.buf.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

func (w *scrubWriter) WriteString(s string) (int, error) {
	w.decide()
	if w.held {
		return w.buf.WriteString(s)
	}
	return w.ResponseWriter.WriteString(s)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

var _ http.ResponseWriter = (*scrubWriter)(nil)
