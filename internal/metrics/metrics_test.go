package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestMetricsAccess(t *testing.T) {
	gin.SetMode(gin.TestMode)
	Security("login_failed", "bad_password")
	get := func(token, remote, auth string) *httptest.ResponseRecorder {
		r := gin.New()
		r.GET("/metrics", Handler(token))
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = remote
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	if w := get("", "10.0.0.5:1234", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `securestor_security_events_total{event="login_failed",reason="bad_password"}`) {
		t.Fatalf("cluster scrape: %d", w.Code)
	}
	if w := get("", "203.0.113.9:1234", ""); w.Code != http.StatusForbidden {
		t.Fatalf("public scrape without token: %d", w.Code)
	}
	if w := get("s3cret-token", "203.0.113.9:1234", "wrong"); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", w.Code)
	}
	if w := get("s3cret-token", "203.0.113.9:1234", "s3cret-token"); w.Code != 200 {
		t.Fatalf("right token: %d", w.Code)
	}
}
