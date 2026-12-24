package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestRepositoryConnectionIsTried(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var asked string
	var answer error
	h := &RepositoryHandler{reach: func(_ context.Context, u string) error { asked = u; return answer }}
	r := gin.New()
	r.POST("/t", h.TestRepositoryConnection)
	try := func(body string) (int, string) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/t", strings.NewReader(body))
		r.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	npm := `{"type":"npm","repository_type":"remote","remote_url":"https://registry.npmjs.org"}`
	if code, body := try(npm); code != 200 || !strings.Contains(body, `"success":true`) || asked != "https://registry.npmjs.org" {
		t.Errorf("reachable: %d %s (asked %q)", code, body, asked)
	}
	answer = errors.New("dial tcp 10.0.0.1: refused")
	if _, body := try(npm); !strings.Contains(body, `"success":false`) || strings.Contains(body, "10.0.0.1") {
		t.Errorf("not reachable: %s", body)
	}
	// An address that is not the format's registry is never contacted
	asked, answer = "", nil
	if _, body := try(`{"type":"npm","repository_type":"remote","remote_url":"https://169.254.169.254/"}`); !strings.Contains(body, `"success":false`) || asked != "" {
		t.Errorf("other host: %s (asked %q)", body, asked)
	}
	if code, _ := try(`{"type":"npm","repository_type":"local"}`); code != 400 {
		t.Errorf("local: %d", code)
	}
}
