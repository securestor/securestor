package registry

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// A browser must never take an error message for a page, whatever is in it.
func TestErrorsArePlainText(t *testing.T) {
	for name, fail := range map[string]func(*gin.Context, int, string){"maven": mavenError, "nuget": nugetError, "pypi": pypiError} {
		t.Run(name, func(t *testing.T) {
			r := gin.New()
			r.GET("/", func(c *gin.Context) { fail(c, http.StatusConflict, "<html>exists") })
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
			// Result has the headers as they were sent, not those set afterwards
			res := w.Result()
			if got := res.Header.Get("Content-Type"); res.StatusCode != http.StatusConflict || got != "text/plain; charset=utf-8" || w.Body.String() != "<html>exists\n" {
				t.Errorf("status %d, content type %q, body %q", res.StatusCode, got, w.Body)
			}
		})
	}
}
