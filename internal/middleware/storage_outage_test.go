package middleware

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/storage"
)

func TestStorageOutage(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for name, tc := range map[string]struct {
		err        error
		code, want int
	}{
		"store does not answer": {fmt.Errorf("open: %w", storage.ErrUnavailable), 500, 503},
		"another failure":       {errors.New("damaged"), 500, 500},
		"the client's mistake":  {storage.ErrUnavailable, 404, 404},
		"no failure":            {nil, 500, 500},
	} {
		r := gin.New()
		r.Use(StorageOutage())
		r.GET("/", func(c *gin.Context) {
			storage.NoteOutage(c.Request.Context(), tc.err)
			c.String(tc.code, "x")
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if w.Code != tc.want || (w.Header().Get("Retry-After") != "") != (tc.want == 503) || w.Body.String() != "x" {
			t.Errorf("%s: %d %v %q", name, w.Code, w.Header(), w.Body)
		}
	}
}
