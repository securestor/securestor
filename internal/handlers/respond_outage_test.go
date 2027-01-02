package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/storage"
)

func TestRespondInternalNamesOutage(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, down := range []bool{true, false} {
		r := gin.New()
		r.Use(middleware.StorageOutage())
		r.POST("/", func(c *gin.Context) {
			err := fmt.Errorf("open /secret/path: failed")
			if down {
				err = fmt.Errorf("open /secret/path: %w", storage.ErrUnavailable)
			}
			storage.NoteOutage(c.Request.Context(), err)
			respondInternal(c, err, "Failed to store artifact")
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", nil))
		want := map[bool]int{true: 503, false: 500}[down]
		if w.Code != want || strings.Contains(w.Body.String(), "does not answer") != down || strings.Contains(w.Body.String(), "secret") {
			t.Errorf("down %v: %d %s", down, w.Code, w.Body)
		}
	}
}
