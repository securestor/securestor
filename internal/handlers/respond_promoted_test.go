package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/repository"
)

// Replacing a promoted artifact is a conflict with a reason, whether the
// repository or the database refused it.
func TestRespondPromotedConflict(t *testing.T) {
	for _, err := range []error{repository.ErrPromoted, fmt.Errorf("update: %w", &pq.Error{Code: "PB001"})} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/artifacts/upload", nil)
		respondInternal(c, err, "Failed to create artifact record")
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"promoted_build"`) || !strings.Contains(w.Body.String(), "new version") {
			t.Fatalf("%v: %d %s", err, w.Code, w.Body)
		}
	}
}
