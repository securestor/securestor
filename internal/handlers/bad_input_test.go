package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/service"
)

func TestOCISubjectMetadataReserved(t *testing.T) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	if rejectServerMetadata(c, map[string]interface{}{"description": "build output"}) {
		t.Fatal("ordinary client metadata was rejected")
	}
	if !rejectServerMetadata(c, map[string]interface{}{"subject_digest": "value"}) || w.Code != http.StatusBadRequest {
		t.Fatalf("reserved subject metadata: status %d, want 400", w.Code)
	}
	var reply struct{ Error string }
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if reply.Error != "The metadata field \"subject_digest\" is set by the server. Choose another name." {
		t.Fatalf("unexpected message: %q", reply.Error)
	}
}

// What the caller got wrong is a 4xx with a reason; anything else stays a 500
// that does not say what happened.
func TestErrorsCallersCanFix(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"null byte":        {fmt.Errorf("list: %w", &pq.Error{Code: "22021"}), http.StatusBadRequest},
		"null in JSON":     {&pq.Error{Code: "22P05"}, http.StatusBadRequest},
		"negative offset":  {&pq.Error{Code: "2201X"}, http.StatusBadRequest},
		"broken statement": {&pq.Error{Code: "42601"}, http.StatusInternalServerError},
		"other":            {errors.New("dial tcp 10.0.0.1"), http.StatusInternalServerError},
		"invalid property": {&service.PropertyError{Kind: service.ErrPropertyInvalid, Message: "m"}, http.StatusBadRequest},
		"reserved":         {&service.PropertyError{Kind: service.ErrPropertyReserved, Message: "m"}, http.StatusForbidden},
		"exists":           {&service.PropertyError{Kind: service.ErrPropertyExists, Message: "m"}, http.StatusConflict},
		"no property":      {service.ErrPropertyNotFound, http.StatusNotFound},
		"no artifact":      {service.ErrArtifactNotFound, http.StatusNotFound},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		propertyError(c, tc.err, "Failed")
		if w.Code != tc.status {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}
