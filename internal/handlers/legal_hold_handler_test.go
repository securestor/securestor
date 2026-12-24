package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// Bad requests are refused before the database, with a message that says
// what to fix.
func TestCreateLegalHoldValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &ComplianceHandler{}
	for _, tc := range []struct{ body, want string }{
		{`{`, "Invalid request body"},
		{`{"case_name":"x","reason":"r","scope_type":"tenant"}`, "case number"},
		{`{"case_number":"C-1","reason":"r","scope_type":"tenant"}`, "case name"},
		{`{"case_number":"C-1","case_name":"x","scope_type":"tenant"}`, "preserved"},
		{`{"case_number":"C-1","case_name":"x","reason":"r","scope_type":"tenant","review_date":"2001-01-01T00:00:00Z"}`, "future"},
		{`{"case_number":"C-1","case_name":"x","reason":"r","scope_type":"repository"}`, "repository"},
		{`{"case_number":"C-1","case_name":"x","reason":"r","scope_type":"artifact","artifact_ids":[]}`, "between 1 and 1000"},
		{`{"case_number":"C-1","case_name":"x","reason":"r","scope_type":"artifact","artifact_ids":["nope"]}`, "not valid"},
		{`{"case_number":"C-1","case_name":"x","reason":"r","scope_type":"everything"}`, "scope_type"},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/compliance/legal-holds", strings.NewReader(tc.body))
		h.CreateLegalHold(c)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s: %d %s, want 400 mentioning %q", tc.body, w.Code, w.Body.String(), tc.want)
		}
	}
}

func TestLegalHoldApprovalIsGone(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	(&ComplianceHandler{}).ApproveLegalHold(c)
	if w.Code != http.StatusGone {
		t.Fatalf("approve: %d", w.Code)
	}
}

func TestReleaseNeedsAReason(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Params = gin.Params{{Key: "id", Value: "6f1c1d1e-9a3c-4f4e-9c55-7a9d2c1b0a11"}}
	c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"release_reason":"  "}`))
	(&ComplianceHandler{}).ReleaseLegalHold(c)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "why") {
		t.Fatalf("release without reason: %d %s", w.Code, w.Body.String())
	}
}
