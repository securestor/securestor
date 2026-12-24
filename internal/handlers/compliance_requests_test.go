package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func post(h func(*gin.Context), body string, params ...gin.Param) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Params = params
	c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	h(c)
	return w
}

// Bad erasure requests are refused before the database, saying what to fix.
func TestCreateErasureRequestValidation(t *testing.T) {
	h := &ComplianceHandler{}
	for _, tc := range []struct{ body, want string }{
		{`{`, "Invalid request body"},
		{`{"request_type":"retention_policy","scope_type":"artifact","reason":"r"}`, "request_type"},
		{`{"request_type":"manual","scope_type":"artifact"}`, "why"},
		{`{"request_type":"manual","scope_type":"custom","reason":"r","data_subject_id":"s"}`, "scope_type"},
		{`{"request_type":"manual","scope_type":"user","reason":"r"}`, "user account"},
		{`{"request_type":"manual","scope_type":"repository","reason":"r","data_subject_id":"s"}`, "repository"},
		{`{"request_type":"manual","scope_type":"artifact","reason":"r","data_subject_id":"s","artifact_ids":["x"]}`, "not valid"},
		{`{"request_type":"manual","scope_type":"artifact","reason":"r","data_subject_email":"nope","artifact_ids":["6f1c1d1e-9a3c-4f4e-9c55-7a9d2c1b0a11"]}`, "email"},
		{`{"request_type":"manual","scope_type":"artifact","reason":"r","artifact_ids":["6f1c1d1e-9a3c-4f4e-9c55-7a9d2c1b0a11"]}`, "data subject"},
		{`{"request_type":"manual","scope_type":"artifact","reason":"r","priority":"asap","data_subject_id":"s"}`, "priority"},
	} {
		w := post(h.CreateDataErasureRequest, tc.body)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s: %d %s, want 400 mentioning %q", tc.body, w.Code, w.Body.String(), tc.want)
		}
	}
}

func TestErasureDecisionsNeedReasons(t *testing.T) {
	h := &ComplianceHandler{}
	id := gin.Param{Key: "id", Value: "6f1c1d1e-9a3c-4f4e-9c55-7a9d2c1b0a11"}
	for name, fn := range map[string]func(*gin.Context){"reject": h.RejectDataErasureRequest, "cancel": h.CancelDataErasureRequest} {
		if w := post(fn, `{"reason":"  "}`, id); w.Code != http.StatusBadRequest {
			t.Errorf("%s without a reason: %d", name, w.Code)
		}
	}
	if w := post(h.ExtendErasureDeadline, `{"due_at":"2030-01-01T00:00:00Z"}`, id); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "why") {
		t.Errorf("extension without a reason: %d %s", w.Code, w.Body.String())
	}
	if w := post(h.ApproveDataErasureRequest, `{"scheduled_for":"2001-01-01T00:00:00Z"}`, id); w.Code != http.StatusBadRequest {
		t.Errorf("approval scheduled in the past: %d", w.Code)
	}
}

func TestRetentionRuleBodyValidation(t *testing.T) {
	h := &ComplianceHandler{}
	for _, tc := range []struct{ body, want string }{
		{`{"name":"x"}`, "age limit"},
		{`{"name":"x","mode":"purge","max_age_days":3}`, "mode"},
		{`{"name":"x","max_age_days":0}`, "between 1 and 36500"},
		{`{"name":"x","keep_latest":2,"repository_id":"nope"}`, "repository_id"},
		{`{"name":"x","keep_latest":2,"max_deletions_per_run":20000}`, "per run"},
	} {
		w := post(h.CreateRetentionRule, tc.body)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s: %d %s, want 400 mentioning %q", tc.body, w.Code, w.Body.String(), tc.want)
		}
	}
}

func TestAuditFilterParsing(t *testing.T) {
	gin.SetMode(gin.TestMode)
	parse := func(q string) (*httptest.ResponseRecorder, bool, string) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/?"+q, nil)
		f, ok := auditFilter(c)
		return w, ok, f.To.Format("2006-01-02")
	}
	if _, ok, to := parse("area=erasure&from=2026-01-01&to=2026-01-31&outcome=failure"); !ok || to != "2026-02-01" {
		t.Fatalf("valid filter: ok=%v to=%s", ok, to)
	}
	for _, q := range []string{"area=everything", "outcome=maybe", "actor_id=x", "from=yesterday"} {
		if w, ok, _ := parse(q); ok || w.Code != http.StatusBadRequest {
			t.Errorf("%s accepted", q)
		}
	}
}
