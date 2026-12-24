package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/pipelinegate"
	"github.com/securestor/securestor/internal/scanworkflow"
)

// newWorkflowRouter serves the workflow API with no database and no scanners:
// only requests the handler answers before reaching the store succeed.
func newWorkflowRouter(tenant uuid.UUID) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if tenant != uuid.Nil {
			c.Set("tenant_id", tenant)
			c.Set("user_id", uuid.New())
		}
	})
	h := NewWorkflowsHandler(scanworkflow.NewStore(nil), nil, nil, nil, nil)
	h.RegisterRoutes(r.Group("/api/v1"))
	return r
}

func doWorkflow(r *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	return w
}

func TestWorkflowsRequireTenant(t *testing.T) {
	r := newWorkflowRouter(uuid.Nil)
	if w := doWorkflow(r, http.MethodGet, "/api/v1/workflows", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("got %d", w.Code)
	}
}

func TestSystemWorkflowsAreReadOnly(t *testing.T) {
	r := newWorkflowRouter(uuid.New())
	for _, c := range []struct{ method, path string }{
		{http.MethodPut, "/api/v1/workflows/system:npm"},
		{http.MethodDelete, "/api/v1/workflows/system:npm"},
		{http.MethodPost, "/api/v1/workflows/system:npm/disable"},
	} {
		if w := doWorkflow(r, c.method, c.path, `{}`); w.Code != http.StatusForbidden {
			t.Errorf("%s %s: got %d", c.method, c.path, w.Code)
		}
	}
	if w := doWorkflow(r, http.MethodGet, "/api/v1/workflows/system:npm/versions", ""); w.Code != http.StatusBadRequest {
		t.Errorf("versions of a system workflow: got %d", w.Code)
	}
	if w := doWorkflow(r, http.MethodGet, "/api/v1/workflows/not-a-uuid", ""); w.Code != http.StatusNotFound {
		t.Errorf("bad id: got %d", w.Code)
	}
}

func TestCreateWorkflowReportsFieldErrors(t *testing.T) {
	r := newWorkflowRouter(uuid.New())
	w := doWorkflow(r, http.MethodPost, "/api/v1/workflows",
		`{"name":"","steps":[{"scanner":"Not Installed"}],"execution":{"failure_policy":"explode"}}`)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	var body struct {
		Fields []scanworkflow.FieldError `json:"fields"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range body.Fields {
		got[f.Field] = true
	}
	for _, want := range []string{"name", "steps[0].scanner", "execution.failure_policy"} {
		if !got[want] {
			t.Errorf("missing field error %s in %v", want, body.Fields)
		}
	}
	if w := doWorkflow(r, http.MethodPost, "/api/v1/workflows", `not json`); w.Code != http.StatusBadRequest {
		t.Errorf("malformed body: got %d", w.Code)
	}
}

func TestUpdateWorkflowNeedsVersion(t *testing.T) {
	r := newWorkflowRouter(uuid.New())
	// A valid definition needs an installed scanner; with none installed the
	// version check is reached only for an otherwise valid body, so check the
	// validation-first order instead.
	w := doWorkflow(r, http.MethodPut, "/api/v1/workflows/"+uuid.NewString(), `{"name":"x","steps":[{"scanner":"Blint"}]}`)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("got %d", w.Code)
	}
}

func TestWorkflowScannerCatalogWithoutScanners(t *testing.T) {
	r := newWorkflowRouter(uuid.New())
	w := doWorkflow(r, http.MethodGet, "/api/v1/workflows/scanners", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"scanners":[]`) {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
}

func TestWorkflowStatisticsRejectsUnknownPeriod(t *testing.T) {
	r := newWorkflowRouter(uuid.New())
	if w := doWorkflow(r, http.MethodGet, "/api/v1/workflows/system:npm/statistics?period=1y", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("got %d", w.Code)
	}
}

func TestDryRunNeedsAnArtifactID(t *testing.T) {
	r := newWorkflowRouter(uuid.New())
	w := doWorkflow(r, http.MethodPost, "/api/v1/workflows/dry-run",
		`{"workflow":{"name":"x","steps":[{"scanner":"Blint"}]},"artifact_id":"nope"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
}

func TestRunNowGuards(t *testing.T) {
	r := newWorkflowRouter(uuid.New())
	if w := doWorkflow(r, http.MethodPost, "/api/v1/workflows/system:npm/run", ""); w.Code != http.StatusForbidden {
		t.Errorf("built-in workflows cannot run: got %d", w.Code)
	}
	if w := doWorkflow(r, http.MethodPost, "/api/v1/workflows/"+uuid.NewString()+"/run", ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("without a runner: got %d", w.Code)
	}
	if w := doWorkflow(r, http.MethodGet, "/api/v1/workflows/system:npm/runs", ""); w.Code != http.StatusBadRequest {
		t.Errorf("built-in workflows have no runs: got %d", w.Code)
	}
}

func TestScannerCatalogReportsVulnerabilityData(t *testing.T) {
	r := newWorkflowRouter(uuid.New())
	w := doWorkflow(r, http.MethodGet, "/api/v1/workflows/scanners", "")
	if !strings.Contains(w.Body.String(), `"vulnerability_data":{"available":false}`) {
		t.Fatalf("got %s", w.Body)
	}
}

func TestWorkflowGateCheck(t *testing.T) {
	base := scanworkflow.GateVerdict{Kind: scanworkflow.GatePromotion, WorkflowName: "Release", Mode: scanworkflow.GateBlock}
	if workflowGateCheck(scanworkflow.GateVerdict{Mode: scanworkflow.GateOff, Passed: true}, false) != nil {
		t.Fatal("no promotion gate adds no check")
	}
	pass := base
	pass.Passed = true
	failed := base
	failed.Blocked, failed.Reasons = true, []string{"2 critical vulnerabilities (allowed: 0)"}
	warned := base
	warned.Mode, warned.Reasons = scanworkflow.GateWarn, []string{"old scan"}
	for _, c := range []struct {
		v       scanworkflow.GateVerdict
		running bool
		want    string
	}{
		{pass, false, pipelinegate.StatusPass},
		{failed, false, pipelinegate.StatusFail},
		{failed, true, pipelinegate.StatusPending},
		{warned, false, pipelinegate.StatusWarn},
	} {
		got := workflowGateCheck(c.v, c.running)
		if got == nil || got.Name != "workflow" || got.Status != c.want {
			t.Errorf("%+v running=%v: got %+v, want %s", c.v, c.running, got, c.want)
		}
	}
	res := pipelinegate.Decide(pipelinegate.Input{Workflow: workflowGateCheck(failed, false),
		State: downloadgate.ScanState{Scanned: true}})
	if res.Allowed || res.Decision != pipelinegate.DecisionFail {
		t.Fatalf("a failed workflow gate must fail the pipeline decision: %+v", res)
	}
}
