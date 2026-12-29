package scanworkflow

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/models"
)

func intp(v int) *int { return &v }

func TestScheduleValidation(t *testing.T) {
	for _, ok := range []string{"0 2 * * *", "0 */6 * * *", "30 4 * * 1", "@daily", "@weekly"} {
		if _, err := ParseSchedule(ok); err != nil {
			t.Errorf("%q should be accepted: %v", ok, err)
		}
	}
	for expr, want := range map[string]string{
		"*/5 * * * *":  "at most once an hour",
		"0,30 * * * *": "at most once an hour",
		"not cron":     "not a valid cron expression",
		"0 25 * * *":   "not a valid cron expression",
	} {
		if _, err := ParseSchedule(expr); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", expr, err, want)
		}
	}
	tr := Triggers{Schedule: "0 2 * * *"}
	next := tr.NextRun(time.Date(2026, 3, 1, 3, 0, 0, 0, time.UTC))
	if want := time.Date(2026, 3, 2, 2, 0, 0, 0, time.UTC); !next.Equal(want) {
		t.Fatalf("next run %v, want %v", next, want)
	}
	if !(Triggers{}).NextRun(time.Now()).IsZero() {
		t.Fatal("no schedule has no next run")
	}
}

func TestTriggersAndGatesNormalizeAndValidate(t *testing.T) {
	d := validDef()
	d.Triggers = Triggers{Schedule: "  0   2 * * * ", MaxArtifactsPerRun: 0}
	d.Gates = Gates{Download: &GateRule{Mode: " OFF "}, Promotion: &GateRule{Mode: "Block", MaxCritical: intp(0)}}
	d.Normalize()
	if d.Triggers.Schedule != "0 2 * * *" || d.Triggers.MaxArtifactsPerRun != DefaultMaxArtifactsPerRun {
		t.Fatalf("triggers not normalized: %+v", d.Triggers)
	}
	if d.Gates.Download != nil || d.Gates.Promotion.Mode != GateBlock {
		t.Fatalf("gates not normalized: %+v %+v", d.Gates.Download, d.Gates.Promotion)
	}
	if errs := d.Validate(installed); len(errs) != 0 {
		t.Fatalf("valid automation rejected: %v", errs)
	}

	d.Triggers = Triggers{Schedule: "* * * * *", MaxArtifactsPerRun: 99999}
	d.Gates = Gates{Download: &GateRule{Mode: "deny", MaxHigh: intp(-1), MaxScanAgeHours: -2}}
	got := fieldsOf(d.Validate(installed))
	for _, f := range []string{"triggers.schedule", "triggers.max_artifacts_per_run", "gates.download.mode",
		"gates.download.max_high", "gates.download.max_scan_age_hours"} {
		if !strings.Contains(got, f) {
			t.Errorf("missing %s in %s", f, got)
		}
	}
}

func TestGateRuleEvaluate(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	w := Workflow{ID: "wf", Version: 4, Definition: Definition{Name: "Release"}}
	clean := downloadgate.ScanState{Scanned: true, ScannedAt: now.Add(-time.Hour), WorkflowID: "wf", WorkflowVersion: 4}

	var off *GateRule
	if v := off.Evaluate(GateDownload, w, downloadgate.ScanState{Malware: 3}, now); !v.Passed || v.Mode != GateOff {
		t.Fatalf("no rule passes: %+v", v)
	}

	rule := &GateRule{Mode: GateBlock, MaxCritical: intp(0), MaxHigh: intp(2), BlockOnScanFailure: true,
		BlockUnscanned: true, MaxScanAgeHours: 24, RequireCurrentVersion: true}
	if v := rule.Evaluate(GateDownload, w, clean, now); !v.Passed {
		t.Fatalf("clean artifact blocked: %v", v.Reasons)
	}
	cases := map[string]downloadgate.ScanState{
		"critical vulnerabilities": func() downloadgate.ScanState { s := clean; s.Counts.Critical = 1; return s }(),
		"3 high":                   func() downloadgate.ScanState { s := clean; s.Counts.High = 3; return s }(),
		"latest scan failed":       {ScanFailed: true, ScannedAt: now, WorkflowID: "wf", WorkflowVersion: 4},
		"not been scanned":         {},
		"old (allowed: 24 hours)":  func() downloadgate.ScanState { s := clean; s.ScannedAt = now.Add(-48 * time.Hour); return s }(),
		"version 4 of this workflow": func() downloadgate.ScanState {
			s := clean
			s.WorkflowVersion = 3
			return s
		}(),
		"latest malware scan failed": func() downloadgate.ScanState { s := clean; s.MalwareScanFailed = true; return s }(),
		"malware detected":           func() downloadgate.ScanState { s := clean; s.Malware = 1; return s }(),
		"quarantined":                func() downloadgate.ScanState { s := clean; s.Quarantined = true; return s }(),
	}
	for want, state := range cases {
		v := rule.Evaluate(GateDownload, w, state, now)
		if v.Passed || !v.Blocked || !strings.Contains(strings.Join(v.Reasons, ";"), want) {
			t.Errorf("%s: %+v", want, v)
		}
	}
	waived := clean
	waived.Counts.Critical, waived.Waived.Critical = 0, 2 // risk waivers already applied by Assess
	if v := rule.Evaluate(GateDownload, w, waived, now); !v.Passed {
		t.Errorf("waived findings must not count: %v", v.Reasons)
	}

	warn := &GateRule{Mode: GateWarn, MaxCritical: intp(0)}
	bad := clean
	bad.Counts.Critical = 5
	if v := warn.Evaluate(GatePromotion, w, bad, now); v.Passed || v.Blocked {
		t.Fatalf("warn mode reports but does not block: %+v", v)
	} else if !strings.Contains(v.Summary(), `workflow "Release" promotion gate: 5 critical`) {
		t.Fatalf("summary: %s", v.Summary())
	}
	lenient := &GateRule{Mode: GateBlock}
	if v := lenient.Evaluate(GateDownload, w, downloadgate.ScanState{ScanFailed: true}, now); !v.Passed {
		t.Fatalf("failures pass unless the rule says otherwise: %v", v.Reasons)
	}
}

func TestEnforcerUsesTheCoveringWorkflow(t *testing.T) {
	tenant := uuid.New()
	gated := validDef()
	gated.Gates = Gates{Download: &GateRule{Mode: GateBlock, MaxCritical: intp(0)},
		Promotion: &GateRule{Mode: GateWarn, MaxHigh: intp(0)}}
	wf := Workflow{ID: uuid.NewString(), Version: 2, Definition: gated}
	lister := &countingLister{workflows: []Workflow{wf}}
	r := &Resolver{store: lister, catalog: fakeCatalog{}}
	state := downloadgate.ScanState{Scanned: true, Counts: downloadgate.Counts{Critical: 1, High: 1}}
	reads := 0
	e := NewEnforcer(r, func(context.Context, *models.Artifact) (downloadgate.ScanState, error) {
		reads++
		return state, nil
	})
	var blocked []downloadgate.BlockEvent
	e.OnBlock(func(ev downloadgate.BlockEvent) { blocked = append(blocked, ev) })

	fw := &models.Artifact{ID: uuid.New(), TenantID: tenant, Name: "router", Type: "firmware"}
	err := e.CheckDownload(context.Background(), fw)
	if !downloadgate.IsBlocked(err) || len(blocked) != 1 || !strings.Contains(blocked[0].Reason, "1 critical") {
		t.Fatalf("firmware download should be blocked: %v %+v", err, blocked)
	}
	v, err := e.Evaluate(context.Background(), fw, GatePromotion)
	if err != nil || v.Passed || v.Blocked {
		t.Fatalf("promotion gate only warns: %+v %v", v, err)
	}

	npm := &models.Artifact{ID: uuid.New(), TenantID: tenant, Name: "lib", Type: "npm"}
	readsBefore := reads
	if err := e.CheckDownload(context.Background(), npm); err != nil {
		t.Fatalf("out-of-scope artifacts use the built-in workflow, which has no gates: %v", err)
	}
	if reads != readsBefore {
		t.Fatal("no gate means no scan state lookup")
	}
	if lister.calls != 1 {
		t.Fatalf("the tenant's workflows should be cached between checks, listed %d times", lister.calls)
	}
	r.Invalidate(tenant)
	_ = e.CheckDownload(context.Background(), npm)
	if lister.calls != 2 {
		t.Fatalf("Invalidate should force a reload, listed %d times", lister.calls)
	}

	var nilEnforcer *Enforcer
	if err := nilEnforcer.CheckDownload(context.Background(), fw); err != nil {
		t.Fatal("a nil enforcer allows everything")
	}
}

type countingLister struct {
	workflows []Workflow
	calls     int
}

func (c *countingLister) ListEnabled(context.Context, uuid.UUID) ([]Workflow, error) {
	c.calls++
	return c.workflows, nil
}

func TestRescanAllOnlyQueuesArtifactsTheWorkflowCovers(t *testing.T) {
	repo := uuid.New()
	mine := Workflow{ID: "mine", Definition: Definition{Name: "mine", Enabled: true, Priority: 100,
		Scope: Scope{ArtifactTypes: []string{"firmware"}}}}
	specific := Workflow{ID: "specific", Definition: Definition{Name: "specific", Enabled: true, Priority: 100,
		Scope: Scope{RepositoryIDs: []uuid.UUID{repo}, ArtifactTypes: []string{"firmware"}}}}
	candidates := []Candidate{
		{ID: uuid.New(), Subject: Subject{Type: "firmware"}},
		{ID: uuid.New(), Subject: Subject{Type: "firmware", RepositoryID: repo}}, // covered by "specific"
		{ID: uuid.New(), Subject: Subject{Type: "firmware"}},                     // already scanning
		{ID: uuid.New(), Subject: Subject{Type: "firmware"}},
		{ID: uuid.New(), Subject: Subject{Type: "firmware"}},
	}
	var metas []map[string]interface{}
	calls := 0
	r := &Runner{rescan: func(_ context.Context, id uuid.UUID, meta map[string]interface{}) (bool, error) {
		calls++
		metas = append(metas, meta)
		switch id {
		case candidates[2].ID:
			return false, nil
		case candidates[4].ID:
			return false, ErrBackpressure
		}
		return true, nil
	}}
	run := TriggerRun{ID: uuid.New(), Status: "completed"}
	r.rescanAll(context.Background(), mine, []Workflow{mine, specific}, candidates, TriggerSchedule,
		map[string]interface{}{"extra": 1}, &run)
	if run.Candidates != 5 || run.Queued != 2 || run.Skipped != 3 || run.Status != "partial" {
		t.Fatalf("run: %+v", run)
	}
	if !strings.Contains(run.Detail, "queue is full") {
		t.Fatalf("detail: %q", run.Detail)
	}
	if calls != 4 {
		t.Fatalf("the artifact another workflow covers must not be rescanned; %d rescans", calls)
	}
	if metas[0]["trigger"] != "workflow_schedule" || metas[0]["trigger_workflow_id"] != "mine" || metas[0]["extra"] != 1 {
		t.Fatalf("rescan metadata: %v", metas[0])
	}

	run = TriggerRun{Status: "completed"}
	failing := &Runner{rescan: func(context.Context, uuid.UUID, map[string]interface{}) (bool, error) {
		return false, errors.New("boom")
	}}
	failing.rescanAll(context.Background(), mine, []Workflow{mine}, candidates[:1], TriggerManual, nil, &run)
	if run.Queued != 0 || run.Skipped != 1 || run.Status != "partial" || run.Detail == "" {
		t.Fatalf("errors are reported on the run: %+v", run)
	}
}
