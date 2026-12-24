package scanworkflow

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

var installed = map[string]bool{"Syft/Grype": true, "Firmware SBOM Scanner": true, "Blint": true}

func validDef() Definition {
	d := Definition{
		Name:    " Firmware release ",
		Enabled: true,
		Scope:   Scope{ArtifactTypes: []string{"Firmware", "firmware", " ota "}},
		Steps: []Step{
			{Scanner: "Firmware SBOM Scanner", Required: true},
			{Scanner: "Syft/Grype", Required: true, TimeoutSeconds: 600},
			{Scanner: "Blint", When: &Condition{MaxSizeBytes: 1 << 30}},
		},
	}
	d.Normalize()
	return d
}

func fieldsOf(errs []FieldError) string {
	var out []string
	for _, e := range errs {
		out = append(out, e.Field)
	}
	return strings.Join(out, ",")
}

func TestNormalizeFillsDefaultsAndTidiesScope(t *testing.T) {
	d := validDef()
	if d.Name != "Firmware release" || d.Priority != 0 {
		t.Fatalf("name/priority: %q %d", d.Name, d.Priority)
	}
	if strings.Join(d.Scope.ArtifactTypes, ",") != "firmware,ota" {
		t.Fatalf("artifact types not de-duplicated and lower-cased: %v", d.Scope.ArtifactTypes)
	}
	if d.Execution.FailurePolicy != FailureContinue || d.Execution.MaxConcurrency != DefaultConcurrency ||
		d.Execution.TimeoutSeconds != DefaultTimeout || d.Steps[0].TimeoutSeconds != DefaultStepTimeout {
		t.Fatalf("defaults not applied: %+v %+v", d.Execution, d.Steps[0])
	}
	empty := Definition{Name: "x", Steps: []Step{{Scanner: "Blint", When: &Condition{}}}}
	empty.Normalize()
	if empty.Steps[0].When != nil {
		t.Fatal("an empty condition should be dropped")
	}
}

func TestValidate(t *testing.T) {
	if v := validDef(); len(v.Validate(installed)) != 0 {
		errs := v.Validate(installed)
		t.Fatalf("valid definition rejected: %v", errs)
	}
	cases := map[string]func(d *Definition){
		"name":                           func(d *Definition) { d.Name = "" },
		"priority":                       func(d *Definition) { d.Priority = 5000 },
		"steps":                          func(d *Definition) { d.Steps = nil },
		"steps[1].scanner":               func(d *Definition) { d.Steps[1].Scanner = "Firmware SBOM Scanner" },
		"steps[0].timeout_seconds":       func(d *Definition) { d.Steps[0].TimeoutSeconds = 5 },
		"steps[2].when":                  func(d *Definition) { d.Steps[2].When = &Condition{MinSizeBytes: 10, MaxSizeBytes: 5} },
		"steps[2].when.filename_pattern": func(d *Definition) { d.Steps[2].When = &Condition{FilenamePattern: "[bad"} },
		"execution.failure_policy":       func(d *Definition) { d.Execution.FailurePolicy = "explode" },
		"execution.max_concurrency":      func(d *Definition) { d.Execution.MaxConcurrency = 99 },
	}
	for field, mutate := range cases {
		d := validDef()
		mutate(&d)
		if got := fieldsOf(d.Validate(installed)); !strings.Contains(got, field) {
			t.Errorf("%s: errors on %q", field, got)
		}
	}
	d := validDef()
	d.Name = "System override"
	if got := fieldsOf(d.Validate(installed)); got != "name" {
		t.Errorf("reserved name: %q", got)
	}
	d = validDef()
	d.Steps[0].Scanner = "Nessus"
	if got := fieldsOf(d.Validate(installed)); got != "steps[0].scanner" {
		t.Errorf("uninstalled scanner: %q", got)
	}
	if errs := d.Validate(nil); len(errs) != 0 {
		t.Errorf("nil catalog should skip the installed check: %v", errs)
	}
}

func TestScopeMatches(t *testing.T) {
	repo := uuid.New()
	subj := Subject{RepositoryID: repo, Type: "Firmware", Tags: []string{"release"}}
	cases := []struct {
		scope Scope
		want  bool
	}{
		{Scope{}, true},
		{Scope{ArtifactTypes: []string{"firmware"}}, true},
		{Scope{ArtifactTypes: []string{"npm"}}, false},
		{Scope{RepositoryIDs: []uuid.UUID{repo}, Tags: []string{"RELEASE", "rc"}}, true},
		{Scope{RepositoryIDs: []uuid.UUID{uuid.New()}}, false},
		{Scope{Tags: []string{"nightly"}}, false},
	}
	for i, c := range cases {
		if got := c.scope.Matches(subj); got != c.want {
			t.Errorf("case %d: got %v", i, got)
		}
	}
}

func wf(name string, priority int, scope Scope, enabled bool) Workflow {
	return Workflow{ID: name, Definition: Definition{Name: name, Priority: priority, Scope: scope, Enabled: enabled}}
}

func TestSelectOrdersByPriorityThenSpecificityThenName(t *testing.T) {
	repo := uuid.New()
	subj := Subject{RepositoryID: repo, Type: "firmware"}
	all := []Workflow{
		wf("broad", 100, Scope{}, true),
		wf("by-type", 100, Scope{ArtifactTypes: []string{"firmware"}}, true),
		wf("by-repo-and-type", 100, Scope{RepositoryIDs: []uuid.UUID{repo}, ArtifactTypes: []string{"firmware"}}, true),
		wf("disabled-urgent", 1, Scope{}, false),
		wf("other-type", 1, Scope{ArtifactTypes: []string{"npm"}}, true),
	}
	if got := Select(all, subj); got == nil || got.Name != "by-repo-and-type" {
		t.Fatalf("most specific should win at equal priority, got %+v", got)
	}
	all = append(all, wf("urgent-broad", 10, Scope{}, true))
	if got := Select(all, subj); got.Name != "urgent-broad" {
		t.Fatalf("lower priority number should win, got %s", got.Name)
	}
	if got := Select(all[3:5], subj); got != nil {
		t.Fatalf("nothing enabled matches, got %s", got.Name)
	}
	tie := []Workflow{wf("b", 100, Scope{}, true), wf("a", 100, Scope{}, true)}
	if got := Select(tie, subj); got.Name != "a" {
		t.Fatalf("name breaks ties, got %s", got.Name)
	}
}

func TestPlanExplainsEachStep(t *testing.T) {
	d := validDef()
	d.Steps = append(d.Steps,
		Step{Scanner: "Bandit", TimeoutSeconds: 60},
		Step{Scanner: "Syft/Grype", When: &Condition{FilenamePattern: "*.BIN"}},
	)
	subj := Subject{Type: "firmware", SizeBytes: 2 << 30, Filename: "dist/router-1.4.bin"}
	plan := d.Plan(subj, installed)
	want := []string{StepRun, StepRun, StepSkipped, StepUnavailable, StepRun}
	for i, p := range plan {
		if p.Outcome != want[i] {
			t.Errorf("step %d %s: %s (%s), want %s", i, p.Scanner, p.Outcome, p.Reason, want[i])
		}
	}
	if !strings.Contains(plan[2].Reason, "larger than 1 GB") {
		t.Errorf("size reason: %q", plan[2].Reason)
	}

	skip := Condition{ArtifactTypes: []string{"ota"}}
	if r := skip.unmet(subj); !strings.Contains(r, "not one of ota") {
		t.Errorf("type reason: %q", r)
	}
	if r := (Condition{MinSizeBytes: 3 << 30}).unmet(subj); !strings.Contains(r, "smaller than 3 GB") {
		t.Errorf("min size reason: %q", r)
	}
}

func TestBlockingOnlyUnderFailOnRequired(t *testing.T) {
	plan := []PlannedStep{
		{Scanner: "a", Required: true, Outcome: StepUnavailable},
		{Scanner: "b", Required: false, Outcome: StepUnavailable},
		{Scanner: "c", Required: true, Outcome: StepSkipped},
	}
	if got := Blocking(plan, FailureContinue); len(got) != 0 {
		t.Fatalf("continue should not block: %v", got)
	}
	if got := Blocking(plan, FailureOnRequired); len(got) != 1 || got[0].Scanner != "a" {
		t.Fatalf("only the unavailable required step blocks: %v", got)
	}
}

type fakeCatalog struct{}

func (fakeCatalog) Installed() map[string]bool { return installed }
func (fakeCatalog) SystemWorkflows() []SystemWorkflow {
	return []SystemWorkflow{
		{Name: "firmware", ArtifactTypes: []string{"firmware"}, Scanners: []string{"Firmware SBOM Scanner", "Missing"}, Timeout: 10 * time.Minute},
		{Name: "generic", ArtifactTypes: []string{"generic"}, Scanners: []string{"Blint"}},
	}
}
func (fakeCatalog) SystemWorkflowFor(t string) string {
	if t == "firmware" {
		return "firmware"
	}
	return "generic"
}

type fakeLister struct {
	workflows []Workflow
	err       error
}

func (f fakeLister) ListEnabled(context.Context, uuid.UUID) ([]Workflow, error) {
	return f.workflows, f.err
}

func TestResolveFallsBackToTheSystemWorkflow(t *testing.T) {
	r := &Resolver{store: fakeLister{}, catalog: fakeCatalog{}}
	res, err := r.Resolve(context.Background(), uuid.New(), Subject{Type: "firmware"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Workflow.System || res.Workflow.ID != "system:firmware" || res.Workflow.Execution.TimeoutSeconds != 600 {
		t.Fatalf("system workflow: %+v", res.Workflow)
	}
	if res.Plan[1].Outcome != StepUnavailable || len(res.Blocking) != 0 {
		t.Fatalf("system workflows never block on missing scanners: %+v", res)
	}
}

func TestResolvePrefersTheTenantWorkflow(t *testing.T) {
	d := validDef()
	d.Execution.FailurePolicy = FailureOnRequired
	d.Steps[0].Scanner = "Not Installed"
	tenant := Workflow{ID: uuid.NewString(), Version: 3, Definition: d}
	r := &Resolver{store: fakeLister{workflows: []Workflow{tenant}}, catalog: fakeCatalog{}}
	res, err := r.Resolve(context.Background(), uuid.New(), Subject{Type: "ota"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Workflow.ID != tenant.ID || res.Workflow.Version != 3 {
		t.Fatalf("tenant workflow not chosen: %+v", res.Workflow)
	}
	if len(res.Blocking) != 1 || res.Blocking[0].Scanner != "Not Installed" {
		t.Fatalf("missing required scanner should block: %+v", res.Blocking)
	}

	boom := errors.New("db down")
	r.store = fakeLister{err: boom}
	if _, err := r.Resolve(context.Background(), uuid.New(), Subject{Type: "ota"}); !errors.Is(err, boom) {
		t.Fatalf("store errors must surface, not fall back silently: %v", err)
	}
}

func TestSystemIDs(t *testing.T) {
	if !IsSystemID(SystemID("npm")) || IsSystemID(uuid.NewString()) {
		t.Fatal("system id round trip")
	}
}

func TestValidateRefusesNUL(t *testing.T) {
	for field, change := range map[string]func(*Definition){
		"name":        func(d *Definition) { d.Name = "a\x00b" },
		"description": func(d *Definition) { d.Description = "a\x00b" },
		"scope":       func(d *Definition) { d.Scope.Tags = []string{"a\x00b"} },
		"steps[2].when.filename_pattern": func(d *Definition) {
			d.Steps[2].When.FilenamePattern = "a\x00b"
		},
	} {
		d := validDef()
		change(&d)
		if got := fieldsOf(d.Validate(nil)); got != field {
			t.Errorf("NUL in %s: got errors for %q", field, got)
		}
	}
}
