// Package scanworkflow holds tenant-defined scan workflows: which scanners
// run, in what conditions, for which artifacts.
//
// A workflow has a scope (repositories, artifact types, tags) and a list of
// steps, each naming one installed scanner with an optional run condition.
// When an artifact is scanned, the most specific enabled workflow whose scope
// matches it decides the scanners; with no match the built-in system workflow
// for the artifact type applies, as before.
package scanworkflow

import (
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Failure policies.
const (
	// FailureContinue records failed steps and keeps the findings of the rest.
	FailureContinue = "continue"
	// FailureOnRequired fails the scan when a required step fails or cannot run.
	FailureOnRequired = "fail_on_required"
)

// Limits on a definition; they keep a workflow cheap to store, match and run.
const (
	MaxNameLength      = 100
	MaxDescription     = 2000
	MaxSteps           = 20
	MaxScopeEntries    = 50
	MaxConcurrency     = 8
	MinTimeoutSeconds  = 30
	MaxTimeoutSeconds  = 2 * 60 * 60
	DefaultStepTimeout = 5 * 60
	DefaultTimeout     = 15 * 60
	DefaultConcurrency = 4
	DefaultPriority    = 100
	MaxPriority        = 1000
)

// Scope selects the artifacts a workflow applies to. An empty list matches
// anything; non-empty lists must all match.
type Scope struct {
	RepositoryIDs []uuid.UUID `json:"repository_ids"`
	ArtifactTypes []string    `json:"artifact_types"`
	Tags          []string    `json:"tags"`
}

// Condition limits when a step runs. Unset fields do not restrict.
type Condition struct {
	ArtifactTypes []string `json:"artifact_types,omitempty"`
	MinSizeBytes  int64    `json:"min_size_bytes,omitempty"`
	MaxSizeBytes  int64    `json:"max_size_bytes,omitempty"`
	// FilenamePattern is a glob (path.Match) on the artifact's file name,
	// such as "*.bin" or "firmware-*".
	FilenamePattern string `json:"filename_pattern,omitempty"`
}

// Step runs one scanner.
type Step struct {
	Scanner        string     `json:"scanner"`
	Required       bool       `json:"required"`
	TimeoutSeconds int        `json:"timeout_seconds,omitempty"`
	When           *Condition `json:"when,omitempty"`
}

// Execution controls how steps run.
type Execution struct {
	MaxConcurrency int    `json:"max_concurrency"`
	FailurePolicy  string `json:"failure_policy"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// Definition is the part of a workflow its author edits.
type Definition struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Enabled     bool      `json:"enabled"`
	Priority    int       `json:"priority"`
	Scope       Scope     `json:"scope"`
	Steps       []Step    `json:"steps"`
	Execution   Execution `json:"execution"`
	// Triggers rescan the workflow's artifacts without an upload.
	Triggers Triggers `json:"triggers"`
	// Gates block downloads or promotion of the workflow's artifacts.
	Gates Gates `json:"gates"`
}

// Workflow is a stored workflow, or a built-in system workflow.
type Workflow struct {
	ID        string     `json:"id"`
	TenantID  uuid.UUID  `json:"tenant_id,omitempty"`
	Version   int        `json:"version"`
	System    bool       `json:"system"`
	CreatedBy *uuid.UUID `json:"created_by,omitempty"`
	UpdatedBy *uuid.UUID `json:"updated_by,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	Definition
}

// Normalize fills defaults and tidies lists; Validate runs after it.
func (d *Definition) Normalize() {
	d.Name = strings.TrimSpace(d.Name)
	d.Description = strings.TrimSpace(d.Description)
	d.Scope.ArtifactTypes = normalizeList(d.Scope.ArtifactTypes)
	d.Scope.Tags = normalizeList(d.Scope.Tags)
	d.Scope.RepositoryIDs = uniqueIDs(d.Scope.RepositoryIDs)
	if d.Execution.FailurePolicy == "" {
		d.Execution.FailurePolicy = FailureContinue
	}
	if d.Execution.MaxConcurrency == 0 {
		d.Execution.MaxConcurrency = DefaultConcurrency
	}
	if d.Execution.TimeoutSeconds == 0 {
		d.Execution.TimeoutSeconds = DefaultTimeout
	}
	for i := range d.Steps {
		s := &d.Steps[i]
		s.Scanner = strings.TrimSpace(s.Scanner)
		if s.TimeoutSeconds == 0 {
			s.TimeoutSeconds = DefaultStepTimeout
		}
		if s.When != nil {
			s.When.ArtifactTypes = normalizeList(s.When.ArtifactTypes)
			s.When.FilenamePattern = strings.TrimSpace(s.When.FilenamePattern)
			if len(s.When.ArtifactTypes) == 0 && s.When.MinSizeBytes == 0 && s.When.MaxSizeBytes == 0 && s.When.FilenamePattern == "" {
				s.When = nil
			}
		}
	}
	if d.Steps == nil {
		d.Steps = []Step{}
	}
	d.Triggers.normalize()
	d.Gates.normalize()
}

// FieldError is a validation problem with one field, for the editor to show.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// Validate checks a normalized definition. installed names the scanners that
// can be used; nil skips that check.
func (d *Definition) Validate(installed map[string]bool) []FieldError {
	var errs []FieldError
	add := func(field, msg string) { errs = append(errs, FieldError{field, msg}) }

	// PostgreSQL cannot store a NUL character in text or JSON.
	nul := func(values ...string) bool { return strings.Contains(strings.Join(values, ""), "\x00") }
	const nulMessage = "Contains a character that cannot be stored (NUL)"

	switch {
	case d.Name == "":
		add("name", "Name is required")
	case nul(d.Name):
		add("name", nulMessage)
	case len(d.Name) > MaxNameLength:
		add("name", "Name is longer than 100 characters")
	case strings.HasPrefix(strings.ToLower(d.Name), "system"):
		add("name", "Names starting with \"system\" are reserved for built-in workflows")
	}
	if nul(d.Description) {
		add("description", nulMessage)
	}
	if nul(d.Scope.ArtifactTypes...) || nul(d.Scope.Tags...) {
		add("scope", nulMessage)
	}
	if len(d.Description) > MaxDescription {
		add("description", "Description is longer than 2000 characters")
	}
	if d.Priority < 0 || d.Priority > MaxPriority {
		add("priority", "Priority must be between 0 and 1000")
	}
	if len(d.Scope.RepositoryIDs) > MaxScopeEntries || len(d.Scope.ArtifactTypes) > MaxScopeEntries || len(d.Scope.Tags) > MaxScopeEntries {
		add("scope", "Each scope list can have at most 50 entries")
	}
	for _, list := range [][]string{d.Scope.ArtifactTypes, d.Scope.Tags} {
		for _, v := range list {
			if len(v) > 64 {
				add("scope", "Scope entries must be at most 64 characters")
			}
		}
	}

	switch {
	case len(d.Steps) == 0:
		add("steps", "Add at least one scanner step")
	case len(d.Steps) > MaxSteps:
		add("steps", "A workflow can have at most 20 steps")
	}
	seen := map[string]bool{}
	for i, s := range d.Steps {
		field := "steps[" + itoa(i) + "]"
		switch {
		case s.Scanner == "":
			add(field+".scanner", "Choose a scanner")
		case seen[s.Scanner]:
			add(field+".scanner", "This scanner is already a step")
		case installed != nil && !installed[s.Scanner]:
			add(field+".scanner", "Scanner \""+s.Scanner+"\" is not installed on this server")
		}
		seen[s.Scanner] = true
		if s.TimeoutSeconds < MinTimeoutSeconds || s.TimeoutSeconds > MaxTimeoutSeconds {
			add(field+".timeout_seconds", "Step timeout must be between 30 seconds and 2 hours")
		}
		if s.TimeoutSeconds > d.Execution.TimeoutSeconds {
			add(field+".timeout_seconds", "Step timeout is longer than the workflow timeout")
		}
		if w := s.When; w != nil {
			if w.MinSizeBytes < 0 || w.MaxSizeBytes < 0 {
				add(field+".when", "Sizes cannot be negative")
			}
			if w.MaxSizeBytes > 0 && w.MinSizeBytes > w.MaxSizeBytes {
				add(field+".when", "Minimum size is larger than maximum size")
			}
			if w.FilenamePattern != "" {
				if _, err := path.Match(w.FilenamePattern, ""); err != nil || len(w.FilenamePattern) > 200 || nul(w.FilenamePattern) {
					add(field+".when.filename_pattern", "Not a valid file name pattern")
				}
			}
		}
	}

	if d.Execution.FailurePolicy != FailureContinue && d.Execution.FailurePolicy != FailureOnRequired {
		add("execution.failure_policy", "Failure policy must be continue or fail_on_required")
	}
	if d.Execution.MaxConcurrency < 1 || d.Execution.MaxConcurrency > MaxConcurrency {
		add("execution.max_concurrency", "Concurrency must be between 1 and 8")
	}
	if d.Execution.TimeoutSeconds < MinTimeoutSeconds || d.Execution.TimeoutSeconds > MaxTimeoutSeconds {
		add("execution.timeout_seconds", "Workflow timeout must be between 30 seconds and 2 hours")
	}
	errs = append(errs, d.Triggers.validate()...)
	errs = append(errs, d.Gates.validate()...)
	return errs
}

// Subject is what matching and conditions see of an artifact.
type Subject struct {
	RepositoryID uuid.UUID
	Type         string
	Tags         []string
	SizeBytes    int64
	Filename     string
}

// Matches reports whether the scope covers the subject.
func (s Scope) Matches(subj Subject) bool {
	if len(s.RepositoryIDs) > 0 && !containsID(s.RepositoryIDs, subj.RepositoryID) {
		return false
	}
	if len(s.ArtifactTypes) > 0 && !containsFold(s.ArtifactTypes, subj.Type) {
		return false
	}
	if len(s.Tags) > 0 {
		any := false
		for _, t := range subj.Tags {
			if containsFold(s.Tags, t) {
				any = true
				break
			}
		}
		if !any {
			return false
		}
	}
	return true
}

// specificity counts the scope's restricting dimensions; a workflow scoped to
// a repository and a type beats one scoped to a type only.
func (s Scope) specificity() int {
	n := 0
	for _, l := range []int{len(s.RepositoryIDs), len(s.ArtifactTypes), len(s.Tags)} {
		if l > 0 {
			n++
		}
	}
	return n
}

// Select returns the workflow that applies to subj: among enabled workflows
// whose scope matches, the lowest priority number, then the most specific
// scope, then the name. It returns nil when none matches.
func Select(workflows []Workflow, subj Subject) *Workflow {
	var matching []Workflow
	for _, w := range workflows {
		if w.Enabled && w.Scope.Matches(subj) {
			matching = append(matching, w)
		}
	}
	if len(matching) == 0 {
		return nil
	}
	sort.SliceStable(matching, func(i, j int) bool {
		a, b := matching[i], matching[j]
		if a.Priority != b.Priority {
			return a.Priority < b.Priority
		}
		if sa, sb := a.Scope.specificity(), b.Scope.specificity(); sa != sb {
			return sa > sb
		}
		return a.Name < b.Name
	})
	return &matching[0]
}

// Step outcomes in a plan.
const (
	StepRun         = "run"
	StepSkipped     = "skipped"
	StepUnavailable = "unavailable"
)

// PlannedStep says whether a step will run for an artifact, and why not.
type PlannedStep struct {
	Scanner        string `json:"scanner"`
	Required       bool   `json:"required"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	Outcome        string `json:"outcome"`
	Reason         string `json:"reason,omitempty"`
}

// Plan decides each step for subj. installed names the scanners present on
// this server.
func (d Definition) Plan(subj Subject, installed map[string]bool) []PlannedStep {
	out := make([]PlannedStep, 0, len(d.Steps))
	for _, s := range d.Steps {
		p := PlannedStep{Scanner: s.Scanner, Required: s.Required, TimeoutSeconds: s.TimeoutSeconds, Outcome: StepRun}
		switch {
		case !installed[s.Scanner]:
			p.Outcome, p.Reason = StepUnavailable, "scanner is not installed on this server"
		case s.When != nil:
			if reason := s.When.unmet(subj); reason != "" {
				p.Outcome, p.Reason = StepSkipped, reason
			}
		}
		out = append(out, p)
	}
	return out
}

// unmet returns why the condition does not hold for subj, or "".
func (c Condition) unmet(subj Subject) string {
	if len(c.ArtifactTypes) > 0 && !containsFold(c.ArtifactTypes, subj.Type) {
		return "artifact type " + subj.Type + " is not one of " + strings.Join(c.ArtifactTypes, ", ")
	}
	if c.MinSizeBytes > 0 && subj.SizeBytes < c.MinSizeBytes {
		return "artifact is smaller than " + formatBytes(c.MinSizeBytes)
	}
	if c.MaxSizeBytes > 0 && subj.SizeBytes > c.MaxSizeBytes {
		return "artifact is larger than " + formatBytes(c.MaxSizeBytes)
	}
	if c.FilenamePattern != "" {
		name := path.Base(strings.ReplaceAll(subj.Filename, "\\", "/"))
		if ok, _ := path.Match(strings.ToLower(c.FilenamePattern), strings.ToLower(name)); !ok {
			return "file name " + name + " does not match " + c.FilenamePattern
		}
	}
	return ""
}

// Blocking returns the required steps that cannot run, which fail the scan
// under the fail_on_required policy.
func Blocking(plan []PlannedStep, policy string) []PlannedStep {
	if policy != FailureOnRequired {
		return nil
	}
	var out []PlannedStep
	for _, p := range plan {
		if p.Required && p.Outcome == StepUnavailable {
			out = append(out, p)
		}
	}
	return out
}

func normalizeList(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func uniqueIDs(in []uuid.UUID) []uuid.UUID {
	seen := map[uuid.UUID]bool{}
	out := []uuid.UUID{}
	for _, id := range in {
		if id != uuid.Nil && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func containsFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func containsID(list []uuid.UUID, id uuid.UUID) bool {
	for _, x := range list {
		if x == id {
			return true
		}
	}
	return false
}

func itoa(i int) string { return strconv.Itoa(i) }

func formatBytes(n int64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	f := float64(n)
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	return strings.TrimSuffix(strconv.FormatFloat(f, 'f', 1, 64), ".0") + " " + units[i]
}
