package scanworkflow

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/securestor/securestor/internal/downloadgate"
)

// Trigger and gate limits.
const (
	// MinScheduleGap is the shortest time allowed between two scheduled runs.
	MinScheduleGap            = time.Hour
	DefaultMaxArtifactsPerRun = 200
	MaxArtifactsPerRun        = 5000
	MaxScanAgeHours           = 24 * 365
)

// Gate modes. A gate that is absent or "off" checks nothing.
const (
	GateOff   = "off"
	GateWarn  = "warn"
	GateBlock = "block"
)

// Triggers rescan a workflow's artifacts without a new upload. Uploads and
// manual rescans always scan.
type Triggers struct {
	// Schedule is a standard five-field cron expression in UTC, such as
	// "0 2 * * *" (daily at 02:00). Empty: no scheduled rescans.
	Schedule string `json:"schedule,omitempty"`
	// OnNewVulnerabilityData rescans when the vulnerability database the
	// scanners match against is updated, so new CVEs are found in artifacts
	// that were clean when they were uploaded.
	OnNewVulnerabilityData bool `json:"on_new_vulnerability_data"`
	// LatestVersionsOnly rescans only the newest version of each artifact.
	LatestVersionsOnly bool `json:"latest_versions_only"`
	// MaxArtifactsPerRun bounds one run; the rest wait for the next one.
	MaxArtifactsPerRun int `json:"max_artifacts_per_run"`
}

// Active reports whether any trigger is set.
func (t Triggers) Active() bool { return t.Schedule != "" || t.OnNewVulnerabilityData }

func (t *Triggers) normalize() {
	t.Schedule = strings.Join(strings.Fields(t.Schedule), " ")
	if t.MaxArtifactsPerRun == 0 {
		t.MaxArtifactsPerRun = DefaultMaxArtifactsPerRun
	}
}

var cronParser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)

// ParseSchedule parses a schedule and checks that its runs are at least
// MinScheduleGap apart.
func ParseSchedule(expr string) (cron.Schedule, error) {
	sched, err := cronParser.Parse(expr)
	if err != nil {
		return nil, fmt.Errorf("not a valid cron expression (minute hour day month weekday)")
	}
	// Check the gaps over a week of runs, from a fixed start.
	at := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	end := at.AddDate(0, 0, 8)
	prev := sched.Next(at)
	for next := sched.Next(prev); next.Before(end); prev, next = next, sched.Next(next) {
		if next.Sub(prev) < MinScheduleGap {
			return nil, fmt.Errorf("runs at most once an hour")
		}
	}
	return sched, nil
}

// NextRun returns the next scheduled run after t, or the zero time when the
// workflow has no schedule.
func (t Triggers) NextRun(after time.Time) time.Time {
	if t.Schedule == "" {
		return time.Time{}
	}
	sched, err := ParseSchedule(t.Schedule)
	if err != nil {
		return time.Time{}
	}
	return sched.Next(after.UTC())
}

func (t Triggers) validate() []FieldError {
	var errs []FieldError
	if t.Schedule != "" {
		if _, err := ParseSchedule(t.Schedule); err != nil {
			errs = append(errs, FieldError{"triggers.schedule", "Schedule " + err.Error()})
		}
	}
	if t.MaxArtifactsPerRun < 1 || t.MaxArtifactsPerRun > MaxArtifactsPerRun {
		errs = append(errs, FieldError{"triggers.max_artifacts_per_run",
			"Artifacts per run must be between 1 and " + strconv.Itoa(MaxArtifactsPerRun)})
	}
	return errs
}

// GateRule is what an artifact must meet to pass one gate. Its latest
// finished scan is evaluated; risk waivers are already applied to the counts.
type GateRule struct {
	Mode string `json:"mode"`
	// MaxCritical and MaxHigh allow that many findings; nil: no limit.
	MaxCritical *int `json:"max_critical,omitempty"`
	MaxHigh     *int `json:"max_high,omitempty"`
	// BlockOnScanFailure fails the gate when the latest scan, or its malware
	// part, failed.
	BlockOnScanFailure bool `json:"block_on_scan_failure"`
	// BlockUnscanned fails the gate before the first scan finishes.
	BlockUnscanned bool `json:"block_unscanned"`
	// MaxScanAgeHours fails the gate when the latest scan is older; 0: any age.
	MaxScanAgeHours int `json:"max_scan_age_hours,omitempty"`
	// RequireCurrentVersion fails the gate unless the latest scan ran this
	// workflow at its current version, so tightening the steps takes effect
	// only once artifacts are rescanned with them.
	RequireCurrentVersion bool `json:"require_current_version"`
}

// Gates of a workflow. Nil gates check nothing.
type Gates struct {
	Download  *GateRule `json:"download,omitempty"`
	Promotion *GateRule `json:"promotion,omitempty"`
}

func (g *Gates) normalize() {
	for _, r := range []**GateRule{&g.Download, &g.Promotion} {
		if *r == nil {
			continue
		}
		(*r).Mode = strings.ToLower(strings.TrimSpace((*r).Mode))
		if (*r).Mode == "" || (*r).Mode == GateOff {
			*r = nil
		}
	}
}

func (g Gates) validate() []FieldError {
	var errs []FieldError
	check := func(name string, r *GateRule) {
		if r == nil {
			return
		}
		field := "gates." + name
		if r.Mode != GateWarn && r.Mode != GateBlock {
			errs = append(errs, FieldError{field + ".mode", "Mode must be off, warn or block"})
		}
		if r.MaxCritical != nil && *r.MaxCritical < 0 {
			errs = append(errs, FieldError{field + ".max_critical", "Allowed critical findings cannot be negative"})
		}
		if r.MaxHigh != nil && *r.MaxHigh < 0 {
			errs = append(errs, FieldError{field + ".max_high", "Allowed high findings cannot be negative"})
		}
		if r.MaxScanAgeHours < 0 || r.MaxScanAgeHours > MaxScanAgeHours {
			errs = append(errs, FieldError{field + ".max_scan_age_hours", "Scan age must be between 0 and 8760 hours"})
		}
	}
	check("download", g.Download)
	check("promotion", g.Promotion)
	return errs
}

// Gate kinds.
const (
	GateDownload  = "download"
	GatePromotion = "promotion"
)

// Rule returns the workflow's gate of kind, or nil.
func (g Gates) Rule(kind string) *GateRule {
	switch kind {
	case GateDownload:
		return g.Download
	case GatePromotion:
		return g.Promotion
	}
	return nil
}

// GateVerdict is the outcome of one gate for one artifact.
type GateVerdict struct {
	Kind         string   `json:"kind"`
	WorkflowID   string   `json:"workflow_id,omitempty"`
	WorkflowName string   `json:"workflow_name,omitempty"`
	Mode         string   `json:"mode"`
	Passed       bool     `json:"passed"`
	Blocked      bool     `json:"blocked"`
	Reasons      []string `json:"reasons,omitempty"`
}

// Evaluate applies the rule to an artifact's scan state. w is the workflow
// the rule belongs to.
func (r *GateRule) Evaluate(kind string, w Workflow, s downloadgate.ScanState, now time.Time) GateVerdict {
	v := GateVerdict{Kind: kind, WorkflowID: w.ID, WorkflowName: w.Name, Mode: GateOff, Passed: true}
	if r == nil {
		return v
	}
	v.Mode = r.Mode
	var reasons []string
	switch {
	case s.Quarantined:
		reasons = append(reasons, "the artifact is quarantined")
	case s.Malware > 0:
		reasons = append(reasons, fmt.Sprintf("malware detected (%d detection(s))", s.Malware))
	}
	switch {
	case s.ScanFailed:
		if r.BlockOnScanFailure {
			reasons = append(reasons, "the latest scan failed")
		}
	case !s.Scanned:
		if r.BlockUnscanned {
			reasons = append(reasons, "the artifact has not been scanned yet")
		}
	default:
		if r.MaxCritical != nil && s.Counts.Critical > *r.MaxCritical {
			reasons = append(reasons, fmt.Sprintf("%d critical vulnerabilities (allowed: %d)", s.Counts.Critical, *r.MaxCritical))
		}
		if r.MaxHigh != nil && s.Counts.High > *r.MaxHigh {
			reasons = append(reasons, fmt.Sprintf("%d high vulnerabilities (allowed: %d)", s.Counts.High, *r.MaxHigh))
		}
		if r.BlockOnScanFailure && s.MalwareScanFailed {
			reasons = append(reasons, "the latest malware scan failed")
		}
	}
	if s.Scanned || s.ScanFailed {
		if r.MaxScanAgeHours > 0 && !s.ScannedAt.IsZero() {
			if age := now.Sub(s.ScannedAt); age > time.Duration(r.MaxScanAgeHours)*time.Hour {
				reasons = append(reasons, fmt.Sprintf("the latest scan is %s old (allowed: %d hours)",
					age.Round(time.Hour), r.MaxScanAgeHours))
			}
		}
		if r.RequireCurrentVersion && (s.WorkflowID != w.ID || s.WorkflowVersion != w.Version) {
			reasons = append(reasons, fmt.Sprintf("the latest scan did not run version %d of this workflow; rescan the artifact", w.Version))
		}
	}
	if len(reasons) == 0 {
		return v
	}
	v.Reasons = reasons
	v.Passed = false
	v.Blocked = r.Mode == GateBlock
	return v
}

// Summary is the verdict's reasons as one sentence.
func (v GateVerdict) Summary() string {
	if v.Passed {
		return ""
	}
	return fmt.Sprintf("workflow %q %s gate: %s", v.WorkflowName, v.Kind, strings.Join(v.Reasons, "; "))
}
