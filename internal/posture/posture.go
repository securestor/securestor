// Package posture computes a tenant's compliance overview: a fixed set of
// controls, each a measurable check against data the platform already holds
// (scans, SBOMs, provenance, CRA reports, products, retention, legal holds,
// erasure requests, the audit chain, policies), with a pass / warn / fail
// status and the numbers behind it.
//
// Nothing here is estimated: a control whose data cannot be read reports
// "unknown" rather than a guess, and one with nothing to measure reports
// "not_applicable". Facts are gathered by Store; Evaluate turns them into
// controls and is pure, so the thresholds are tested without a database.
package posture

import (
	"time"

	"github.com/securestor/securestor/internal/findings"
)

// Status is a control's result.
type Status string

const (
	StatusPass          Status = "pass"
	StatusWarn          Status = "warn"
	StatusFail          Status = "fail"
	StatusUnknown       Status = "unknown"
	StatusNotApplicable Status = "not_applicable"
)

// Areas group controls on the dashboard.
const (
	AreaVulnerabilities = "vulnerabilities"
	AreaReporting       = "reporting"
	AreaSupplyChain     = "supply_chain"
	AreaLifecycle       = "lifecycle"
	AreaDataGovernance  = "data_governance"
	AreaAudit           = "audit"
)

// Control IDs. They are stable: snapshots store results under them.
const (
	CtlOpenVulnerabilities = "vulnerabilities.open"
	CtlExploited           = "vulnerabilities.exploited"
	CtlScanCoverage        = "vulnerabilities.scan_coverage"
	CtlReportDeadlines     = "reporting.deadlines"
	CtlSBOMCoverage        = "supply_chain.sbom_coverage"
	CtlProvenance          = "supply_chain.provenance"
	CtlSecurityContact     = "lifecycle.security_contact"
	CtlSupportWindow       = "lifecycle.support_window"
	CtlActivePolicies      = "data_governance.policies"
	CtlRetention           = "data_governance.retention"
	CtlLegalHolds          = "data_governance.legal_holds"
	CtlErasure             = "data_governance.erasure"
	CtlAuditChain          = "audit.chain"
)

// Fact groups: one query (or service call) each. An error in a group marks
// every control that depends on it unknown.
const (
	GroupFindings   = "findings"
	GroupExposures  = "exposures"
	GroupCoverage   = "coverage"
	GroupCRA        = "cra"
	GroupProducts   = "products"
	GroupPolicies   = "policies"
	GroupRetention  = "retention"
	GroupLegalHolds = "legal_holds"
	GroupErasure    = "erasure"
	GroupAudit      = "audit"
)

// Thresholds.
const (
	// CoverageWarnBelow is the share (percent) of in-scope artifacts below
	// which a coverage control fails; under 100 it warns.
	CoverageWarnBelow = 80
	// ErasureDeadline is GDPR Art. 12(3)'s one month to act on a request.
	ErasureDeadline = 30 * 24 * time.Hour
	// ErasureDueSoon warns this long before the deadline.
	ErasureDueSoon = 7 * 24 * time.Hour
	// LegalHoldPendingStale is how long a hold may wait for approval.
	LegalHoldPendingStale = 7 * 24 * time.Hour
	// SupportEndingWithin warns about releases whose support ends soon.
	SupportEndingWithin = 90 * 24 * time.Hour
	// DefaultCheckpointStale is how old the last audit checkpoint may be,
	// with entries after it, before the chain control warns.
	DefaultCheckpointStale = 3 * time.Hour
)

// Scope says which artifacts the coverage controls measure.
const (
	// ScopeReleased: artifacts in released product releases (what is on the market).
	ScopeReleased = "released"
	// ScopeAll: every artifact, used until a product release lists artifacts.
	ScopeAll = "all"
)

// ReportDeadlines counts open reports to the authorities (CRA Art. 14).
type ReportDeadlines struct {
	Open, Overdue, DueWithin24h, AwaitingMeasure int
}

// Facts is everything the controls are computed from.
type Facts struct {
	Findings findings.Summary
	// ExploitedOpen counts artifacts with a known-exploited (KEV) CVE not yet reported or dismissed.
	ExploitedOpen int

	Scope          string
	InScope        int
	Scanned        int // latest finished scan completed
	WithSBOM       int
	WithProvenance int // verified provenance attestation

	// Reports is nil when this build has no reports to the authorities.
	Reports *ReportDeadlines

	Products              int
	ProductsNoContact     int
	ReleasesSupportEnding int
	ReleasesSupportEnded  int

	PoliciesTotal  int
	PoliciesActive int

	RetentionOverdue int

	HoldsActive       int
	HoldsPendingStale int
	HoldsPastEndDate  int

	ErasureOpen    int
	ErasureOverdue int
	ErasureDueSoon int

	AuditHeadSeq       int64
	AuditCheckpointSeq int64
	AuditCheckpointAt  *time.Time

	// Errors holds the groups that could not be read.
	Errors map[string]error
}

// Control is one check's result.
type Control struct {
	ID     string `json:"id"`
	Area   string `json:"area"`
	Status Status `json:"status"`
	// Value is the number the status is about (open findings, covered artifacts, ...).
	Value int64 `json:"value"`
	// Total is the population Value is out of, for coverage controls.
	Total *int64 `json:"total,omitempty"`
	// Detail carries the breakdown the page shows next to the value.
	Detail map[string]interface{} `json:"detail,omitempty"`
	// Advisory controls never fail: they are good practice, not a requirement.
	Advisory bool `json:"advisory,omitempty"`
	// Link is the page that lists what the control counts.
	Link string `json:"link"`
}

// Summary counts controls by status.
type Summary struct {
	Overall       Status `json:"overall"`
	Passing       int    `json:"passing"`
	Warning       int    `json:"warning"`
	Failing       int    `json:"failing"`
	Unknown       int    `json:"unknown"`
	NotApplicable int    `json:"not_applicable"`
	// Applicable is the number of controls with a pass, warn or fail result.
	Applicable int `json:"applicable"`
}

// Options tune evaluation.
type Options struct {
	Now             time.Time
	CheckpointStale time.Duration
}

// Evaluate computes the controls from facts, in display order.
func Evaluate(f Facts, opt Options) []Control {
	if opt.CheckpointStale <= 0 {
		opt.CheckpointStale = DefaultCheckpointStale
	}
	if opt.Now.IsZero() {
		opt.Now = time.Now()
	}
	failed := func(group string) bool { return f.Errors[group] != nil }

	var out []Control
	add := func(group string, c Control) {
		if failed(group) {
			c.Status, c.Value, c.Total, c.Detail = StatusUnknown, 0, nil, nil
		}
		out = append(out, c)
	}

	// Vulnerabilities
	open := Control{ID: CtlOpenVulnerabilities, Area: AreaVulnerabilities, Link: "findings",
		Value:  int64(f.Findings.Critical + f.Findings.High),
		Detail: map[string]interface{}{"critical": f.Findings.Critical, "high": f.Findings.High, "total": f.Findings.Total, "fixable": f.Findings.Fixable, "waived": f.Findings.Waived}}
	switch {
	case f.Findings.Critical > 0:
		open.Status = StatusFail
	case f.Findings.High > 0:
		open.Status = StatusWarn
	default:
		open.Status = StatusPass
	}
	add(GroupFindings, open)

	add(GroupExposures, Control{ID: CtlExploited, Area: AreaVulnerabilities, Link: "cra-reporting",
		Value: int64(f.ExploitedOpen), Status: failIfAny(f.ExploitedOpen)})

	add(GroupCoverage, coverage(CtlScanCoverage, AreaVulnerabilities, "security-scan", f.Scanned, f.InScope, f.Scope, false))

	// CRA Art. 14 reporting
	var reports ReportDeadlines
	if f.Reports != nil {
		reports = *f.Reports
	}
	rep := Control{ID: CtlReportDeadlines, Area: AreaReporting, Link: "cra-reporting",
		Value:  int64(reports.Overdue),
		Detail: map[string]interface{}{"open": reports.Open, "overdue": reports.Overdue, "due_within_24h": reports.DueWithin24h, "awaiting_corrective_measure": reports.AwaitingMeasure}}
	switch {
	case f.Reports == nil:
		rep.Status = StatusNotApplicable
	case reports.Overdue > 0:
		rep.Status = StatusFail
	case reports.DueWithin24h > 0 || reports.AwaitingMeasure > 0:
		rep.Status = StatusWarn
	default:
		rep.Status = StatusPass
	}
	add(GroupCRA, rep)

	// Supply chain transparency
	add(GroupCoverage, coverage(CtlSBOMCoverage, AreaSupplyChain, "artifacts", f.WithSBOM, f.InScope, f.Scope, false))
	add(GroupCoverage, coverage(CtlProvenance, AreaSupplyChain, "artifacts", f.WithProvenance, f.InScope, f.Scope, true))

	// Product lifecycle
	contact := Control{ID: CtlSecurityContact, Area: AreaLifecycle, Link: "products",
		Value: int64(f.ProductsNoContact), Detail: map[string]interface{}{"products": f.Products}}
	if f.Products == 0 {
		contact.Status = StatusNotApplicable
	} else {
		contact.Status = failIfAny(f.ProductsNoContact)
	}
	add(GroupProducts, contact)

	support := Control{ID: CtlSupportWindow, Area: AreaLifecycle, Link: "products",
		Value:  int64(f.ReleasesSupportEnding),
		Detail: map[string]interface{}{"ending_within_days": int(SupportEndingWithin.Hours() / 24), "ended": f.ReleasesSupportEnded}}
	switch {
	case f.Products == 0:
		support.Status = StatusNotApplicable
	case f.ReleasesSupportEnding > 0:
		support.Status = StatusWarn
	default:
		support.Status = StatusPass
	}
	add(GroupProducts, support)

	// Data governance
	pol := Control{ID: CtlActivePolicies, Area: AreaDataGovernance, Link: "data-retention",
		Value: int64(f.PoliciesActive), Detail: map[string]interface{}{"total": f.PoliciesTotal}}
	if f.PoliciesActive == 0 {
		pol.Status = StatusWarn
	} else {
		pol.Status = StatusPass
	}
	add(GroupPolicies, pol)

	add(GroupRetention, Control{ID: CtlRetention, Area: AreaDataGovernance, Link: "data-retention",
		Value: int64(f.RetentionOverdue), Status: warnIfAny(f.RetentionOverdue)})

	holds := Control{ID: CtlLegalHolds, Area: AreaDataGovernance, Link: "legal-holds",
		Value:  int64(f.HoldsActive),
		Detail: map[string]interface{}{"pending_over_7_days": f.HoldsPendingStale, "past_end_date": f.HoldsPastEndDate}}
	holds.Status = warnIfAny(f.HoldsPendingStale + f.HoldsPastEndDate)
	add(GroupLegalHolds, holds)

	er := Control{ID: CtlErasure, Area: AreaDataGovernance, Link: "data-erasure",
		Value:  int64(f.ErasureOpen),
		Detail: map[string]interface{}{"overdue": f.ErasureOverdue, "due_within_7_days": f.ErasureDueSoon}}
	switch {
	case f.ErasureOverdue > 0:
		er.Status = StatusFail
	case f.ErasureDueSoon > 0:
		er.Status = StatusWarn
	default:
		er.Status = StatusPass
	}
	add(GroupErasure, er)

	// Audit trail
	add(GroupAudit, auditChain(f, opt))

	return out
}

func auditChain(f Facts, opt Options) Control {
	tail := f.AuditHeadSeq - f.AuditCheckpointSeq
	if tail < 0 {
		tail = 0
	}
	c := Control{ID: CtlAuditChain, Area: AreaAudit, Link: "audit-logs",
		Value:  f.AuditHeadSeq,
		Detail: map[string]interface{}{"checkpointed_seq": f.AuditCheckpointSeq, "entries_after_checkpoint": tail}}
	if f.AuditCheckpointAt != nil {
		c.Detail["last_checkpoint_at"] = f.AuditCheckpointAt.UTC()
	}
	switch {
	case f.AuditHeadSeq == 0:
		c.Status = StatusNotApplicable
	case tail == 0:
		c.Status = StatusPass
	case f.AuditCheckpointAt == nil || opt.Now.Sub(*f.AuditCheckpointAt) > opt.CheckpointStale:
		// Entries exist that no signed checkpoint covers, and none was made recently.
		c.Status = StatusWarn
	default:
		c.Status = StatusPass
	}
	return c
}

func coverage(id, area, link string, covered, total int, scope string, advisory bool) Control {
	t := int64(total)
	c := Control{ID: id, Area: area, Link: link, Value: int64(covered), Total: &t, Advisory: advisory,
		Detail: map[string]interface{}{"scope": scope}}
	switch {
	case total == 0:
		c.Status = StatusNotApplicable
	case covered >= total:
		c.Status = StatusPass
	case advisory || covered*100 >= total*CoverageWarnBelow:
		c.Status = StatusWarn
	default:
		c.Status = StatusFail
	}
	return c
}

func failIfAny(n int) Status {
	if n > 0 {
		return StatusFail
	}
	return StatusPass
}

func warnIfAny(n int) Status {
	if n > 0 {
		return StatusWarn
	}
	return StatusPass
}

// Summarize counts controls by status. Overall is the worst applicable
// result; unknown outranks pass, since a control that could not be read is
// not known to pass.
func Summarize(controls []Control) Summary {
	var s Summary
	for _, c := range controls {
		switch c.Status {
		case StatusPass:
			s.Passing++
		case StatusWarn:
			s.Warning++
		case StatusFail:
			s.Failing++
		case StatusUnknown:
			s.Unknown++
		case StatusNotApplicable:
			s.NotApplicable++
		}
	}
	s.Applicable = s.Passing + s.Warning + s.Failing
	switch {
	case s.Failing > 0:
		s.Overall = StatusFail
	case s.Warning > 0:
		s.Overall = StatusWarn
	case s.Unknown > 0:
		s.Overall = StatusUnknown
	case s.Passing > 0:
		s.Overall = StatusPass
	default:
		s.Overall = StatusNotApplicable
	}
	return s
}
