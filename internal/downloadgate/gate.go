// Package downloadgate decides whether an artifact may be served, based on
// its latest vulnerability scan and the configured security policy.
//
// Configuration (environment):
//
//	DOWNLOAD_GATE_MODE             off | warn | block (default: block)
//	DOWNLOAD_GATE_MAX_CRITICAL     critical findings allowed; -1 = no limit (default: 0)
//	DOWNLOAD_GATE_MAX_HIGH         high findings allowed; -1 = no limit (default: -1)
//	DOWNLOAD_GATE_BLOCK_UNSCANNED  refuse artifacts whose scan has not finished (default: false)
//	DOWNLOAD_GATE_BLOCK_FAILED     refuse artifacts whose latest scan failed, for example
//	                               because no scanner could run, or whose latest malware
//	                               scan failed (default: true)
//	DOWNLOAD_GATE_REQUIRE_MALWARE_SCAN
//	                               refuse artifacts that ClamAV has not checked, for example
//	                               because it is not installed (default: false)
//	DOWNLOAD_GATE_BLOCK_MALICIOUS  refuse packages the vulnerability database knows as
//	                               malware, and artifacts that contain one (default: true)
//	DOWNLOAD_GATE_MIN_AGE_DAYS     days a version must have been public before a remote
//	                               repository serves it; 0 = no wait (default: 0)
//	DOWNLOAD_GATE_EXCEPTIONS       comma-separated packages that need not wait, such as
//	                               "@acme/*,npm:react"; with an exact version ("left-pad@1.3.0")
//	                               also one that is listed as malware by mistake
//	DOWNLOAD_GATE_SCAN_TIMEOUT     max time to scan a proxied artifact before serving it (default: 2m)
//	DOWNLOAD_GATE_SCAN_CONCURRENCY proxied artifacts scanned at once, the rest wait; read by the
//	                               proxy (default: a quarter of the CPUs, at least 2)
package downloadgate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

// Mode controls what happens when an artifact violates the policy.
type Mode string

const (
	ModeOff   Mode = "off"   // never check
	ModeWarn  Mode = "warn"  // log violations, still serve
	ModeBlock Mode = "block" // refuse to serve violating artifacts
)

// Policy is the vulnerability threshold applied to every download.
type Policy struct {
	Mode           Mode
	MaxCritical    int // block when critical findings exceed this; negative disables the check
	MaxHigh        int // block when high findings exceed this; negative disables the check
	BlockUnscanned bool
	// BlockFailed refuses artifacts whose latest scan failed. A scan that
	// could not run says nothing about the content, so it must not count as
	// clean; failing closed also makes a broken scanner setup visible at once.
	BlockFailed bool
	// RequireMalwareScan refuses artifacts without a finished malware scan.
	RequireMalwareScan bool
	ScanTimeout        time.Duration
	// BlockMalicious refuses packages known as malware, and artifacts that
	// contain one.
	BlockMalicious bool
	// MinAge is how long a version must have been public before a remote
	// repository serves it. Hijacked releases are mostly found within days.
	MinAge time.Duration
	// Exceptions are package patterns; see DOWNLOAD_GATE_EXCEPTIONS.
	Exceptions []string
}

// DefaultPolicy blocks any artifact with a critical vulnerability.
func DefaultPolicy() Policy {
	return Policy{Mode: ModeBlock, MaxCritical: 0, MaxHigh: -1, BlockFailed: true, ScanTimeout: 2 * time.Minute, BlockMalicious: true}
}

// PolicyFromEnv builds a policy from environment variables, falling back to
// DefaultPolicy for anything unset or invalid. lookup has the signature of
// config.GetEnvWithFallback.
func PolicyFromEnv(lookup func(key, fallback string) string) Policy {
	p := DefaultPolicy()

	switch Mode(strings.ToLower(strings.TrimSpace(lookup("DOWNLOAD_GATE_MODE", string(p.Mode))))) {
	case ModeOff:
		p.Mode = ModeOff
	case ModeWarn:
		p.Mode = ModeWarn
	case ModeBlock:
		p.Mode = ModeBlock
	default:
		slog.Warn("invalid DOWNLOAD_GATE_MODE, using the default", "mode", p.Mode)
	}
	if v, err := strconv.Atoi(lookup("DOWNLOAD_GATE_MAX_CRITICAL", strconv.Itoa(p.MaxCritical))); err == nil {
		p.MaxCritical = v
	}
	if v, err := strconv.Atoi(lookup("DOWNLOAD_GATE_MAX_HIGH", strconv.Itoa(p.MaxHigh))); err == nil {
		p.MaxHigh = v
	}
	if v, err := strconv.ParseBool(lookup("DOWNLOAD_GATE_BLOCK_UNSCANNED", strconv.FormatBool(p.BlockUnscanned))); err == nil {
		p.BlockUnscanned = v
	}
	if v, err := strconv.ParseBool(lookup("DOWNLOAD_GATE_BLOCK_FAILED", strconv.FormatBool(p.BlockFailed))); err == nil {
		p.BlockFailed = v
	}
	if v, err := strconv.ParseBool(lookup("DOWNLOAD_GATE_REQUIRE_MALWARE_SCAN", strconv.FormatBool(p.RequireMalwareScan))); err == nil {
		p.RequireMalwareScan = v
	}
	if v, err := time.ParseDuration(lookup("DOWNLOAD_GATE_SCAN_TIMEOUT", p.ScanTimeout.String())); err == nil && v > 0 {
		p.ScanTimeout = v
	}
	if v, err := strconv.ParseBool(lookup("DOWNLOAD_GATE_BLOCK_MALICIOUS", strconv.FormatBool(p.BlockMalicious))); err == nil {
		p.BlockMalicious = v
	}
	if raw := strings.TrimSpace(lookup("DOWNLOAD_GATE_MIN_AGE_DAYS", "0")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 && v <= maxMinAgeDays {
			p.MinAge = time.Duration(v) * 24 * time.Hour
		} else {
			slog.Warn("invalid DOWNLOAD_GATE_MIN_AGE_DAYS, new versions do not wait", "value", raw)
		}
	}
	for _, e := range strings.Split(lookup("DOWNLOAD_GATE_EXCEPTIONS", ""), ",") {
		if e = strings.TrimSpace(e); e != "" {
			p.Exceptions = append(p.Exceptions, e)
		}
	}
	return p
}

const maxMinAgeDays = 365

// ExemptFromAge reports whether an exception lets this version of a package
// through without waiting.
func (p Policy) ExemptFromAge(format, name, version string) bool {
	return p.excepted(format, name, version, false)
}

// ExemptFromMalicious reports whether an exception names exactly this version.
// A pattern is not enough: it would also let a hijacked release through.
func (p Policy) ExemptFromMalicious(format, name, version string) bool {
	return p.excepted(format, name, version, true)
}

func (p Policy) excepted(format, name, version string, exact bool) bool {
	for _, e := range p.Exceptions {
		pattern, only := e, ""
		if at := strings.LastIndex(e, "@"); at > 0 { // at 0 it starts an npm scope
			pattern, only = e[:at], e[at+1:]
		}
		if exact && (only == "" || strings.Contains(pattern, "*")) || only != "" && only != version {
			continue
		}
		if wildcard(pattern, name) || format != "" && wildcard(pattern, format+":"+name) {
			return true
		}
	}
	return false
}

// wildcard matches s against a pattern in which * stands for any text.
func wildcard(pattern, s string) bool {
	parts := strings.Split(strings.ToLower(pattern), "*")
	s = strings.ToLower(s)
	if len(parts) == 1 {
		return s == parts[0]
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// Enabled reports whether downloads are checked at all.
func (p Policy) Enabled() bool { return p.Mode == ModeWarn || p.Mode == ModeBlock }

// Counts holds vulnerability totals by severity.
type Counts struct {
	Critical int
	High     int
	Medium   int
	Low      int
}

// CountSeverities tallies severities such as "CRITICAL" or "high".
func CountSeverities(severities []string) Counts {
	var c Counts
	for _, s := range severities {
		switch strings.ToUpper(strings.TrimSpace(s)) {
		case "CRITICAL":
			c.Critical++
		case "HIGH":
			c.High++
		case "MEDIUM", "MODERATE":
			c.Medium++
		case "LOW":
			c.Low++
		}
	}
	return c
}

// Minus subtracts other from c, never going below zero.
func (c Counts) Minus(other Counts) Counts {
	sub := func(a, b int) int {
		if a < b {
			return 0
		}
		return a - b
	}
	return Counts{
		Critical: sub(c.Critical, other.Critical), High: sub(c.High, other.High),
		Medium: sub(c.Medium, other.Medium), Low: sub(c.Low, other.Low),
	}
}

// Finding identifies one finding of a scan for waiver matching.
type Finding struct {
	CVE      string
	ID       string
	Severity string
}

// WaivedCounts tallies the severities of the findings that waived accepts.
func WaivedCounts(findings []Finding, waived func(cve, id string) bool) Counts {
	if waived == nil {
		return Counts{}
	}
	var sev []string
	for _, f := range findings {
		if waived(f.CVE, f.ID) {
			sev = append(sev, f.Severity)
		}
	}
	return CountSeverities(sev)
}

// WaiverLookup returns a matcher for the findings of an artifact that risk
// waivers accept, or nil when no waiver applies.
type WaiverLookup func(ctx context.Context, tenantID, artifactID uuid.UUID) (func(cve, id string) bool, error)

// ScanState is what is known about an artifact's security scan.
type ScanState struct {
	Scanned     bool
	ScanFailed  bool // the latest scan could not run; Counts mean nothing
	Quarantined bool
	Malware     int // detections of the latest finished malware scan; never waivable
	// MalwareScanned: a malware scan of the content finished.
	// MalwareScanFailed: the latest one could not, which must not count as clean.
	MalwareScanned    bool
	MalwareScanFailed bool
	// KnownMalicious names a package known as malware, such as
	// "evil 1.0.0 (MAL-2026-1)"; never waivable.
	KnownMalicious string
	Counts         Counts // findings that count against the policy (waived ones excluded)
	Waived         Counts // findings accepted by a risk waiver
	// ScannedAt is when the latest finished scan ended.
	ScannedAt time.Time
	// WorkflowID and WorkflowVersion name the scan workflow the latest
	// finished scan ran, when it recorded one.
	WorkflowID      string
	WorkflowVersion int
}

// Verdict is the outcome of evaluating a ScanState against a Policy.
type Verdict struct {
	Blocked bool   // refuse the download
	Warning bool   // violation found, but the policy only warns
	Reason  string // human-readable explanation, empty when allowed
}

// Evaluate applies the policy to a scan state.
func (p Policy) Evaluate(s ScanState) Verdict {
	if !p.Enabled() {
		return Verdict{}
	}

	counts := s.Scanned && !s.ScanFailed // otherwise the counts mean nothing
	reason := ""
	switch {
	case s.Quarantined:
		reason = "artifact is quarantined"
	case s.Malware > 0:
		reason = fmt.Sprintf("malware detected (%d detection(s))", s.Malware)
	case s.KnownMalicious != "" && p.BlockMalicious:
		reason = "known malicious package: " + s.KnownMalicious
	case s.ScanFailed && p.BlockFailed:
		reason = "the latest security scan of this artifact failed"
	case !s.Scanned && !s.ScanFailed && p.BlockUnscanned:
		reason = "artifact has not been scanned yet"
	case counts && p.MaxCritical >= 0 && s.Counts.Critical > p.MaxCritical:
		reason = fmt.Sprintf("%d critical vulnerabilities (policy allows %d)", s.Counts.Critical, p.MaxCritical)
	case counts && p.MaxHigh >= 0 && s.Counts.High > p.MaxHigh:
		reason = fmt.Sprintf("%d high vulnerabilities (policy allows %d)", s.Counts.High, p.MaxHigh)
	default:
		reason = p.MalwareScanProblem(s)
	}

	return p.Refuse(reason)
}

// MalwareScanProblem says why the policy does not accept an artifact's malware
// scan, apart from detections; "" when it does.
func (p Policy) MalwareScanProblem(s ScanState) string {
	switch {
	case s.MalwareScanFailed && (p.BlockFailed || p.RequireMalwareScan):
		return "the latest malware scan of this artifact failed"
	case !s.MalwareScanned && p.RequireMalwareScan:
		return "artifact has not been checked for malware"
	}
	return ""
}

// Refuse is the verdict for a violation in the policy's mode; "" is none.
func (p Policy) Refuse(reason string) Verdict {
	if reason == "" || !p.Enabled() {
		return Verdict{}
	}
	if p.Mode == ModeBlock {
		return Verdict{Blocked: true, Reason: reason}
	}
	return Verdict{Warning: true, Reason: reason}
}

// BlockedError is returned when the policy refuses a download.
type BlockedError struct{ Reason string }

func (e *BlockedError) Error() string {
	return "download blocked by security policy: " + e.Reason
}

// IsBlocked reports whether err is (or wraps) a BlockedError.
func IsBlocked(err error) bool {
	var be *BlockedError
	return errors.As(err, &be)
}

// BlockEvent describes a refused download, for alerting.
type BlockEvent struct {
	TenantID     uuid.UUID
	ArtifactID   string // artifact UUID, or the cache key for proxied artifacts
	ArtifactName string
	Version      string
	ArtifactType string
	Reason       string
}

// Gate looks up scan results in the database and applies the policy.
type Gate struct {
	db      *sql.DB
	policy  Policy
	onBlock func(BlockEvent)
	waivers WaiverLookup
}

// SetWaivers makes the gate ignore findings that a risk waiver accepts.
func (g *Gate) SetWaivers(fn WaiverLookup) { g.waivers = fn }

// OnBlock registers a callback (for example an alert) for every blocked download.
func (g *Gate) OnBlock(fn func(BlockEvent)) { g.onBlock = fn }

// ReportBlocked notifies the OnBlock callback, if any.
func (g *Gate) ReportBlocked(ev BlockEvent) {
	if g != nil && g.onBlock != nil {
		g.onBlock(ev)
	}
}

// New creates a Gate.
func New(db *sql.DB, policy Policy) *Gate {
	return &Gate{db: db, policy: policy}
}

// Policy returns the policy the gate enforces.
func (g *Gate) Policy() Policy { return g.policy }

// verdictError turns a verdict into an error, logging warnings.
func verdictError(ctx context.Context, v Verdict, artifactID string) error {
	if v.Blocked {
		slog.WarnContext(ctx, "download gate blocked artifact", "artifact_id", artifactID, "reason", v.Reason)
		return &BlockedError{Reason: v.Reason}
	}
	if v.Warning {
		slog.WarnContext(ctx, "download gate warning; artifact served because DOWNLOAD_GATE_MODE=warn", "artifact_id", artifactID, "reason", v.Reason)
	}
	return nil
}

// CheckArtifact enforces the policy for a hosted artifact. Its signature
// matches UploadDownloadHandler.SetDownloadGate.
func (g *Gate) CheckArtifact(ctx context.Context, artifact *models.Artifact) error {
	if !g.policy.Enabled() || artifact == nil {
		return nil
	}

	state, err := g.artifactScanState(ctx, artifact.TenantID, artifact.ID)
	if err != nil {
		return fmt.Errorf("failed to evaluate download policy: %w", err)
	}
	if status, _ := artifact.Metadata["status"].(string); status == "quarantined" {
		state.Quarantined = true
	}
	v := g.policy.Evaluate(state)
	if v.Blocked {
		g.ReportBlocked(BlockEvent{
			TenantID: artifact.TenantID, ArtifactID: artifact.ID.String(), ArtifactName: artifact.Name,
			Version: artifact.Version, ArtifactType: artifact.Type, Reason: v.Reason,
		})
	}
	return verdictError(ctx, v, artifact.ID.String())
}

// Assess evaluates the policy for an artifact without blocking anything or
// raising alerts, for pipelines that ask before they deploy.
func (g *Gate) Assess(ctx context.Context, artifact *models.Artifact) (ScanState, Verdict, error) {
	state, err := g.artifactScanState(ctx, artifact.TenantID, artifact.ID)
	if err != nil {
		return ScanState{}, Verdict{}, err
	}
	if status, _ := artifact.Metadata["status"].(string); status == "quarantined" {
		state.Quarantined = true
	}
	return state, g.policy.Evaluate(state), nil
}

func (g *Gate) artifactScanState(ctx context.Context, tenantID, artifactID uuid.UUID) (ScanState, error) {
	state, err := g.latestScan(ctx, tenantID, artifactID)
	if err != nil {
		return state, err
	}
	if err := g.malwareScan(ctx, tenantID, artifactID, &state); err != nil || !g.policy.BlockMalicious {
		return state, err
	}
	state.KnownMalicious, err = g.maliciousIn(ctx, tenantID, artifactID)
	return state, err
}

// malwareScan fills in what is known about malware in an artifact. It does not
// only look at the latest scan: a scan that left malware out, or could not
// finish that part, takes nothing back that an earlier one found.
func (g *Gate) malwareScan(ctx context.Context, tenantID, artifactID uuid.UUID, state *ScanState) error {
	// Results without a status are from old versions, where "none found" was a placeholder
	rows, err := g.db.QueryContext(ctx, `
		SELECT m.status, m.threats
		FROM security_scans ss
		JOIN scan_results sr ON sr.scan_id = ss.scan_id
		CROSS JOIN LATERAL (SELECT COALESCE(sr.malware_results->>'status', '') AS status,
			CASE WHEN jsonb_typeof(sr.malware_results->'threats_found') = 'number'
			     THEN (sr.malware_results->>'threats_found')::int ELSE 0 END AS threats) m
		WHERE ss.artifact_id = $1 AND ss.tenant_id = $2 AND ss.status = 'completed'
		  AND (m.status IN ('completed', 'failed') OR m.threats > 0)
		ORDER BY COALESCE(ss.completed_at, ss.created_at) DESC`, artifactID, tenantID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for !state.MalwareScanned && rows.Next() {
		var status string
		var threats int
		if err := rows.Scan(&status, &threats); err != nil {
			return err
		}
		if status == models.ScanTypeFailed && threats == 0 {
			state.MalwareScanFailed = true
			continue
		}
		state.MalwareScanned, state.Malware = true, threats
	}
	return rows.Err()
}

// maliciousIn names a known malicious package in an artifact, as found when it
// was last scanned (vulndb.Compare).
//
// A package the tenant publishes itself is left out when the advisory is about
// every version: attackers register the names of companies' private packages on
// public registries, and such an advisory is about their package.
func (g *Gate) maliciousIn(ctx context.Context, tenantID, artifactID uuid.UUID) (string, error) {
	rows, err := g.db.QueryContext(ctx, `
		SELECT COALESCE(d->>'package', ''), COALESCE(d->>'version', ''), COALESCE(
			(SELECT i FROM jsonb_array_elements_text(d->'ids') i WHERE i LIKE 'MAL-%' LIMIT 1), d->'ids'->>0, '')
		FROM vulndb_comparisons c
		CROSS JOIN LATERAL jsonb_array_elements(
			CASE WHEN jsonb_typeof(c.differences) = 'array' THEN c.differences ELSE '[]'::jsonb END) AS d
		WHERE c.artifact_id = $1 AND c.tenant_id = $2 AND d->>'reason' = 'malicious_package'
		  AND NOT (COALESCE((d->>'whole_package')::boolean, false) AND EXISTS (
			SELECT 1 FROM artifacts a WHERE a.tenant_id = $2
			  AND regexp_replace(lower(a.name), '[-_.]+', '-', 'g') = regexp_replace(lower(d->>'package'), '[-_.]+', '-', 'g')))`,
		artifactID, tenantID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	found := ""
	for rows.Next() {
		var name, version, id string
		if err := rows.Scan(&name, &version, &id); err != nil {
			return "", err
		}
		if found == "" && !g.policy.ExemptFromMalicious("", name, version) {
			found = MaliciousPackage(name, version, id)
		}
	}
	return found, rows.Err()
}

// MaliciousPackage is the text for ScanState.KnownMalicious.
func MaliciousPackage(name, version, advisory string) string {
	return fmt.Sprintf("%s %s (%s)", name, version, advisory)
}

func (g *Gate) latestScan(ctx context.Context, tenantID, artifactID uuid.UUID) (ScanState, error) {
	// The latest finished scan decides: a failed one is not a clean one.
	// Scans of replaced content are marked 'superseded' and ignored.
	var status string
	var scanID uuid.UUID
	var critical, high, medium, low, wfVersion sql.NullInt64
	var finished time.Time
	var wfID sql.NullString
	err := g.db.QueryRowContext(ctx, `
		SELECT ss.scan_id, ss.status, COALESCE(ss.completed_at, ss.created_at),
		       ss.metadata->>'workflow_id',
		       CASE WHEN jsonb_typeof(ss.metadata->'workflow_version') = 'number'
		            THEN (ss.metadata->>'workflow_version')::int END,
		       (sr.vulnerability_results->>'critical')::int,
		       (sr.vulnerability_results->>'high')::int,
		       (sr.vulnerability_results->>'medium')::int,
		       (sr.vulnerability_results->>'low')::int
		FROM security_scans ss
		LEFT JOIN scan_results sr ON sr.scan_id = ss.scan_id
		WHERE ss.artifact_id = $1 AND ss.tenant_id = $2 AND ss.status IN ('completed', 'failed')
		ORDER BY COALESCE(ss.completed_at, ss.created_at) DESC
		LIMIT 1`, artifactID, tenantID).Scan(&scanID, &status, &finished, &wfID, &wfVersion,
		&critical, &high, &medium, &low)
	if errors.Is(err, sql.ErrNoRows) {
		return ScanState{}, nil
	}
	if err != nil {
		return ScanState{}, err
	}
	if status == "failed" {
		return ScanState{ScanFailed: true, ScannedAt: finished, WorkflowID: wfID.String, WorkflowVersion: int(wfVersion.Int64)}, nil
	}
	state := ScanState{Scanned: true, Counts: Counts{
		Critical: int(critical.Int64), High: int(high.Int64),
		Medium: int(medium.Int64), Low: int(low.Int64),
	}, ScannedAt: finished, WorkflowID: wfID.String, WorkflowVersion: int(wfVersion.Int64)}
	if g.waivers == nil {
		return state, nil
	}
	waived, err := g.waivers(ctx, tenantID, artifactID)
	if err != nil || waived == nil {
		return state, err
	}
	findings, err := g.scanFindings(ctx, tenantID, scanID)
	if err != nil {
		return ScanState{}, err
	}
	state.Waived = WaivedCounts(findings, waived)
	state.Counts = state.Counts.Minus(state.Waived)
	return state, nil
}

// scanFindings lists the findings of one scan for waiver matching.
func (g *Gate) scanFindings(ctx context.Context, tenantID, scanID uuid.UUID) ([]Finding, error) {
	rows, err := g.db.QueryContext(ctx, `
		SELECT COALESCE(v->>'cve', ''), COALESCE(v->>'id', ''), COALESCE(v->>'severity', '')
		FROM scan_results sr
		CROSS JOIN LATERAL jsonb_array_elements(
			CASE WHEN jsonb_typeof(sr.vulnerability_results->'vulnerabilities') = 'array'
			     THEN sr.vulnerability_results->'vulnerabilities' ELSE '[]'::jsonb END) AS v
		WHERE sr.scan_id = $1 AND sr.tenant_id = $2`, scanID, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		var f Finding
		if err := rows.Scan(&f.CVE, &f.ID, &f.Severity); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// CachedState returns the stored scan state of a proxied artifact.
// found is false when the artifact has no cached_artifacts row yet.
func (g *Gate) CachedState(ctx context.Context, tenantID uuid.UUID, cacheKey string) (state ScanState, found bool, err error) {
	query := `
		SELECT scan_status, COALESCE(is_quarantined, false),
		       COALESCE(critical_vulnerabilities, 0), COALESCE(high_vulnerabilities, 0),
		       COALESCE(medium_vulnerabilities, 0), COALESCE(low_vulnerabilities, 0), malware_scanned
		FROM cached_artifacts
		WHERE cache_key = $1`
	args := []interface{}{cacheKey}
	if tenantID != uuid.Nil {
		query += ` AND tenant_id = $2`
		args = append(args, tenantID)
	}
	query += ` ORDER BY updated_at DESC LIMIT 1`

	var status sql.NullString
	err = g.db.QueryRowContext(ctx, query, args...).Scan(&status, &state.Quarantined,
		&state.Counts.Critical, &state.Counts.High, &state.Counts.Medium, &state.Counts.Low, &state.MalwareScanned)
	if errors.Is(err, sql.ErrNoRows) {
		return ScanState{}, false, nil
	}
	if err != nil {
		return ScanState{}, false, err
	}
	state.Scanned = status.String == "completed" || status.String == "quarantined"
	state.ScanFailed = status.String == "failed"
	return state, true, nil
}

// RecordCachedScan stores the result of scanning a proxied artifact.
// malwareScanned says whether ClamAV checked it as well.
func (g *Gate) RecordCachedScan(ctx context.Context, tenantID uuid.UUID, cacheKey string, c Counts, malwareScanned, quarantined bool, reason string) error {
	status := "completed"
	if quarantined {
		status = "quarantined"
	}
	query := `
		UPDATE cached_artifacts
		SET scan_status = $2::varchar, last_scan_at = NOW(), next_scan_at = NOW() + INTERVAL '7 days',
		    vulnerabilities_count = $3::int + $4::int + $5::int + $6::int,
		    critical_vulnerabilities = $3::int, high_vulnerabilities = $4::int,
		    medium_vulnerabilities = $5::int, low_vulnerabilities = $6::int,
		    is_quarantined = $7::boolean,
		    quarantine_reason = CASE WHEN $7::boolean THEN $8::text ELSE quarantine_reason END,
		    quarantined_at = CASE WHEN $7::boolean THEN NOW() ELSE quarantined_at END,
		    malware_scanned = malware_scanned OR $9::boolean,
		    updated_at = NOW()
		WHERE cache_key = $1::text`
	args := []interface{}{cacheKey, status, c.Critical, c.High, c.Medium, c.Low, quarantined, reason, malwareScanned}
	if tenantID != uuid.Nil {
		query += ` AND tenant_id = $10::uuid`
		args = append(args, tenantID)
	}
	_, err := g.db.ExecContext(ctx, query, args...)
	return err
}

// RecordCachedScanFailure marks a proxied artifact's scan as failed when it
// was waiting for one. A stored result or a quarantine is left as it is.
func (g *Gate) RecordCachedScanFailure(ctx context.Context, tenantID uuid.UUID, cacheKey string) error {
	query := `
		UPDATE cached_artifacts
		SET scan_status = 'failed', last_scan_at = NOW(), updated_at = NOW()
		WHERE cache_key = $1::text
		  AND (scan_status IS NULL OR scan_status IN ('pending', 'queued', 'failed'))
		  AND COALESCE(is_quarantined, false) = false`
	args := []interface{}{cacheKey}
	if tenantID != uuid.Nil {
		query += ` AND tenant_id = $2::uuid`
		args = append(args, tenantID)
	}
	_, err := g.db.ExecContext(ctx, query, args...)
	return err
}

// Chain runs several download checks in order and returns the first error.
func Chain(checks ...func(context.Context, *models.Artifact) error) func(context.Context, *models.Artifact) error {
	return func(ctx context.Context, a *models.Artifact) error {
		for _, check := range checks {
			if check == nil {
				continue
			}
			if err := check(ctx, a); err != nil {
				return err
			}
		}
		return nil
	}
}
