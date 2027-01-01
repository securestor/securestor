package monitoring

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Errors returned by Store.
var (
	ErrNotFound = errors.New("not found")
	ErrInvalid  = errors.New("invalid request")
	ErrConflict = errors.New("exposure was already handled")
)

// Exposure statuses. An exposure is "open" while its status is new and the
// artifact still contains the CVE, as far as its scans can tell.
const (
	ExposureNew       = "new"
	ExposureReported  = "reported"
	ExposureDismissed = "dismissed"
)

// MinDismissReason is the shortest justification for dismissing an exposure.
const MinDismissReason = 10

// Exposure is an artifact in which a scan found a known exploited vulnerability.
type Exposure struct {
	ID              uuid.UUID  `json:"exposure_id"`
	TenantID        uuid.UUID  `json:"tenant_id"`
	ArtifactID      uuid.UUID  `json:"artifact_id"`
	ArtifactName    string     `json:"artifact_name"`
	ArtifactVersion string     `json:"artifact_version"`
	ArtifactType    string     `json:"artifact_type,omitempty"`
	RepositoryName  string     `json:"repository_name,omitempty"`
	CVEID           string     `json:"cve_id"`
	Components      string     `json:"components,omitempty"`
	Severity        string     `json:"severity"`
	Status          string     `json:"status"`
	DetectedAt      time.Time  `json:"detected_at"`
	LastSeenAt      time.Time  `json:"last_seen_at"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	CRAReportID     *uuid.UUID `json:"cra_report_id,omitempty"`
	DismissedReason string     `json:"dismissed_reason,omitempty"`
	DismissedBy     string     `json:"dismissed_by,omitempty"`
	DismissedAt     *time.Time `json:"dismissed_at,omitempty"`

	// From the lists of exploited vulnerabilities. The EU list has no names, so
	// VulnerabilityName can be the vendor and product.
	VulnerabilityName string     `json:"vulnerability_name,omitempty"`
	ShortDescription  string     `json:"short_description,omitempty"`
	RequiredAction    string     `json:"required_action,omitempty"`
	KEVDateAdded      *time.Time `json:"kev_date_added,omitempty"`
	KnownRansomware   bool       `json:"known_ransomware"`
	EUVDID            string     `json:"euvd_id,omitempty"`
	Sources           []string   `json:"sources"` // who lists it: cisa, eu

	// Products are the product releases that contain the artifact.
	Products []ExposedRelease `json:"products"`
}

// ListedIn names the lists the vulnerability is on, for a sentence.
func (e Exposure) ListedIn() string {
	const cisa, eu = "the CISA Known Exploited Vulnerabilities catalog", "the EU list of exploited vulnerabilities (ENISA)"
	onCISA, onEU := slices.Contains(e.Sources, SourceCISA), slices.Contains(e.Sources, SourceEU)
	switch {
	case onCISA && onEU:
		return cisa + " and " + eu
	case onEU:
		return eu
	}
	return cisa
}

// Store is the database side of monitoring.
type Store struct {
	db *sql.DB
}

// NewStore creates a Store.
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

// ReplaceKEV stores CISA's catalog in one transaction. What it says about a
// vulnerability replaces what is there; that the EU reports it too is kept.
func (s *Store) ReplaceKEV(ctx context.Context, entries []KEVEntry) (int, error) {
	return s.upsert(ctx, entries, `
			vendor_project = EXCLUDED.vendor_project, product = EXCLUDED.product,
			vulnerability_name = EXCLUDED.vulnerability_name, short_description = EXCLUDED.short_description,
			required_action = EXCLUDED.required_action, date_added = EXCLUDED.date_added,
			due_date = EXCLUDED.due_date, known_ransomware = EXCLUDED.known_ransomware`)
}

// MergeEU adds the EU list. It has no descriptions, so for a vulnerability that
// CISA lists it only fills what is missing.
func (s *Store) MergeEU(ctx context.Context, entries []KEVEntry) (int, error) {
	return s.upsert(ctx, entries, `
			vendor_project = COALESCE(NULLIF(k.vendor_project, ''), EXCLUDED.vendor_project),
			product = COALESCE(NULLIF(k.product, ''), EXCLUDED.product),
			vulnerability_name = COALESCE(NULLIF(k.vulnerability_name, ''), EXCLUDED.vulnerability_name),
			date_added = CASE WHEN 'cisa' = ANY (k.sources) THEN COALESCE(k.date_added, EXCLUDED.date_added)
			                  ELSE COALESCE(EXCLUDED.date_added, k.date_added) END`)
}

// upsert never removes an entry, nor who reported it.
func (s *Store) upsert(ctx context.Context, entries []KEVEntry, onConflict string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO kev_catalog AS k (cve_id, vendor_project, product, vulnerability_name, short_description,
			required_action, date_added, due_date, known_ransomware, euvd_id, sources, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULLIF($10, ''), $11, NOW())
		ON CONFLICT (cve_id) DO UPDATE SET `+onConflict+`,
			euvd_id = COALESCE(EXCLUDED.euvd_id, k.euvd_id),
			sources = ARRAY(SELECT DISTINCT unnest(k.sources || EXCLUDED.sources) ORDER BY 1), updated_at = NOW()`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	for _, e := range entries {
		if _, err := stmt.ExecContext(ctx, e.CVEID, e.VendorProject, e.Product, e.VulnerabilityName,
			e.ShortDescription, e.RequiredAction, e.DateAdded, e.DueDate, e.KnownRansomware, e.EUVDID, pq.Array(e.Sources)); err != nil {
			return 0, fmt.Errorf("store %s: %w", e.CVEID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(entries), nil
}

// basis finds each artifact's last full scan: one that completed and in which
// every vulnerability engine worked. Only such a scan can show that a
// vulnerability is gone. full_at is NULL when there is none, for example after
// the content was replaced (its scans are then 'superseded').
const basis = `
	basis AS (
		SELECT a.tenant_id, a.artifact_id, f.full_at
		FROM artifacts a
		LEFT JOIN LATERAL (
			SELECT COALESCE(ss.completed_at, ss.created_at) AS full_at
			FROM security_scans ss
			JOIN LATERAL (SELECT vulnerability_results AS results FROM scan_results
			              WHERE scan_id = ss.scan_id ORDER BY created_at DESC LIMIT 1) sr ON true
			WHERE ss.tenant_id = a.tenant_id AND ss.artifact_id = a.artifact_id AND ss.status = 'completed'
			  AND jsonb_typeof(sr.results) = 'object'
			  AND COALESCE(sr.results->>'status', '') NOT IN ('failed', 'unavailable', 'skipped')
			  AND COALESCE(sr.results->'failed_engines', '[]') IN ('[]', 'null')
			ORDER BY COALESCE(ss.completed_at, ss.created_at) DESC
			LIMIT 1
		) f ON true
	)`

// matchQuery records every KEV CVE found in each artifact's last full scan or
// in a completed scan after it, so a failed scan hides nothing. The newest scan
// that lists a CVE decides about it. It returns each match and whether it is new.
const matchQuery = `
	WITH` + basis + `,
	found AS (
		SELECT DISTINCT ON (b.artifact_id, k.cve_id) b.tenant_id, b.artifact_id, k.cve_id, sr.results
		FROM basis b
		JOIN security_scans ss ON ss.tenant_id = b.tenant_id AND ss.artifact_id = b.artifact_id AND ss.status = 'completed'
			AND (b.full_at IS NULL OR COALESCE(ss.completed_at, ss.created_at) >= b.full_at)
		JOIN LATERAL (SELECT vulnerability_results AS results FROM scan_results
		              WHERE scan_id = ss.scan_id ORDER BY created_at DESC LIMIT 1) sr ON true
		CROSS JOIN LATERAL jsonb_array_elements(
			CASE WHEN jsonb_typeof(sr.results->'vulnerabilities') = 'array' THEN sr.results->'vulnerabilities' ELSE '[]'::jsonb END) AS v
		JOIN kev_catalog k ON k.cve_id IN (upper(COALESCE(v->>'cve', '')), upper(COALESCE(v->>'id', '')))
		ORDER BY b.artifact_id, k.cve_id, COALESCE(ss.completed_at, ss.created_at) DESC
	),
	hits AS (
		SELECT f.tenant_id, f.artifact_id, f.cve_id,
		       left(string_agg(DISTINCT NULLIF(v->>'component', ''), ', '), 1000) AS components,
		       (ARRAY['unknown', 'low', 'medium', 'high', 'critical'])[1 + max(
		           CASE lower(COALESCE(v->>'severity', ''))
		               WHEN 'critical' THEN 4 WHEN 'high' THEN 3
		               WHEN 'medium' THEN 2 WHEN 'moderate' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)] AS severity
		FROM found f
		CROSS JOIN LATERAL jsonb_array_elements(f.results->'vulnerabilities') AS v
		WHERE f.cve_id IN (upper(COALESCE(v->>'cve', '')), upper(COALESCE(v->>'id', '')))
		  AND COALESCE(lower(v->>'status'), '') NOT IN ('fixed', 'false_positive')
		GROUP BY f.tenant_id, f.artifact_id, f.cve_id
	)
	INSERT INTO exploited_exposures AS e (tenant_id, artifact_id, cve_id, components, severity, detected_at, last_seen_at)
	SELECT tenant_id, artifact_id, cve_id, components, severity, $1, $1 FROM hits
	ON CONFLICT (tenant_id, artifact_id, cve_id) DO UPDATE
		SET last_seen_at = EXCLUDED.last_seen_at, components = EXCLUDED.components,
		    severity = EXCLUDED.severity, resolved_at = NULL
	RETURNING e.exposure_id, (xmax = 0) AS inserted`

// MatchResult summarizes one matching run.
type MatchResult struct {
	Matched  int         `json:"matched"`
	New      []uuid.UUID `json:"-"`
	Resolved int64       `json:"resolved"`
}

// Match records KEV matches and marks exposures as resolved when a full scan no
// longer finds the CVE. A scan that failed, wholly or in part, resolves nothing.
func (s *Store) Match(ctx context.Context, runAt time.Time) (MatchResult, error) {
	var res MatchResult
	rows, err := s.db.QueryContext(ctx, matchQuery, runAt)
	if err != nil {
		return res, fmt.Errorf("match KEV: %w", err)
	}
	for rows.Next() {
		var id uuid.UUID
		var inserted bool
		if err := rows.Scan(&id, &inserted); err != nil {
			rows.Close()
			return res, err
		}
		res.Matched++
		if inserted {
			res.New = append(res.New, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}
	r, err := s.db.ExecContext(ctx, `
		WITH`+basis+`
		UPDATE exploited_exposures e SET resolved_at = $1
		FROM basis b
		WHERE b.artifact_id = e.artifact_id AND e.resolved_at IS NULL AND e.last_seen_at < $1
		  AND b.full_at < $1 -- a later scan was not matched yet`, runAt)
	if err != nil {
		return res, fmt.Errorf("resolve exposures: %w", err)
	}
	res.Resolved, _ = r.RowsAffected()
	return res, nil
}

// StaleScans says which artifacts to scan again now, and how many there are.
type StaleScans struct {
	IDs             []uuid.UUID
	Scanned         int // artifacts with a finished scan: each needs a new one in every period
	Released        int // of these, part of a released product version that is still supported
	Waiting         int // artifacts whose last scan is too old
	WaitingReleased int
}

// othersShare is the part of a batch kept for artifacts without a supported
// release, so that they get a turn however many released ones are waiting.
func othersShare(batch int) int {
	if batch < 2 {
		return 0
	}
	return max(1, batch/4)
}

// releasedArtifacts finds the artifacts of released product versions that are
// still supported.
const releasedArtifacts = `
		linked AS (
			SELECT DISTINCT l.artifact_id
			FROM product_release_artifacts l
			JOIN product_releases r ON r.release_id = l.release_id
			WHERE r.status = 'released' AND (r.support_until IS NULL OR r.support_until >= CURRENT_DATE)
		),
		released AS (
			SELECT artifact_id FROM linked
			UNION -- the images for each platform belong to the image that refers to them
			SELECT c.artifact_id
			FROM linked
			JOIN artifacts i ON i.artifact_id = linked.artifact_id AND i.metadata ? 'child_digests'
			JOIN artifacts c ON c.tenant_id = i.tenant_id AND c.repository_id = i.repository_id AND c.name = i.name
				AND i.metadata->'child_digests' ? c.checksum
		)`

// StaleArtifacts picks up to limit artifacts whose last finished scan is older
// than before and that are not being scanned. Artifacts of supported releases
// come first, then the others; within each, the oldest scan. Places that one
// group leaves free go to the other.
func (s *Store) StaleArtifacts(ctx context.Context, before time.Time, limit int) (StaleScans, error) {
	var st StaleScans
	var ids []string
	err := s.db.QueryRowContext(ctx, `
		WITH `+releasedArtifacts+`,
		scanned AS (
			SELECT a.artifact_id, s.last_scan, a.artifact_id IN (SELECT artifact_id FROM released) AS released
			FROM artifacts a
			JOIN LATERAL (
				SELECT max(COALESCE(ss.completed_at, ss.created_at)) AS last_scan
				FROM security_scans ss
				WHERE ss.artifact_id = a.artifact_id AND ss.status IN ('completed', 'failed')
				  AND ss.scan_type <> 'sbom_recheck' -- it did not read the content again
			) s ON s.last_scan IS NOT NULL
		),
		waiting AS (
			SELECT artifact_id, released,
			       row_number() OVER (PARTITION BY released ORDER BY last_scan, artifact_id) AS place
			FROM scanned
			WHERE last_scan < $1
			  AND NOT EXISTS (SELECT 1 FROM security_scans r
			                  WHERE r.artifact_id = scanned.artifact_id AND r.status IN ('initiated', 'pending', 'running'))
		)
		SELECT (SELECT count(*) FROM scanned), (SELECT count(*) FROM scanned WHERE released),
		       (SELECT count(*) FROM waiting), (SELECT count(*) FROM waiting WHERE released),
		       ARRAY(SELECT artifact_id::text FROM waiting
		             ORDER BY place > CASE WHEN released THEN $2::int - $3::int ELSE $3::int END, released DESC, place
		             LIMIT $2::int)`, before, limit, othersShare(limit)).
		Scan(&st.Scanned, &st.Released, &st.Waiting, &st.WaitingReleased, pq.Array(&ids))
	if err != nil {
		return st, fmt.Errorf("find stale scans: %w", err)
	}
	for _, v := range ids {
		id, err := uuid.Parse(v)
		if err != nil {
			return st, err
		}
		st.IDs = append(st.IDs, id)
	}
	return st, nil
}

// DueSBOMChecks picks up to limit artifacts whose SBOM, or what their scan read
// in the package's manifest (scanner.DeclaredSBOMKey), was not matched yet
// against the vulnerability data built at built, or whose scan or SBOM changed
// since. Only artifacts whose latest scan completed are picked: the findings of
// that scan are what new ones are added to. Artifacts of supported releases come
// first. One that failed waits until its last attempt is before retryBefore.
func (s *Store) DueSBOMChecks(ctx context.Context, built, retryBefore time.Time, limit int) ([]uuid.UUID, error) {
	rows, err := s.db.QueryContext(ctx, `
		WITH `+releasedArtifacts+`
		SELECT b.artifact_id
		FROM artifacts b
		LEFT JOIN artifact_sboms d ON d.tenant_id = b.tenant_id AND d.artifact_id = b.artifact_id
		JOIN LATERAL (
			SELECT ss.scan_id, ss.status, ss.metadata FROM security_scans ss
			WHERE ss.tenant_id = b.tenant_id AND ss.artifact_id = b.artifact_id AND ss.status IN ('completed', 'failed')
			ORDER BY COALESCE(ss.completed_at, ss.created_at) DESC LIMIT 1
		) l ON l.status = 'completed'
		LEFT JOIN sbom_checks c ON c.artifact_id = b.artifact_id
		WHERE (d.artifact_id IS NOT NULL OR l.metadata ? 'declared_sbom')
		  AND (c.data_built_at IS NULL OR c.data_built_at < $1
		       OR c.scan_id IS DISTINCT FROM l.scan_id OR c.sbom_sha256 IS DISTINCT FROM COALESCE(d.sha256, ''))
		  AND (c.failed_at IS NULL OR c.failed_at < $2)
		  AND NOT EXISTS (SELECT 1 FROM security_scans r
		                  WHERE r.artifact_id = b.artifact_id AND r.status IN ('initiated', 'pending', 'running'))
		ORDER BY b.artifact_id IN (SELECT artifact_id FROM released) DESC, c.checked_at NULLS FIRST, b.artifact_id
		LIMIT $3`, built, retryBefore, limit)
	if err != nil {
		return nil, fmt.Errorf("find SBOMs to check: %w", err)
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

const exposureSelect = `
	SELECT e.exposure_id, e.tenant_id, e.artifact_id, COALESCE(a.name, ''), COALESCE(a.version, ''),
	       COALESCE(a.type, ''), COALESCE(r.name, ''), e.cve_id, COALESCE(e.components, ''),
	       COALESCE(e.severity, 'unknown'), e.status, e.detected_at, e.last_seen_at, e.resolved_at,
	       e.cra_report_id, COALESCE(e.dismissed_reason, ''), COALESCE(e.dismissed_by, ''), e.dismissed_at,
	       COALESCE(NULLIF(k.vulnerability_name, ''), concat_ws(' ', NULLIF(k.vendor_project, ''), NULLIF(k.product, ''))),
	       COALESCE(k.short_description, ''),
	       COALESCE(k.required_action, ''), k.date_added, COALESCE(k.known_ransomware, false),
	       COALESCE(k.euvd_id, ''), COALESCE(k.sources, '{}'),
	       (SELECT COALESCE(jsonb_agg(jsonb_build_object('product_id', p.product_id, 'release_id', pr.release_id,
	                   'name', p.name, 'version', pr.version, 'status', pr.status)
	                   ORDER BY p.name, p.product_id, pr.released_at DESC NULLS FIRST, pr.version DESC), '[]')
	        FROM product_releases pr
	        JOIN products p ON p.product_id = pr.product_id
	        WHERE pr.release_id IN (
	            SELECT l.release_id FROM product_release_artifacts l
	            WHERE l.tenant_id = e.tenant_id AND l.artifact_id = e.artifact_id
	            UNION -- the image of one platform belongs to the images that refer to it
	            SELECT l.release_id FROM artifacts i
	            JOIN product_release_artifacts l ON l.tenant_id = i.tenant_id AND l.artifact_id = i.artifact_id
	            WHERE a.metadata ? 'manifest_digest' AND i.tenant_id = a.tenant_id AND i.repository_id = a.repository_id
	              AND i.name = a.name AND i.metadata @> jsonb_build_object('child_digests', jsonb_build_array(a.checksum))))
	FROM exploited_exposures e
	LEFT JOIN artifacts a ON a.artifact_id = e.artifact_id
	LEFT JOIN repositories r ON r.repository_id = a.repository_id
	LEFT JOIN kev_catalog k ON k.cve_id = e.cve_id`

func scanExposure(sc interface{ Scan(...interface{}) error }) (Exposure, error) {
	var e Exposure
	var resolved, dismissedAt sql.NullTime
	var report uuid.NullUUID
	var added sql.NullTime
	var releases []byte
	err := sc.Scan(&e.ID, &e.TenantID, &e.ArtifactID, &e.ArtifactName, &e.ArtifactVersion,
		&e.ArtifactType, &e.RepositoryName, &e.CVEID, &e.Components,
		&e.Severity, &e.Status, &e.DetectedAt, &e.LastSeenAt, &resolved,
		&report, &e.DismissedReason, &e.DismissedBy, &dismissedAt,
		&e.VulnerabilityName, &e.ShortDescription, &e.RequiredAction, &added, &e.KnownRansomware,
		&e.EUVDID, pq.Array(&e.Sources), &releases)
	if err != nil {
		return e, err
	}
	if err := json.Unmarshal(releases, &e.Products); err != nil {
		return e, fmt.Errorf("read the products of an exposure: %w", err)
	}
	if resolved.Valid {
		e.ResolvedAt = &resolved.Time
	}
	if dismissedAt.Valid {
		e.DismissedAt = &dismissedAt.Time
	}
	if added.Valid {
		e.KEVDateAdded = &added.Time
	}
	if report.Valid {
		id := report.UUID
		e.CRAReportID = &id
	}
	return e, nil
}

// ExposuresByID loads exposures across tenants, for alerting, in a fixed order.
func (s *Store) ExposuresByID(ctx context.Context, ids []uuid.UUID) ([]Exposure, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = id.String()
	}
	rows, err := s.db.QueryContext(ctx, exposureSelect+` WHERE e.exposure_id = ANY($1::uuid[])
		ORDER BY e.tenant_id, e.cve_id, a.name, a.version, e.exposure_id`, pq.Array(strs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Exposure
	for rows.Next() {
		e, err := scanExposure(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListExposures returns a tenant's exposures, newest first. status is
// open (default), reported, dismissed, resolved or all.
func (s *Store) ListExposures(ctx context.Context, tenantID uuid.UUID, status string, limit int) ([]Exposure, error) {
	cond := ` WHERE e.tenant_id = $1`
	switch status {
	case "", "open":
		cond += ` AND e.status = 'new' AND e.resolved_at IS NULL`
	case ExposureReported, ExposureDismissed:
		cond += ` AND e.status = '` + status + `'`
	case "resolved":
		cond += ` AND e.resolved_at IS NOT NULL`
	case "all":
	default:
		return nil, fmt.Errorf("%w: status must be open, reported, dismissed, resolved or all", ErrInvalid)
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, exposureSelect+cond+` ORDER BY e.detected_at DESC LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Exposure{}
	for rows.Next() {
		e, err := scanExposure(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetExposure returns one of a tenant's exposures.
func (s *Store) GetExposure(ctx context.Context, tenantID, id uuid.UUID) (*Exposure, error) {
	e, err := scanExposure(s.db.QueryRowContext(ctx, exposureSelect+` WHERE e.tenant_id = $1 AND e.exposure_id = $2`, tenantID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// MarkReported links an exposure to the CRA report opened for it.
func (s *Store) MarkReported(ctx context.Context, tenantID, id, reportID uuid.UUID) error {
	r, err := s.db.ExecContext(ctx, `
		UPDATE exploited_exposures SET status = 'reported', cra_report_id = $3
		WHERE tenant_id = $1 AND exposure_id = $2 AND status = 'new'`, tenantID, id, reportID)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrConflict
	}
	return nil
}

// Dismiss records that an exposure needs no CRA report, and why: for
// example the vulnerable code is not reachable in this product.
func (s *Store) Dismiss(ctx context.Context, tenantID, id uuid.UUID, reason, by string) error {
	reason = strings.TrimSpace(reason)
	if len(reason) < MinDismissReason || len(reason) > 4000 {
		return fmt.Errorf("%w: reason must be %d to 4000 characters", ErrInvalid, MinDismissReason)
	}
	r, err := s.db.ExecContext(ctx, `
		UPDATE exploited_exposures
		SET status = 'dismissed', dismissed_reason = $3, dismissed_by = NULLIF($4, ''), dismissed_at = NOW()
		WHERE tenant_id = $1 AND exposure_id = $2 AND status = 'new'`, tenantID, id, reason, clip(by, 255))
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		if _, err := s.GetExposure(ctx, tenantID, id); err != nil {
			return err
		}
		return ErrConflict
	}
	return nil
}

// JobState is the last outcome of a background job.
type JobState struct {
	Job           string                 `json:"job"`
	LastRunAt     *time.Time             `json:"last_run_at,omitempty"`
	LastSuccessAt *time.Time             `json:"last_success_at,omitempty"`
	LastError     string                 `json:"last_error,omitempty"`
	Detail        map[string]interface{} `json:"detail,omitempty"`
}

// RecordRun stores a job's outcome; err nil means success.
func (s *Store) RecordRun(ctx context.Context, job string, at time.Time, detail map[string]interface{}, runErr error) error {
	d, _ := json.Marshal(detail)
	errText := ""
	if runErr != nil {
		errText = clip(runErr.Error(), 2000)
	}
	// Every parameter is cast: $2 appears both as a column value and inside a
	// CASE with no other branch, where Postgres would otherwise deduce text
	// for it and refuse the statement ("inconsistent types deduced").
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO monitoring_state (job, last_run_at, last_success_at, last_error, detail)
		VALUES ($1::varchar, $2::timestamptz, CASE WHEN $3::text = '' THEN $2::timestamptz END, NULLIF($3::text, ''), $4::jsonb)
		ON CONFLICT (job) DO UPDATE SET
			last_run_at = EXCLUDED.last_run_at,
			last_success_at = COALESCE(EXCLUDED.last_success_at, monitoring_state.last_success_at),
			last_error = EXCLUDED.last_error,
			detail = CASE WHEN $3::text = '' THEN EXCLUDED.detail ELSE monitoring_state.detail END`,
		job, at, errText, string(d))
	return err
}

// Status is what the UI shows about monitoring.
type Status struct {
	Enabled       bool                `json:"enabled"`
	KEVEntries    int                 `json:"kev_entries"`
	KEVUpdatedAt  *time.Time          `json:"kev_updated_at,omitempty"`
	OpenExposures int                 `json:"open_exposures"`
	Jobs          map[string]JobState `json:"jobs"`
}

// Status reports catalog freshness, job outcomes and the tenant's open exposures.
func (s *Store) Status(ctx context.Context, tenantID uuid.UUID) (*Status, error) {
	st := &Status{Jobs: map[string]JobState{}}
	var updated sql.NullTime
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), MAX(updated_at) FROM kev_catalog`).Scan(&st.KEVEntries, &updated); err != nil {
		return nil, err
	}
	if updated.Valid {
		st.KEVUpdatedAt = &updated.Time
	}
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM exploited_exposures
		WHERE tenant_id = $1 AND status = 'new' AND resolved_at IS NULL`, tenantID).Scan(&st.OpenExposures); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT job, last_run_at, last_success_at, COALESCE(last_error, ''), COALESCE(detail, '{}') FROM monitoring_state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var j JobState
		var run, ok sql.NullTime
		var detail []byte
		if err := rows.Scan(&j.Job, &run, &ok, &j.LastError, &detail); err != nil {
			return nil, err
		}
		if run.Valid {
			j.LastRunAt = &run.Time
		}
		if ok.Valid {
			j.LastSuccessAt = &ok.Time
		}
		_ = json.Unmarshal(detail, &j.Detail)
		st.Jobs[j.Job] = j
	}
	return st, rows.Err()
}

// LastSuccess returns when a job last succeeded.
func (s *Store) LastSuccess(ctx context.Context, job string) (time.Time, error) {
	var t sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT last_success_at FROM monitoring_state WHERE job = $1`, job).Scan(&t)
	if errors.Is(err, sql.ErrNoRows) || !t.Valid {
		return time.Time{}, nil
	}
	return t.Time, err
}

// TenantSecurityContacts lists the e-mail addresses of a tenant's active
// administrators and security administrators.
func (s *Store) TenantSecurityContacts(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT u.email
		FROM users u
		JOIN user_roles ur ON ur.user_id = u.user_id AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
		JOIN roles r ON r.role_id = ur.role_id
		WHERE u.tenant_id = $1 AND COALESCE(u.is_active, false)
		  AND r.name IN ('admin', 'security_admin') AND COALESCE(u.email, '') <> ''`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
