package findings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Store errors.
var (
	ErrNotFound  = errors.New("not found")
	ErrDuplicate = errors.New("an active waiver already covers this vulnerability for this target")
)

// Store reads findings and reads and writes waivers. Every query is scoped
// to the caller's tenant.
type Store struct {
	db     *sql.DB
	now    func() time.Time
	scores Scores
}

// Scores returns the CVSS scores that are known for vulnerabilities, by the ID
// asked for (vulndb.DB.BaseScores).
type Scores func(ctx context.Context, ids []string) (map[string]float64, error)

// SetScores fills in the scores that the scanners did not report.
func (s *Store) SetScores(scores Scores) { s.scores = scores }

// NewStore creates a Store.
func NewStore(db *sql.DB) *Store {
	return &Store{db: db, now: time.Now}
}

// latestFindingsQuery expands the findings of each artifact's latest finished
// scan. It is the same scan the download gate decides on: a failed latest scan
// has no findings to show, and superseded scans are ignored.
const latestFindingsQuery = `
	WITH latest AS (
		SELECT DISTINCT ON (ss.artifact_id) ss.artifact_id, ss.scan_id, ss.status,
		       COALESCE(ss.completed_at, ss.created_at) AS scanned_at
		FROM security_scans ss
		WHERE ss.tenant_id = $1 AND ss.artifact_id IS NOT NULL AND ss.status IN ('completed', 'failed')
		ORDER BY ss.artifact_id, COALESCE(ss.completed_at, ss.created_at) DESC
	)
	SELECT a.artifact_id, a.name, a.version, a.repository_id, COALESCE(r.name, ''), l.scanned_at,
	       COALESCE(v->>'id', ''), COALESCE(v->>'cve', ''), COALESCE(v->>'severity', ''),
	       COALESCE(v->>'title', ''),
	       CASE WHEN jsonb_typeof(v->'score') = 'number' THEN (v->>'score')::float8 ELSE 0 END,
	       COALESCE(v->>'component', ''), COALESCE(v->>'version', ''), COALESCE(v->>'fixed_version', '')
	FROM latest l
	JOIN artifacts a ON a.artifact_id = l.artifact_id AND a.tenant_id = $1
	LEFT JOIN repositories r ON r.repository_id = a.repository_id
	JOIN scan_results sr ON sr.scan_id = l.scan_id
	CROSS JOIN LATERAL jsonb_array_elements(
		CASE WHEN jsonb_typeof(sr.vulnerability_results->'vulnerabilities') = 'array'
		     THEN sr.vulnerability_results->'vulnerabilities' ELSE '[]'::jsonb END) AS v
	WHERE l.status = 'completed'
	  AND COALESCE(lower(v->>'status'), '') NOT IN ('fixed', 'false_positive')`

// Findings returns the tenant's current findings grouped by vulnerability.
func (s *Store) Findings(ctx context.Context, tenantID uuid.UUID, hidden ...uuid.UUID) ([]Finding, error) {
	list, err := s.rows(ctx, latestFindingsQuery+" AND a.repository_id <> ALL(COALESCE($2::uuid[], '{}'))", tenantID, pq.Array(hidden))
	if err != nil {
		return nil, err
	}
	waivers, err := s.ActiveWaivers(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := Group(list, waivers, s.now())
	s.addScores(ctx, out)
	return out, nil
}

// addScores fills in missing scores. The list is complete without them, so a
// failure is only logged.
func (s *Store) addScores(ctx context.Context, list []Finding) {
	if s.scores == nil {
		return
	}
	var ids []string
	for _, f := range list {
		if f.Score == 0 {
			ids = append(ids, f.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	known, err := s.scores(ctx, ids)
	if err != nil {
		slog.WarnContext(ctx, "missing cvss scores could not be looked up", "component", "findings", "error", err)
		return
	}
	for i := range list {
		if list[i].Score == 0 {
			list[i].Score = known[list[i].ID]
		}
	}
}

// ArtifactRows returns the findings of the latest completed scan of each of
// the given artifacts, ungrouped.
func (s *Store) ArtifactRows(ctx context.Context, tenantID uuid.UUID, artifactIDs []uuid.UUID) ([]Row, error) {
	if len(artifactIDs) == 0 {
		return nil, nil
	}
	return s.rows(ctx, latestFindingsQuery+" AND a.artifact_id = ANY($2)", tenantID, pq.Array(artifactIDs))
}

// ScannedAt returns, for each of the given artifacts whose latest finished
// scan completed, when it completed. Artifacts that were never scanned, or
// whose latest scan failed, are missing: nothing is known about them.
func (s *Store) ScannedAt(ctx context.Context, tenantID uuid.UUID, artifactIDs []uuid.UUID) (map[uuid.UUID]time.Time, error) {
	out := map[uuid.UUID]time.Time{}
	if len(artifactIDs) == 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT artifact_id, scanned_at FROM (
			SELECT DISTINCT ON (ss.artifact_id) ss.artifact_id, ss.status,
			       COALESCE(ss.completed_at, ss.created_at) AS scanned_at
			FROM security_scans ss
			WHERE ss.tenant_id = $1 AND ss.artifact_id = ANY($2) AND ss.status IN ('completed', 'failed')
			ORDER BY ss.artifact_id, COALESCE(ss.completed_at, ss.created_at) DESC
		) l WHERE l.status = 'completed'`, tenantID, pq.Array(artifactIDs))
	if err != nil {
		return nil, fmt.Errorf("load scans: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = at
	}
	return out, rows.Err()
}

// ActiveWaivers returns every active waiver of the tenant.
func (s *Store) ActiveWaivers(ctx context.Context, tenantID uuid.UUID) ([]Waiver, error) {
	w, _, err := s.ListWaivers(ctx, tenantID, WaiverFilter{Status: StatusActive, Limit: -1})
	return w, err
}

func (s *Store) rows(ctx context.Context, query string, args ...interface{}) ([]Row, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("load findings: %w", err)
	}
	defer rows.Close()

	var list []Row
	for rows.Next() {
		var r Row
		if err := rows.Scan(&r.ArtifactID, &r.ArtifactName, &r.ArtifactVersion, &r.RepositoryID,
			&r.RepositoryName, &r.ScannedAt, &r.ID, &r.CVE, &r.Severity, &r.Title, &r.Score,
			&r.Component, &r.InstalledVersion, &r.FixedVersion); err != nil {
			return nil, fmt.Errorf("read finding: %w", err)
		}
		list = append(list, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	return list, nil
}

// WaiverFilter narrows ListWaivers.
type WaiverFilter struct {
	Status          string     // active, expired, revoked or "" for all
	AppliesTo       *uuid.UUID // only waivers that can cover this artifact
	VulnerabilityID string
	Hidden          []uuid.UUID // repositories the reader may not see
	Limit           int         // negative: no limit
	Offset          int
}

const waiverColumns = `
	w.waiver_id, w.tenant_id, w.vulnerability_id, w.scope, w.artifact_id, w.repository_id,
	w.reason, w.expires_at, w.created_by, COALESCE(w.created_by_name, ''), w.created_at,
	w.revoked_at, w.revoked_by, COALESCE(w.revoked_by_name, ''), COALESCE(w.revoke_reason, ''),
	COALESCE(w.vex_justification, ''), COALESCE(a.name, ''), COALESCE(a.version, ''), COALESCE(r.name, '')`

const waiverFrom = `
	FROM vulnerability_waivers w
	LEFT JOIN artifacts a ON a.artifact_id = w.artifact_id
	LEFT JOIN repositories r ON r.repository_id = w.repository_id`

func scanWaiver(sc interface{ Scan(...interface{}) error }, now time.Time) (Waiver, error) {
	var w Waiver
	var artifactID, repositoryID, createdBy, revokedBy uuid.NullUUID
	var revokedAt sql.NullTime
	var scope string
	err := sc.Scan(&w.ID, &w.TenantID, &w.VulnerabilityID, &scope, &artifactID, &repositoryID,
		&w.Reason, &w.ExpiresAt, &createdBy, &w.CreatedByName, &w.CreatedAt,
		&revokedAt, &revokedBy, &w.RevokedByName, &w.RevokeReason,
		&w.VEXJustification, &w.ArtifactName, &w.ArtifactVersion, &w.RepositoryName)
	if err != nil {
		return w, err
	}
	w.Scope = Scope(scope)
	w.ArtifactID = uuidPtr(artifactID)
	w.RepositoryID = uuidPtr(repositoryID)
	w.CreatedBy = uuidPtr(createdBy)
	w.RevokedBy = uuidPtr(revokedBy)
	if revokedAt.Valid {
		t := revokedAt.Time
		w.RevokedAt = &t
	}
	w.Status = w.StatusAt(now)
	return w, nil
}

func uuidPtr(n uuid.NullUUID) *uuid.UUID {
	if !n.Valid {
		return nil
	}
	id := n.UUID
	return &id
}

// ListWaivers returns waivers newest first, with the total before paging.
func (s *Store) ListWaivers(ctx context.Context, tenantID uuid.UUID, f WaiverFilter) ([]Waiver, int, error) {
	where := []string{"w.tenant_id = $1"}
	args := []interface{}{tenantID}
	arg := func(v interface{}) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}

	switch f.Status {
	case StatusActive:
		where = append(where, "w.revoked_at IS NULL AND w.expires_at > NOW()")
	case StatusExpired:
		where = append(where, "w.revoked_at IS NULL AND w.expires_at <= NOW()")
	case StatusRevoked:
		where = append(where, "w.revoked_at IS NOT NULL")
	case "", "all":
	default:
		return nil, 0, fmt.Errorf("%w: status must be active, expired, revoked or all", ErrInvalid)
	}
	if f.AppliesTo != nil {
		p := arg(*f.AppliesTo)
		where = append(where, fmt.Sprintf(`(w.scope = 'tenant'
			OR (w.scope = 'artifact' AND w.artifact_id = %[1]s)
			OR (w.scope = 'repository' AND w.repository_id =
				(SELECT repository_id FROM artifacts WHERE artifact_id = %[1]s AND tenant_id = $1)))`, p))
	}
	if id := NormalizeID(f.VulnerabilityID); id != "" {
		where = append(where, "w.vulnerability_id = "+arg(id))
	}
	if len(f.Hidden) > 0 {
		p := arg(pq.Array(f.Hidden))
		where = append(where, fmt.Sprintf(`COALESCE(w.repository_id <> ALL(%[1]s::uuid[]), true)
			AND NOT EXISTS (SELECT 1 FROM artifacts ha WHERE ha.artifact_id = w.artifact_id AND ha.repository_id = ANY(%[1]s::uuid[]))`, p))
	}
	cond := " WHERE " + strings.Join(where, " AND ")

	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*)"+waiverFrom+cond, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count waivers: %w", err)
	}

	query := "SELECT" + waiverColumns + waiverFrom + cond + " ORDER BY w.created_at DESC"
	if f.Limit >= 0 {
		limit := f.Limit
		if limit == 0 || limit > 200 {
			limit = 50
		}
		offset := f.Offset
		if offset < 0 {
			offset = 0
		}
		query += " LIMIT " + arg(limit) + " OFFSET " + arg(offset)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list waivers: %w", err)
	}
	defer rows.Close()
	now := s.now()
	out := []Waiver{}
	for rows.Next() {
		w, err := scanWaiver(rows, now)
		if err != nil {
			return nil, 0, fmt.Errorf("read waiver: %w", err)
		}
		out = append(out, w)
	}
	return out, total, rows.Err()
}

// GetWaiver returns one of the tenant's waivers.
func (s *Store) GetWaiver(ctx context.Context, tenantID, id uuid.UUID) (*Waiver, error) {
	row := s.db.QueryRowContext(ctx, "SELECT"+waiverColumns+waiverFrom+
		" WHERE w.tenant_id = $1 AND w.waiver_id = $2", tenantID, id)
	w, err := scanWaiver(row, s.now())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &w, nil
}

// Actor is the user who creates or revokes a waiver.
type Actor struct {
	UserID *uuid.UUID
	Name   string
}

// CreateWaiver validates and stores a waiver. The target artifact or
// repository must belong to the tenant.
func (s *Store) CreateWaiver(ctx context.Context, tenantID uuid.UUID, req CreateRequest, by Actor) (*Waiver, error) {
	if err := req.Normalize(s.now()); err != nil {
		return nil, err
	}

	switch req.Scope {
	case ScopeArtifact:
		if err := s.exists(ctx, "SELECT 1 FROM artifacts WHERE artifact_id = $1 AND tenant_id = $2", *req.ArtifactID, tenantID); err != nil {
			return nil, err
		}
	case ScopeRepository:
		if err := s.exists(ctx, "SELECT 1 FROM repositories WHERE repository_id = $1 AND tenant_id = $2", *req.RepositoryID, tenantID); err != nil {
			return nil, err
		}
	}

	var dup bool
	err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM vulnerability_waivers
		WHERE tenant_id = $1 AND vulnerability_id = $2 AND scope = $3
		  AND artifact_id IS NOT DISTINCT FROM $4 AND repository_id IS NOT DISTINCT FROM $5
		  AND revoked_at IS NULL AND expires_at > NOW())`,
		tenantID, req.VulnerabilityID, string(req.Scope), nullUUID(req.ArtifactID), nullUUID(req.RepositoryID)).Scan(&dup)
	if err != nil {
		return nil, fmt.Errorf("check waivers: %w", err)
	}
	if dup {
		return nil, ErrDuplicate
	}

	var id uuid.UUID
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO vulnerability_waivers
			(tenant_id, vulnerability_id, scope, artifact_id, repository_id, reason, expires_at, created_by, created_by_name,
			 vex_justification)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), NULLIF($10, ''))
		RETURNING waiver_id`,
		tenantID, req.VulnerabilityID, string(req.Scope), nullUUID(req.ArtifactID), nullUUID(req.RepositoryID),
		req.Reason, req.ExpiresAt.UTC(), nullUUID(by.UserID), by.Name, req.VEXJustification).Scan(&id)
	if err != nil {
		return nil, fmt.Errorf("create waiver: %w", err)
	}
	return s.GetWaiver(ctx, tenantID, id)
}

// RevokeWaiver ends a waiver before it expires. Revoked waivers are kept as a record.
func (s *Store) RevokeWaiver(ctx context.Context, tenantID, id uuid.UUID, reason string, by Actor) (*Waiver, error) {
	reason = strings.TrimSpace(reason)
	if len(reason) > MaxReasonLength {
		return nil, fmt.Errorf("%w: reason must be at most %d characters", ErrInvalid, MaxReasonLength)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE vulnerability_waivers
		SET revoked_at = NOW(), revoked_by = $3, revoked_by_name = NULLIF($4, ''), revoke_reason = NULLIF($5, '')
		WHERE tenant_id = $1 AND waiver_id = $2 AND revoked_at IS NULL`,
		tenantID, id, nullUUID(by.UserID), by.Name, reason)
	if err != nil {
		return nil, fmt.Errorf("revoke waiver: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// Unknown, another tenant's, or already revoked: report which.
		w, err := s.GetWaiver(ctx, tenantID, id)
		if err != nil {
			return nil, err
		}
		return w, nil
	}
	return s.GetWaiver(ctx, tenantID, id)
}

// WaivedFor returns a matcher for the findings of an artifact that active
// waivers cover, or nil when none could. It has the signature of
// downloadgate.WaiverLookup.
func (s *Store) WaivedFor(ctx context.Context, tenantID, artifactID uuid.UUID) (func(cve, id string) bool, error) {
	var repositoryID uuid.UUID
	err := s.db.QueryRowContext(ctx,
		"SELECT repository_id FROM artifacts WHERE artifact_id = $1 AND tenant_id = $2",
		artifactID, tenantID).Scan(&repositoryID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load artifact for waivers: %w", err)
	}
	ws, _, err := s.ListWaivers(ctx, tenantID, WaiverFilter{Status: StatusActive, AppliesTo: &artifactID, Limit: -1})
	if err != nil {
		return nil, err
	}
	if len(ws) == 0 {
		return nil, nil
	}
	now := s.now()
	return func(cve, id string) bool {
		for _, w := range ws {
			if w.Covers(cve, id, artifactID, repositoryID, now) {
				return true
			}
		}
		return false
	}, nil
}

func (s *Store) exists(ctx context.Context, query string, args ...interface{}) error {
	var one int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func nullUUID(id *uuid.UUID) interface{} {
	if id == nil || *id == uuid.Nil {
		return nil
	}
	return *id
}
