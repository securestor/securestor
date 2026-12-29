package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/models"
)

// Artifact listing.
//
// One SQL statement returns a page of artifacts with their tags, latest
// compliance audit, latest finished scan and legal hold state (lateral joins),
// instead of three extra queries per row. Every filter and the sort run in
// the database, so filters and counts cover all of the tenant's artifacts,
// not just the page on screen.

// artifactSortColumns are the sort_by values the list accepts.
var artifactSortColumns = map[string]string{
	"name":        "a.name",
	"version":     "a.version",
	"type":        "a.type",
	"size":        "a.size",
	"downloads":   "a.downloads",
	"uploaded_at": "a.uploaded_at",
	"created_at":  "a.uploaded_at",
	"repository":  "r.name",
	"critical":    "COALESCE(ls.critical, -1)",
}

// legalHoldExpr is the state of the open legal hold covering artifact a:
// 'active', 'pending' or NULL. It matches LegalHoldRepository.OpenForArtifact.
const legalHoldExpr = `(SELECT CASE WHEN bool_or(h.status = 'active') THEN 'active' ELSE 'pending' END
	FROM legal_holds h
	WHERE h.tenant_id = a.tenant_id AND h.status IN ('pending', 'active')
	  AND (h.scope_type = 'tenant'
	       OR (h.scope_type = 'repository' AND h.repository_id = a.repository_id)
	       OR (h.scope_type = 'artifact' AND a.artifact_id = ANY(h.artifact_ids)))
	HAVING count(*) > 0)`

// The latest compliance audit and the latest finished scan of artifact a.
// Superseded and cancelled scans are ignored, as the download gate does.
const (
	complianceLateral = `LEFT JOIN LATERAL (
		SELECT ca.audit_id, ca.status, ca.score, ca.auditor, ca.license_compliance, ca.security_scan,
		       ca.code_quality, ca.data_privacy, ca.audited_at, ca.created_at, ca.updated_at
		FROM compliance_audits ca
		WHERE ca.artifact_id = a.artifact_id
		ORDER BY ca.audited_at DESC
		LIMIT 1) ca ON true`

	scanLateral = `LEFT JOIN LATERAL (
		SELECT ss.scan_id, ss.status, COALESCE(ss.completed_at, ss.created_at) AS finished_at,
		       COALESCE((sr.vulnerability_results->>'critical')::int, 0) AS critical,
		       COALESCE((sr.vulnerability_results->>'high')::int, 0) AS high,
		       COALESCE((sr.vulnerability_results->>'medium')::int, 0) AS medium,
		       COALESCE((sr.vulnerability_results->>'low')::int, 0) AS low,
		       COALESCE((sr.vulnerability_results->>'total_found')::int, 0) AS total,
		       CASE WHEN jsonb_typeof(sr.malware_results->'threats_found') = 'number'
		            THEN (sr.malware_results->>'threats_found')::int ELSE 0 END AS malware,
		       ss.status = 'completed' AND COALESCE(sr.malware_results->>'status', '') = 'failed' AS malware_failed
		FROM security_scans ss
		LEFT JOIN scan_results sr ON sr.scan_id = ss.scan_id
		WHERE ss.tenant_id = a.tenant_id AND ss.artifact_id = a.artifact_id
		  AND ss.status IN ('completed', 'failed')
		ORDER BY COALESCE(ss.completed_at, ss.created_at) DESC
		LIMIT 1) ls ON true`
)

// artifactListQuery holds the FROM/WHERE shared by the page and its count.
type artifactListQuery struct {
	where          []string
	args           []interface{}
	needCompliance bool // a filter reads the latest compliance audit
	needScan       bool // a filter or the sort reads the latest scan
}

func (q *artifactListQuery) arg(v interface{}) string {
	q.args = append(q.args, v)
	return fmt.Sprintf("$%d", len(q.args))
}

func buildArtifactListQuery(tenantID uuid.UUID, f *models.ArtifactFilter) (*artifactListQuery, error) {
	q := &artifactListQuery{}
	q.where = append(q.where, "a.tenant_id = "+q.arg(tenantID))
	if f == nil {
		return q, nil
	}

	if s := strings.TrimSpace(f.Search); s != "" {
		p := q.arg("%" + escapeLike(s) + "%")
		q.where = append(q.where, fmt.Sprintf(`(a.name ILIKE %[1]s OR a.version ILIKE %[1]s OR r.name ILIKE %[1]s
			OR EXISTS (SELECT 1 FROM artifact_tags t WHERE t.artifact_id = a.artifact_id AND t.tag ILIKE %[1]s))`, p))
	}
	if f.RepositoryID != nil {
		q.where = append(q.where, "a.repository_id = "+q.arg(*f.RepositoryID))
	}
	if len(f.Repositories) > 0 {
		q.where = append(q.where, "r.name = ANY("+q.arg(pq.Array(f.Repositories))+")")
	}
	if len(f.ExcludeRepositories) > 0 {
		ids := make([]string, len(f.ExcludeRepositories))
		for i, id := range f.ExcludeRepositories {
			ids[i] = id.String()
		}
		q.where = append(q.where, "NOT (a.repository_id = ANY("+q.arg(pq.Array(ids))+"::uuid[]))")
	}
	if len(f.Types) > 0 {
		q.where = append(q.where, "a.type = ANY("+q.arg(pq.Array(f.Types))+")")
	}
	if len(f.Tags) > 0 {
		q.where = append(q.where, "EXISTS (SELECT 1 FROM artifact_tags t WHERE t.artifact_id = a.artifact_id AND t.tag = ANY("+q.arg(pq.Array(f.Tags))+"))")
	}
	if f.CreatedAfter != nil {
		q.where = append(q.where, "a.uploaded_at >= "+q.arg(*f.CreatedAfter))
	}
	if f.CreatedBefore != nil {
		q.where = append(q.where, "a.uploaded_at < "+q.arg(*f.CreatedBefore))
	}
	if f.MinSize != nil {
		q.where = append(q.where, "a.size >= "+q.arg(*f.MinSize))
	}
	if f.MaxSize != nil {
		q.where = append(q.where, "a.size <= "+q.arg(*f.MaxSize))
	}
	if len(f.ComplianceStatus) > 0 {
		q.needCompliance = true
		var statuses []string
		pending := false
		for _, s := range f.ComplianceStatus {
			if s == "pending" {
				pending = true
			} else if s != "" {
				statuses = append(statuses, s)
			}
		}
		var or []string
		if len(statuses) > 0 {
			or = append(or, "ca.status = ANY("+q.arg(pq.Array(statuses))+")")
		}
		if pending {
			or = append(or, "ca.audit_id IS NULL")
		}
		if len(or) > 0 {
			q.where = append(q.where, "("+strings.Join(or, " OR ")+")")
		}
	}
	switch f.Vulnerabilities {
	case "":
	case "critical":
		q.needScan = true
		q.where = append(q.where, "ls.status = 'completed' AND ls.critical > 0")
	case "high":
		q.needScan = true
		q.where = append(q.where, "ls.status = 'completed' AND ls.critical + ls.high > 0")
	case "any", "has_vulnerabilities":
		q.needScan = true
		q.where = append(q.where, "ls.status = 'completed' AND ls.total > 0")
	case "none":
		q.needScan = true
		q.where = append(q.where, "ls.status = 'completed' AND ls.total = 0 AND ls.malware = 0 AND NOT ls.malware_failed")
	case "malware":
		q.needScan = true
		q.where = append(q.where, "ls.status = 'completed' AND ls.malware > 0")
	case "failed":
		q.needScan = true
		q.where = append(q.where, "(ls.status = 'failed' OR ls.malware_failed)")
	case "unscanned":
		q.needScan = true
		q.where = append(q.where, "ls.scan_id IS NULL")
	default:
		return nil, fmt.Errorf("%w: unknown vulnerabilities filter %q", ErrInvalidFilter, f.Vulnerabilities)
	}
	if f.LegalHold != nil {
		if *f.LegalHold {
			q.where = append(q.where, legalHoldExpr+" IS NOT NULL")
		} else {
			q.where = append(q.where, legalHoldExpr+" IS NULL")
		}
	}
	if strings.EqualFold(strings.TrimSpace(f.SortBy), "critical") {
		q.needScan = true
	}
	return q, nil
}

// ErrInvalidFilter is returned for a filter value the list does not know.
var ErrInvalidFilter = fmt.Errorf("invalid filter")

func (q *artifactListQuery) from(withCompliance, withScan bool) string {
	var b strings.Builder
	b.WriteString("FROM artifacts a JOIN repositories r ON r.repository_id = a.repository_id\n")
	if withCompliance {
		b.WriteString(complianceLateral + "\n")
	}
	if withScan {
		b.WriteString(scanLateral + "\n")
	}
	b.WriteString("WHERE " + strings.Join(q.where, "\n  AND "))
	return b.String()
}

// descByDefault are the sorts that put the largest values first unless asked otherwise.
var descByDefault = map[string]bool{"uploaded_at": true, "created_at": true, "downloads": true, "size": true, "critical": true}

func artifactOrderBy(f *models.ArtifactFilter) string {
	col, dir := "a.uploaded_at", "DESC"
	if f != nil {
		key := strings.ToLower(strings.TrimSpace(f.SortBy))
		if c, ok := artifactSortColumns[key]; ok {
			col = c
			switch strings.ToLower(strings.TrimSpace(f.SortOrder)) {
			case "asc":
				dir = "ASC"
			case "desc":
				dir = "DESC"
			default:
				if !descByDefault[key] {
					dir = "ASC"
				}
			}
		}
	}
	// artifact_id makes the order total, so pages never repeat or skip rows.
	return fmt.Sprintf("ORDER BY %s %s, a.artifact_id %s", col, dir, dir)
}

// ListByTenant returns one page of the tenant's artifacts matching filter and
// the number of all matching artifacts.
func (r *ArtifactRepository) ListByTenant(tenantID uuid.UUID, filter *models.ArtifactFilter) ([]models.Artifact, int, error) {
	return r.ListByTenantContext(context.Background(), tenantID, filter)
}

// ListByTenantContext is ListByTenant with a context.
func (r *ArtifactRepository) ListByTenantContext(ctx context.Context, tenantID uuid.UUID, filter *models.ArtifactFilter) ([]models.Artifact, int, error) {
	q, err := buildArtifactListQuery(tenantID, filter)
	if err != nil {
		return nil, 0, err
	}

	var total int
	if err := r.db.QueryRowContext(ctx, "SELECT COUNT(*) "+q.from(q.needCompliance, q.needScan), q.args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count artifacts: %w", err)
	}
	if total == 0 {
		return []models.Artifact{}, 0, nil
	}

	query := `SELECT a.artifact_id, a.tenant_id, a.name, a.version, a.type, a.repository_id, r.name,
		a.size, a.checksum, a.uploaded_by, a.uploaded_at, a.downloads, a.license, a.metadata,
		a.created_at, a.updated_at, COALESCE(a.encrypted, false), COALESCE(a.encryption_algorithm, ''),
		COALESCE((SELECT array_agg(t.tag ORDER BY t.tag) FROM artifact_tags t WHERE t.artifact_id = a.artifact_id), '{}'),
		ca.audit_id, ca.status, ca.score, ca.auditor, ca.license_compliance, ca.security_scan,
		ca.code_quality, ca.data_privacy, ca.audited_at, ca.created_at, ca.updated_at,
		ls.scan_id, ls.status, ls.finished_at, ls.critical, ls.high, ls.medium, ls.low, ls.total, ls.malware, ls.malware_failed,
		` + legalHoldExpr + `
		` + q.from(true, true) + "\n" + artifactOrderBy(filter)
	args := q.args
	if filter != nil && filter.Limit > 0 {
		args = append(args, filter.Limit)
		query += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	if filter != nil && filter.Offset > 0 {
		args = append(args, filter.Offset)
		query += fmt.Sprintf(" OFFSET $%d", len(args))
	}

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list artifacts: %w", err)
	}
	defer rows.Close()

	artifacts := []models.Artifact{}
	for rows.Next() {
		a, err := scanListedArtifact(rows)
		if err != nil {
			return nil, 0, err
		}
		artifacts = append(artifacts, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("error iterating artifacts: %w", err)
	}
	return artifacts, total, nil
}

// StreamByTenant calls fn for every artifact matching filter, in list order,
// without holding them all in memory (Limit and Offset are ignored; max caps
// the rows, 0 for no cap). Used by the CSV export.
func (r *ArtifactRepository) StreamByTenant(ctx context.Context, tenantID uuid.UUID, filter *models.ArtifactFilter, max int, fn func(*models.Artifact) error) error {
	f := models.ArtifactFilter{}
	if filter != nil {
		f = *filter
	}
	f.Limit, f.Offset = max, 0
	q, err := buildArtifactListQuery(tenantID, &f)
	if err != nil {
		return err
	}
	query := `SELECT a.artifact_id, a.tenant_id, a.name, a.version, a.type, a.repository_id, r.name,
		a.size, a.checksum, a.uploaded_by, a.uploaded_at, a.downloads, a.license, a.metadata,
		a.created_at, a.updated_at, COALESCE(a.encrypted, false), COALESCE(a.encryption_algorithm, ''),
		COALESCE((SELECT array_agg(t.tag ORDER BY t.tag) FROM artifact_tags t WHERE t.artifact_id = a.artifact_id), '{}'),
		ca.audit_id, ca.status, ca.score, ca.auditor, ca.license_compliance, ca.security_scan,
		ca.code_quality, ca.data_privacy, ca.audited_at, ca.created_at, ca.updated_at,
		ls.scan_id, ls.status, ls.finished_at, ls.critical, ls.high, ls.medium, ls.low, ls.total, ls.malware, ls.malware_failed,
		` + legalHoldExpr + `
		` + q.from(true, true) + "\n" + artifactOrderBy(&f)
	args := q.args
	if max > 0 {
		args = append(args, max)
		query += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("failed to list artifacts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		a, err := scanListedArtifact(rows)
		if err != nil {
			return err
		}
		if err := fn(a); err != nil {
			return err
		}
	}
	return rows.Err()
}

func scanListedArtifact(rows *sql.Rows) (*models.Artifact, error) {
	var (
		a        models.Artifact
		metadata []byte
		tags     pq.StringArray

		auditID                                uuid.NullUUID
		cStatus, cAuditor, cLicense, cSecurity sql.NullString
		cQuality, cPrivacy                     sql.NullString
		cScore                                 sql.NullInt64
		cAuditedAt, cCreatedAt, cUpdatedAt     sql.NullTime
		scanID                                 uuid.NullUUID
		sStatus                                sql.NullString
		sFinished                              sql.NullTime
		crit, high, med, low, total, malware   sql.NullInt64
		malwareFailed                          sql.NullBool
		hold                                   sql.NullString
	)
	if err := rows.Scan(
		&a.ID, &a.TenantID, &a.Name, &a.Version, &a.Type, &a.RepositoryID, &a.Repository,
		&a.Size, &a.Checksum, &a.UploadedBy, &a.UploadedAt, &a.Downloads, &a.License, &metadata,
		&a.CreatedAt, &a.UpdatedAt, &a.Encrypted, &a.EncryptionAlgorithm, &tags,
		&auditID, &cStatus, &cScore, &cAuditor, &cLicense, &cSecurity, &cQuality, &cPrivacy,
		&cAuditedAt, &cCreatedAt, &cUpdatedAt,
		&scanID, &sStatus, &sFinished, &crit, &high, &med, &low, &total, &malware, &malwareFailed,
		&hold,
	); err != nil {
		return nil, fmt.Errorf("failed to scan artifact: %w", err)
	}
	if len(metadata) > 0 {
		if err := json.Unmarshal(metadata, &a.Metadata); err != nil {
			return nil, fmt.Errorf("failed to unmarshal metadata: %w", err)
		}
	}
	a.Tags = []string(tags)
	if a.Tags == nil {
		a.Tags = []string{}
	}
	if auditID.Valid {
		c := &models.ComplianceAudit{
			AuditID: auditID.UUID, TenantID: a.TenantID, ArtifactID: a.ID,
			Status: cStatus.String, Score: int(cScore.Int64), Auditor: cAuditor.String,
			LicenseCompliance: cLicense.String, SecurityScan: cSecurity.String,
			CodeQuality: cQuality.String, DataPrivacy: cPrivacy.String,
			AuditedAt: cAuditedAt.Time, CreatedAt: cCreatedAt.Time, UpdatedAt: cUpdatedAt.Time,
		}
		c.LastAudit = c.AuditedAt.Format(time.RFC3339)
		c.Checks = map[string]string{
			"licenseCompliance": c.LicenseCompliance, "securityScan": c.SecurityScan,
			"codeQuality": c.CodeQuality, "dataPrivacy": c.DataPrivacy,
		}
		a.Compliance = c
	}
	if scanID.Valid {
		a.Vulnerabilities = &models.Vulnerability{
			ArtifactID: a.ID, ScanID: scanID.UUID, ScanStatus: sStatus.String,
			Critical: int(crit.Int64), High: int(high.Int64), Medium: int(med.Int64), Low: int(low.Int64),
			Total: int(total.Int64), Malware: int(malware.Int64), MalwareScanFailed: malwareFailed.Bool,
			ScannedAt: sFinished.Time, LastScan: sFinished.Time.Format(time.RFC3339),
		}
	}
	a.LegalHold = hold.String
	return &a, nil
}

// ArtifactSummary is the tenant-wide state of the artifacts a list filter
// matches: what the cards above the list show.
type ArtifactSummary struct {
	Total            int   `json:"total"`
	TotalSize        int64 `json:"total_size"`
	Compliant        int   `json:"compliant"`
	NeedsReview      int   `json:"needs_review"`  // audit status review or non-compliant
	NotAudited       int   `json:"not_audited"`   // no compliance audit yet
	Unscanned        int   `json:"unscanned"`     // no finished scan
	ScanFailed       int   `json:"scan_failed"`   // latest scan, or its malware part, failed
	WithCritical     int   `json:"with_critical"` // latest scan has critical findings
	WithHigh         int   `json:"with_high"`     // latest scan has high (and no critical) findings
	CriticalFindings int   `json:"critical_findings"`
	WithMalware      int   `json:"with_malware"`
	OnLegalHold      int   `json:"on_legal_hold"`
	// Types counts the matching artifacts by type, ignoring the type filter,
	// so a type picker can offer every type that has artifacts.
	Types map[string]int `json:"types"`
}

// SummaryByTenant aggregates every artifact matching filter in one query.
func (r *ArtifactRepository) SummaryByTenant(ctx context.Context, tenantID uuid.UUID, filter *models.ArtifactFilter) (*ArtifactSummary, error) {
	q, err := buildArtifactListQuery(tenantID, filter)
	if err != nil {
		return nil, err
	}
	s := &ArtifactSummary{}
	err = r.db.QueryRowContext(ctx, `SELECT
		COUNT(*),
		COALESCE(SUM(a.size), 0),
		COUNT(*) FILTER (WHERE ca.status = 'compliant'),
		COUNT(*) FILTER (WHERE ca.status IN ('review', 'non-compliant')),
		COUNT(*) FILTER (WHERE ca.audit_id IS NULL),
		COUNT(*) FILTER (WHERE ls.scan_id IS NULL),
		COUNT(*) FILTER (WHERE ls.status = 'failed' OR ls.malware_failed),
		COUNT(*) FILTER (WHERE ls.status = 'completed' AND ls.critical > 0),
		COUNT(*) FILTER (WHERE ls.status = 'completed' AND ls.critical = 0 AND ls.high > 0),
		COALESCE(SUM(ls.critical) FILTER (WHERE ls.status = 'completed'), 0),
		COUNT(*) FILTER (WHERE ls.status = 'completed' AND ls.malware > 0),
		COUNT(*) FILTER (WHERE `+legalHoldExpr+` IS NOT NULL)
		`+q.from(true, true), q.args...).Scan(
		&s.Total, &s.TotalSize, &s.Compliant, &s.NeedsReview, &s.NotAudited, &s.Unscanned, &s.ScanFailed,
		&s.WithCritical, &s.WithHigh, &s.CriticalFindings, &s.WithMalware, &s.OnLegalHold)
	if err != nil {
		return nil, fmt.Errorf("failed to summarise artifacts: %w", err)
	}

	untyped := models.ArtifactFilter{}
	if filter != nil {
		untyped = *filter
	}
	untyped.Types = nil
	tq, err := buildArtifactListQuery(tenantID, &untyped)
	if err != nil {
		return nil, err
	}
	rows, err := r.db.QueryContext(ctx, "SELECT a.type, COUNT(*) "+tq.from(tq.needCompliance, tq.needScan)+" GROUP BY a.type", tq.args...)
	if err != nil {
		return nil, fmt.Errorf("failed to count artifact types: %w", err)
	}
	defer rows.Close()
	s.Types = map[string]int{}
	for rows.Next() {
		var typ string
		var n int
		if err := rows.Scan(&typ, &n); err != nil {
			return nil, fmt.Errorf("failed to count artifact types: %w", err)
		}
		s.Types[typ] = n
	}
	return s, rows.Err()
}

// escapeLike escapes the LIKE wildcards in a user's search text, so "%" and
// "_" match themselves.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
