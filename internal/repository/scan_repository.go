package repository

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/models"
)

type ScanRepository struct {
	db *sql.DB
}

func NewScanRepository(db *sql.DB) *ScanRepository {
	return &ScanRepository{db: db}
}

// Create creates a new scan record
func (r *ScanRepository) Create(scan *models.SecurityScan) error {
	query := `
		INSERT INTO security_scans (
			tenant_id, artifact_id, status, scan_type, priority, 
			vulnerability_scan, malware_scan, license_scan, dependency_scan,
			initiated_by, started_at, metadata, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		RETURNING scan_id, created_at, updated_at`

	metadataJSON, _ := json.Marshal(scan.Metadata)

	// Get tenant_id from artifact if not provided
	var tenantID uuid.UUID
	if scan.TenantID == uuid.Nil {
		// Try to get from artifact
		err := r.db.QueryRow(`SELECT tenant_id FROM artifacts WHERE artifact_id = $1`, scan.ArtifactID).Scan(&tenantID)
		if err != nil {
			return fmt.Errorf("failed to get tenant_id: %w", err)
		}
	} else {
		tenantID = scan.TenantID
	}

	err := r.db.QueryRow(
		query,
		tenantID,
		scan.ArtifactID,
		scan.Status,
		scan.ScanType,
		scan.Priority,
		scan.VulnerabilityScan,
		scan.MalwareScan,
		scan.LicenseScan,
		scan.DependencyScan,
		scan.InitiatedBy,
		scan.StartedAt,
		metadataJSON,
		time.Now(),
		time.Now(),
	).Scan(&scan.ID, &scan.CreatedAt, &scan.UpdatedAt)

	return err
}

// Update updates an existing scan record
func (r *ScanRepository) Update(scan *models.SecurityScan) error {
	query := `
		UPDATE security_scans SET
			status = $2,
			completed_at = $3,
			duration = $4,
			error_message = $5,
			metadata = $6,
			updated_at = $7
		WHERE scan_id = $1`

	metadataJSON, _ := json.Marshal(scan.Metadata)

	_, err := r.db.Exec(
		query,
		scan.ID,
		scan.Status,
		scan.CompletedAt,
		scan.Duration,
		scan.ErrorMessage,
		metadataJSON,
		time.Now(),
	)

	return err
}

// GetByUUID retrieves a scan by its UUID
func (r *ScanRepository) GetByUUID(scanID uuid.UUID) (*models.SecurityScan, error) {
	query := `
		SELECT scan_id, artifact_id, status, scan_type, priority,
			   vulnerability_scan, malware_scan, license_scan, dependency_scan,
			   initiated_by, started_at, completed_at, duration, error_message,
			   metadata, created_at, updated_at, tenant_id
		FROM security_scans
		WHERE scan_id = $1`

	scan := &models.SecurityScan{}
	var metadataJSON []byte
	var completedAt sql.NullTime
	var duration sql.NullInt64
	var errorMessage sql.NullString

	err := r.db.QueryRow(query, scanID).Scan(
		&scan.ID,
		&scan.ArtifactID,
		&scan.Status,
		&scan.ScanType,
		&scan.Priority,
		&scan.VulnerabilityScan,
		&scan.MalwareScan,
		&scan.LicenseScan,
		&scan.DependencyScan,
		&scan.InitiatedBy,
		&scan.StartedAt,
		&completedAt,
		&duration,
		&errorMessage,
		&metadataJSON,
		&scan.CreatedAt,
		&scan.UpdatedAt,
		&scan.TenantID,
	)

	if err != nil {
		return nil, err
	}

	if completedAt.Valid {
		scan.CompletedAt = &completedAt.Time
	}
	if duration.Valid {
		scan.Duration = &duration.Int64
	}
	if errorMessage.Valid {
		scan.ErrorMessage = &errorMessage.String
	}

	if len(metadataJSON) > 0 {
		json.Unmarshal(metadataJSON, &scan.Metadata)
	}

	// Load scan results if available
	if scan.Status == "completed" || scan.Status == "completed_with_errors" || scan.Status == "superseded" {
		results, err := r.GetResultsByScanID(scan.ID)
		if err == nil {
			scan.Results = results
		}
	}

	return scan, nil
}

// GetActiveScan retrieves active scan for an artifact
func (r *ScanRepository) GetActiveScan(artifactID uuid.UUID) (*models.SecurityScan, error) {
	query := `
		SELECT scan_id, artifact_id, status, scan_type, priority,
			   vulnerability_scan, malware_scan, license_scan, dependency_scan,
			   initiated_by, started_at, completed_at, duration, error_message,
			   metadata, created_at, updated_at
		FROM security_scans
		WHERE artifact_id = $1 AND status IN ('initiated', 'running')
		ORDER BY started_at DESC
		LIMIT 1`

	scan := &models.SecurityScan{}
	var metadataJSON []byte
	var completedAt sql.NullTime
	var duration sql.NullInt64
	var errorMessage sql.NullString

	err := r.db.QueryRow(query, artifactID).Scan(
		&scan.ID,
		&scan.ArtifactID,
		&scan.Status,
		&scan.ScanType,
		&scan.Priority,
		&scan.VulnerabilityScan,
		&scan.MalwareScan,
		&scan.LicenseScan,
		&scan.DependencyScan,
		&scan.InitiatedBy,
		&scan.StartedAt,
		&completedAt,
		&duration,
		&errorMessage,
		&metadataJSON,
		&scan.CreatedAt,
		&scan.UpdatedAt,
	)

	if err != nil {
		return nil, err
	}

	if completedAt.Valid {
		scan.CompletedAt = &completedAt.Time
	}
	if duration.Valid {
		scan.Duration = &duration.Int64
	}
	if errorMessage.Valid {
		scan.ErrorMessage = &errorMessage.String
	}

	if len(metadataJSON) > 0 {
		json.Unmarshal(metadataJSON, &scan.Metadata)
	}

	return scan, nil
}

// GetHistory retrieves scan history for an artifact
func (r *ScanRepository) GetHistory(artifactID uuid.UUID, limit, offset int) ([]*models.SecurityScan, int, error) {
	// Get total count
	var total int
	countQuery := `SELECT COUNT(*) FROM security_scans WHERE artifact_id = $1`
	err := r.db.QueryRow(countQuery, artifactID).Scan(&total)
	if err != nil {
		return nil, 0, err
	}

	// Get scans
	query := `
		SELECT scan_id, artifact_id, status, scan_type, priority,
			   vulnerability_scan, malware_scan, license_scan, dependency_scan,
			   initiated_by, started_at, completed_at, duration, error_message,
			   metadata, created_at, updated_at
		FROM security_scans
		WHERE artifact_id = $1
		ORDER BY started_at DESC
		LIMIT $2 OFFSET $3`

	rows, err := r.db.Query(query, artifactID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var scans []*models.SecurityScan
	for rows.Next() {
		scan := &models.SecurityScan{}
		var metadataJSON []byte
		var completedAt sql.NullTime
		var duration sql.NullInt64
		var errorMessage sql.NullString

		err := rows.Scan(
			&scan.ID,
			&scan.ArtifactID,
			&scan.Status,
			&scan.ScanType,
			&scan.Priority,
			&scan.VulnerabilityScan,
			&scan.MalwareScan,
			&scan.LicenseScan,
			&scan.DependencyScan,
			&scan.InitiatedBy,
			&scan.StartedAt,
			&completedAt,
			&duration,
			&errorMessage,
			&metadataJSON,
			&scan.CreatedAt,
			&scan.UpdatedAt,
		)
		if err != nil {
			return nil, 0, err
		}

		if completedAt.Valid {
			scan.CompletedAt = &completedAt.Time
		}
		if duration.Valid {
			scan.Duration = &duration.Int64
		}
		if errorMessage.Valid {
			scan.ErrorMessage = &errorMessage.String
		}

		if len(metadataJSON) > 0 {
			json.Unmarshal(metadataJSON, &scan.Metadata)
		}

		scans = append(scans, scan)
	}

	return scans, total, nil
}

// ErrScanDeleted means the scan is gone, with the artifact it belonged to.
var ErrScanDeleted = errors.New("the scan was deleted")

// SaveResults saves scan results. It returns ErrScanDeleted if the artifact was
// deleted while it was scanned; the lock keeps the scan until the results are in.
func (r *ScanRepository) SaveResults(results *models.ScanResults) error {
	return saveResults(r.db, results)
}

func saveResults(db interface {
	QueryRow(query string, args ...any) *sql.Row
}, results *models.ScanResults) error {
	query := `
		INSERT INTO scan_results (
			scan_id, tenant_id, overall_score, risk_level, summary, recommendations,
			vulnerability_results, malware_results, license_results, dependency_results,
			created_at, updated_at
		)
		SELECT s.scan_id, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12
		FROM security_scans s WHERE s.scan_id = $1
		FOR KEY SHARE
		RETURNING result_id`

	vulnResultsJSON, _ := json.Marshal(results.VulnerabilityResults)
	malwareResultsJSON, _ := json.Marshal(results.MalwareResults)
	licenseResultsJSON, _ := json.Marshal(results.LicenseResults)
	depResultsJSON, _ := json.Marshal(results.DependencyResults)
	recommendationsJSON, _ := json.Marshal(results.Recommendations)

	err := db.QueryRow(
		query,
		results.ScanID,
		results.TenantID,
		results.OverallScore,
		results.RiskLevel,
		results.Summary,
		recommendationsJSON,
		vulnResultsJSON,
		malwareResultsJSON,
		licenseResultsJSON,
		depResultsJSON,
		results.CreatedAt,
		results.UpdatedAt,
	).Scan(&results.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrScanDeleted
	}
	return err
}

// GetResultsByScanID retrieves scan results by scan ID
func (r *ScanRepository) GetResultsByScanID(scanID uuid.UUID) (*models.ScanResults, error) {
	query := `
		SELECT result_id, scan_id, tenant_id, COALESCE(overall_score, 0), risk_level, COALESCE(summary, ''), recommendations,
			   vulnerability_results, malware_results, license_results, dependency_results,
			   created_at, updated_at
		FROM scan_results
		WHERE scan_id = $1`

	results := &models.ScanResults{}
	var vulnResultsJSON, malwareResultsJSON, licenseResultsJSON, depResultsJSON []byte
	var recommendationsJSON []byte

	err := r.db.QueryRow(query, scanID).Scan(
		&results.ID,
		&results.ScanID,
		&results.TenantID,
		&results.OverallScore,
		&results.RiskLevel,
		&results.Summary,
		&recommendationsJSON,
		&vulnResultsJSON,
		&malwareResultsJSON,
		&licenseResultsJSON,
		&depResultsJSON,
		&results.CreatedAt,
		&results.UpdatedAt,
	)

	if err != nil {
		return nil, err
	}

	// Unmarshal JSON fields
	if len(recommendationsJSON) > 0 {
		json.Unmarshal(recommendationsJSON, &results.Recommendations)
	}

	if len(vulnResultsJSON) > 0 {
		var vulnResults models.VulnerabilityResults
		if json.Unmarshal(vulnResultsJSON, &vulnResults) == nil {
			results.VulnerabilityResults = &vulnResults
		}
	}

	if len(malwareResultsJSON) > 0 {
		var malwareResults models.MalwareResults
		if json.Unmarshal(malwareResultsJSON, &malwareResults) == nil {
			results.MalwareResults = &malwareResults
		}
	}

	if len(licenseResultsJSON) > 0 {
		var licenseResults models.LicenseResults
		if json.Unmarshal(licenseResultsJSON, &licenseResults) == nil {
			results.LicenseResults = &licenseResults
		}
	}

	if len(depResultsJSON) > 0 {
		var depResults models.DependencyResults
		if json.Unmarshal(depResultsJSON, &depResults) == nil {
			results.DependencyResults = &depResults
		}
	}

	return results, nil
}

// Tenant-aware methods for multi-tenant isolation

func (r *ScanRepository) GetAllWithFiltersByTenant(tenantID uuid.UUID, f models.ScanFilter) ([]*models.SecurityScan, int, error) {
	baseQuery := `
		FROM security_scans ss
		LEFT JOIN artifacts a ON ss.artifact_id = a.artifact_id
		WHERE ss.tenant_id = $1`

	args := []interface{}{tenantID}
	argIndex := 2

	if len(f.ExcludeRepositories) > 0 {
		baseQuery += ` AND COALESCE(a.repository_id <> ALL($2::uuid[]), true)`
		args = append(args, pq.Array(f.ExcludeRepositories))
		argIndex++
	}

	// Add filters
	if f.Status != "" && f.Status != "all" {
		baseQuery += ` AND ss.status = $` + fmt.Sprintf("%d", argIndex)
		args = append(args, f.Status)
		argIndex++
	}

	if f.Type == "cache" {
		baseQuery += ` AND ss.metadata->>'source' = 'cache'`
	} else if f.Type != "" && f.Type != "all" {
		baseQuery += ` AND ss.scan_type = $` + fmt.Sprintf("%d", argIndex)
		args = append(args, f.Type)
		argIndex++
	}

	if f.Priority != "" && f.Priority != "all" {
		baseQuery += ` AND ss.priority = $` + fmt.Sprintf("%d", argIndex)
		args = append(args, f.Priority)
		argIndex++
	}

	if !f.Since.IsZero() {
		baseQuery += ` AND ss.started_at >= $` + fmt.Sprintf("%d", argIndex)
		args = append(args, f.Since)
		argIndex++
	}

	// Get total count
	countQuery := "SELECT COUNT(DISTINCT ss.scan_id) " + baseQuery
	var total int
	err := r.db.QueryRow(countQuery, args...).Scan(&total)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to count scans: %w", err)
	}

	// Get scans with pagination - include metadata for artifact info
	query := `SELECT 
		ss.scan_id, ss.artifact_id, ss.status, ss.scan_type, ss.priority,
		ss.vulnerability_scan, ss.malware_scan, ss.license_scan, ss.dependency_scan,
		ss.initiated_by, ss.started_at, ss.completed_at, ss.duration, ss.error_message,
		ss.metadata, ss.created_at, ss.updated_at,
		a.name, a.version
		` + baseQuery + `
		ORDER BY ss.started_at DESC, ss.scan_id
		LIMIT $` + fmt.Sprintf("%d", argIndex) + ` OFFSET $` + fmt.Sprintf("%d", argIndex+1)

	args = append(args, f.Limit, f.Offset)

	rows, err := r.db.Query(query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to query scans: %w", err)
	}
	defer rows.Close()

	scans := make([]*models.SecurityScan, 0)
	for rows.Next() {
		scan := &models.SecurityScan{TenantID: tenantID}
		var metadataJSON sql.NullString
		var artifactName, version sql.NullString
		var completedAt sql.NullTime
		var duration sql.NullInt64
		var errorMessage sql.NullString

		err := rows.Scan(
			&scan.ID,
			&scan.ArtifactID,
			&scan.Status,
			&scan.ScanType,
			&scan.Priority,
			&scan.VulnerabilityScan,
			&scan.MalwareScan,
			&scan.LicenseScan,
			&scan.DependencyScan,
			&scan.InitiatedBy,
			&scan.StartedAt,
			&completedAt,
			&duration,
			&errorMessage,
			&metadataJSON,
			&scan.CreatedAt,
			&scan.UpdatedAt,
			&artifactName,
			&version,
		)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to scan row: %w", err)
		}

		// Convert nullable database fields to pointers
		if completedAt.Valid {
			scan.CompletedAt = &completedAt.Time
		}
		if duration.Valid {
			scan.Duration = &duration.Int64
		}
		if errorMessage.Valid {
			scan.ErrorMessage = &errorMessage.String
		}

		// Initialize metadata map first
		scan.Metadata = make(map[string]interface{})

		// Parse metadata JSON if present and merge
		if metadataJSON.Valid && metadataJSON.String != "" {
			var metadata map[string]interface{}
			err = json.Unmarshal([]byte(metadataJSON.String), &metadata)
			if err == nil && metadata != nil {
				// Copy parsed metadata into scan.Metadata
				for k, v := range metadata {
					scan.Metadata[k] = v
				}
			}
		}

		// Add artifact info from artifacts table if available (for non-cache scans)
		// This will override metadata if both exist
		if artifactName.Valid {
			scan.Metadata["artifact_name"] = artifactName.String
		}
		if version.Valid {
			scan.Metadata["version"] = version.String
		}

		scans = append(scans, scan)
	}

	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("error iterating over scan rows: %w", err)
	}

	return scans, total, nil
}

// scanSummaryColumns reads a models.ScanSummary from a scan ss, its results sr
// and v, their vulnerability section. A section without a status predates
// coverage: its vulnerability results are real, its malware result was a
// placeholder. Scans of cached packages only look for vulnerabilities; older
// ones kept their count in total.
const scanSummaryColumns = `COALESCE((v->>'critical')::int, 0), COALESCE((v->>'high')::int, 0),
	COALESCE((v->>'medium')::int, 0), COALESCE((v->>'low')::int, 0),
	COALESCE((v->>'total_found')::int, (v->>'total')::int, 0),
	COALESCE((sr.malware_results->>'threats_found')::int, 0),
	COALESCE((sr.license_results->>'non_compliant_licenses')::int, 0),
	COALESCE(sr.overall_score, 0), COALESCE(sr.risk_level, ''),
	(ss.vulnerability_scan AND (COALESCE(v->>'status', '') IN ('failed', 'unavailable')
		OR COALESCE(v->>'total_found', v->>'total') IS NULL
		OR COALESCE(v->'failed_engines', '[]') NOT IN ('[]', 'null')))
	OR (ss.malware_scan AND COALESCE(ss.metadata->>'source', '') <> 'cache' AND COALESCE(sr.malware_results->>'status', '') NOT IN ('completed', 'skipped'))
	OR (ss.license_scan AND COALESCE(sr.license_results->>'status', '') IN ('failed', 'unavailable'))
	OR (ss.dependency_scan AND COALESCE(sr.dependency_results->>'status', '') IN ('failed', 'unavailable'))`

// LatestFindings returns what the latest completed scan of each artifact found.
// A failed rescan does not hide earlier findings; it, and an artifact whose
// scans all failed, count as incomplete.
func (r *ScanRepository) LatestFindings(tenantID uuid.UUID, hidden []uuid.UUID) ([]models.ArtifactFindings, error) {
	rows, err := r.db.Query(`
		SELECT a.artifact_id, a.name, `+scanSummaryColumns+`
			OR ss.status = 'failed' OR ss.newest_status = 'failed'
		FROM (
			SELECT DISTINCT ON (artifact_id) *,
				FIRST_VALUE(status) OVER (PARTITION BY artifact_id ORDER BY COALESCE(completed_at, created_at) DESC) AS newest_status
			FROM security_scans
			WHERE tenant_id = $1 AND status IN ('completed', 'failed')
			ORDER BY artifact_id, status = 'completed' DESC, COALESCE(completed_at, created_at) DESC
		) ss
		JOIN artifacts a ON a.artifact_id = ss.artifact_id
		LEFT JOIN LATERAL (
			SELECT * FROM scan_results WHERE scan_id = ss.scan_id ORDER BY created_at DESC LIMIT 1
		) sr ON true
		CROSS JOIN LATERAL (SELECT sr.vulnerability_results AS v) x
		WHERE a.repository_id <> ALL($2::uuid[])`, tenantID, pq.Array(append([]uuid.UUID{}, hidden...)))
	if err != nil {
		return nil, fmt.Errorf("failed to read latest findings: %w", err)
	}
	defer rows.Close()
	var all []models.ArtifactFindings
	for rows.Next() {
		var f models.ArtifactFindings
		if err := rows.Scan(&f.ArtifactID, &f.Name, &f.Critical, &f.High, &f.Medium, &f.Low, &f.Total, &f.Malware, &f.LicenseViolations, &f.OverallScore, &f.RiskLevel, &f.Incomplete); err != nil {
			return nil, fmt.Errorf("failed to read findings: %w", err)
		}
		all = append(all, f)
	}
	return all, rows.Err()
}

// CompletionRate returns the percentage of the tenant's finished scans that
// completed rather than failed or were cancelled.
func (r *ScanRepository) CompletionRate(tenantID uuid.UUID, hidden []uuid.UUID) (rate float64, err error) {
	err = r.db.QueryRow(`
		SELECT COALESCE(100.0 * COUNT(*) FILTER (WHERE ss.status = 'completed') / NULLIF(COUNT(*), 0), 0)::float8
		FROM security_scans ss
		LEFT JOIN artifacts a ON a.artifact_id = ss.artifact_id
		WHERE ss.tenant_id = $1 AND ss.status IN ('completed', 'failed', 'cancelled')
		  AND COALESCE(a.repository_id <> ALL($2::uuid[]), true)`, tenantID, pq.Array(append([]uuid.UUID{}, hidden...))).Scan(&rate)
	return rate, err
}

// AddSummaries fills in ResultSummary of the scans that have results.
func (r *ScanRepository) AddSummaries(tenantID uuid.UUID, scans []*models.SecurityScan) error {
	byID := make(map[uuid.UUID]*models.SecurityScan, len(scans))
	ids := make([]uuid.UUID, 0, len(scans))
	for _, s := range scans {
		byID[s.ID] = s
		ids = append(ids, s.ID)
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := r.db.Query(`
		SELECT DISTINCT ON (sr.scan_id) sr.scan_id,
			`+scanSummaryColumns+`
		FROM scan_results sr
		JOIN security_scans ss ON ss.scan_id = sr.scan_id
		CROSS JOIN LATERAL (SELECT sr.vulnerability_results AS v) x
		WHERE sr.tenant_id = $1 AND sr.scan_id = ANY($2::uuid[])
		ORDER BY sr.scan_id, sr.created_at DESC`, tenantID, pq.Array(ids))
	if err != nil {
		return fmt.Errorf("failed to summarize scan results: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var s models.ScanSummary
		if err := rows.Scan(&id, &s.Critical, &s.High, &s.Medium, &s.Low, &s.Total, &s.Malware, &s.LicenseViolations, &s.OverallScore, &s.RiskLevel, &s.Incomplete); err != nil {
			return fmt.Errorf("failed to read scan summary: %w", err)
		}
		byID[id].ResultSummary = &s
	}
	return rows.Err()
}

func (r *ScanRepository) GetLatestResultByTenant(artifactID, tenantID uuid.UUID) (*models.SecurityScan, error) {
	query := `
		SELECT ss.scan_id, ss.artifact_id, ss.status, ss.scan_type, ss.priority,
			ss.vulnerability_scan, ss.malware_scan, ss.license_scan, ss.dependency_scan,
			ss.initiated_by, ss.started_at, ss.completed_at, ss.duration, ss.error_message,
			ss.created_at, ss.updated_at
		FROM security_scans ss
		JOIN artifacts a ON ss.artifact_id = a.artifact_id
		WHERE ss.artifact_id = $1 AND a.tenant_id = $2 AND ss.status = 'completed'
		ORDER BY ss.completed_at DESC
		LIMIT 1`

	scan := &models.SecurityScan{}
	err := r.db.QueryRow(query, artifactID, tenantID).Scan(
		&scan.ID,
		&scan.ArtifactID,
		&scan.Status,
		&scan.ScanType,
		&scan.Priority,
		&scan.VulnerabilityScan,
		&scan.MalwareScan,
		&scan.LicenseScan,
		&scan.DependencyScan,
		&scan.InitiatedBy,
		&scan.StartedAt,
		&scan.CompletedAt,
		&scan.Duration,
		&scan.ErrorMessage,
		&scan.CreatedAt,
		&scan.UpdatedAt,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("no completed scan found for this artifact")
		}
		return nil, fmt.Errorf("failed to get latest scan: %w", err)
	}

	// Load scan results
	scan.Results, _ = r.GetResultsByScanID(scan.ID)

	return scan, nil
}
