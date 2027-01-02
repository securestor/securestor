package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/models"
)

// ErrScanOutdated means that the artifact was scanned or replaced meanwhile.
var ErrScanOutdated = errors.New("the artifact has a newer scan or other content")

// SBOMCheck says when an artifact's SBOM was last matched against vulnerability
// data without a scan (table sbom_checks).
type SBOMCheck struct {
	ScanID      uuid.UUID
	SBOMSHA256  string
	DataBuiltAt time.Time
	CheckedAt   *time.Time // nil: not checked, because the artifact's scans do not use Grype
	Reported    []string   // findings people were told about
}

const latestFinishedScan = `
	SELECT scan_id, status FROM security_scans
	WHERE artifact_id = $1 AND status IN ('completed', 'failed')
	ORDER BY COALESCE(completed_at, created_at) DESC LIMIT 1`

// LatestCompleted returns the artifact's latest completed scan with its
// results, or nil when there is none. With finished, nothing may have failed
// after it.
func (r *ScanRepository) LatestCompleted(artifactID uuid.UUID, finished bool) (*models.SecurityScan, error) {
	var id uuid.UUID
	var status string
	query := latestFinishedScan
	if !finished {
		query = `SELECT scan_id, status FROM security_scans WHERE artifact_id = $1 AND status = 'completed'
			ORDER BY COALESCE(completed_at, created_at) DESC LIMIT 1`
	}
	err := r.db.QueryRow(query, artifactID).Scan(&id, &status)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && status != "completed") {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("find the latest scan: %w", err)
	}
	return r.GetByUUID(id)
}

// AddRecheck stores scan, made from the results of the scan base, as the
// artifact's latest one. It returns ErrScanOutdated when base is no longer the
// latest scan, another one runs, or the content is no longer checksum's.
func (r *ScanRepository) AddRecheck(ctx context.Context, base uuid.UUID, checksum string, scan *models.SecurityScan, results *models.ScanResults) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// An upload that replaces the content changes this row before it retires the
	// scans, so it either is seen here or retires the new scan too.
	var current string
	err = tx.QueryRowContext(ctx, `SELECT checksum FROM artifacts WHERE artifact_id = $1 AND tenant_id = $2 FOR SHARE`,
		scan.ArtifactID, scan.TenantID).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && current != checksum) {
		return ErrScanOutdated
	}
	if err != nil {
		return fmt.Errorf("lock the artifact: %w", err)
	}
	var latest uuid.UUID
	var status string
	var active bool
	if err := tx.QueryRowContext(ctx, latestFinishedScan, scan.ArtifactID).Scan(&latest, &status); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("find the latest scan: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM security_scans
		WHERE artifact_id = $1 AND status IN ('initiated', 'pending', 'running'))`, scan.ArtifactID).Scan(&active); err != nil {
		return fmt.Errorf("find running scans: %w", err)
	}
	if latest != base || status != "completed" || active {
		return ErrScanOutdated
	}

	metadata, err := json.Marshal(scan.Metadata)
	if err != nil {
		return err
	}
	now := time.Now()
	duration := int64(now.Sub(scan.StartedAt).Seconds())
	scan.CompletedAt, scan.Duration = &now, &duration
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO security_scans (tenant_id, artifact_id, status, scan_type, priority,
			vulnerability_scan, malware_scan, license_scan, dependency_scan,
			started_at, completed_at, duration, metadata, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $11, $11)
		RETURNING scan_id`, scan.TenantID, scan.ArtifactID, scan.Status, scan.ScanType, scan.Priority,
		scan.VulnerabilityScan, scan.MalwareScan, scan.LicenseScan, scan.DependencyScan,
		scan.StartedAt, now, duration, metadata).Scan(&scan.ID); err != nil {
		return fmt.Errorf("record the re-check: %w", err)
	}
	results.ScanID, results.TenantID, results.CreatedAt, results.UpdatedAt = scan.ID, scan.TenantID, now, now
	if err := saveResults(tx, results); err != nil {
		return fmt.Errorf("record the re-check's results: %w", err)
	}
	return tx.Commit()
}

// GetSBOMCheck returns the last check of the artifact's SBOM, or nil.
func (r *ScanRepository) GetSBOMCheck(ctx context.Context, tenantID, artifactID uuid.UUID) (*SBOMCheck, error) {
	c := &SBOMCheck{}
	var scanID uuid.NullUUID
	var built, checked sql.NullTime
	err := r.db.QueryRowContext(ctx, `SELECT scan_id, sbom_sha256, data_built_at, checked_at, reported
		FROM sbom_checks WHERE tenant_id = $1 AND artifact_id = $2`, tenantID, artifactID).
		Scan(&scanID, &c.SBOMSHA256, &built, &checked, pq.Array(&c.Reported))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the SBOM check: %w", err)
	}
	c.ScanID, c.DataBuiltAt = scanID.UUID, built.Time
	if checked.Valid {
		c.CheckedAt = &checked.Time
	}
	return c, nil
}

// SaveSBOMCheck records a check that worked.
func (r *ScanRepository) SaveSBOMCheck(ctx context.Context, tenantID, artifactID uuid.UUID, c *SBOMCheck) error {
	reported := c.Reported
	if reported == nil {
		reported = []string{}
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO sbom_checks (artifact_id, tenant_id, scan_id, sbom_sha256, data_built_at, checked_at, reported)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (artifact_id) DO UPDATE SET
			scan_id = EXCLUDED.scan_id, sbom_sha256 = EXCLUDED.sbom_sha256, data_built_at = EXCLUDED.data_built_at,
			checked_at = EXCLUDED.checked_at, reported = EXCLUDED.reported, failed_at = NULL, error = NULL`,
		artifactID, tenantID, c.ScanID, c.SBOMSHA256, c.DataBuiltAt, c.CheckedAt, pq.Array(reported))
	if err != nil {
		return fmt.Errorf("record the SBOM check: %w", err)
	}
	return nil
}

// SBOMCheckFailed records why a check did not work. The last good one is kept.
func (r *ScanRepository) SBOMCheckFailed(ctx context.Context, tenantID, artifactID uuid.UUID, reason string) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO sbom_checks (artifact_id, tenant_id, failed_at, error) VALUES ($1, $2, now(), left($3, 2000))
		ON CONFLICT (artifact_id) DO UPDATE SET failed_at = EXCLUDED.failed_at, error = EXCLUDED.error`,
		artifactID, tenantID, reason)
	return err
}

// ArtifactOwners returns the artifacts with their tenant and repository only,
// which takes one query however many there are. Missing ones are left out.
func (r *ArtifactRepository) ArtifactOwners(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]*models.Artifact, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT artifact_id, tenant_id, repository_id FROM artifacts WHERE artifact_id = ANY($1)`, pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("find the artifacts' tenants: %w", err)
	}
	defer rows.Close()
	out := make(map[uuid.UUID]*models.Artifact, len(ids))
	for rows.Next() {
		a := &models.Artifact{}
		if err := rows.Scan(&a.ID, &a.TenantID, &a.RepositoryID); err != nil {
			return nil, fmt.Errorf("find the artifacts' tenants: %w", err)
		}
		out[a.ID] = a
	}
	return out, rows.Err()
}
