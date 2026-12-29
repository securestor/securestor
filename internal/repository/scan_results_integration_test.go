package repository

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

func TestSaveScanResultsIntegration(t *testing.T) {
	db := complianceTestDB(t)
	f := seedComplianceTenant(t, db)
	var artifact, scan uuid.UUID
	if err := db.QueryRow(`
		INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by)
		VALUES ($1, $2, 'scanned', '1.0.0', 'generic', 1, 'sha256:test', $3) RETURNING artifact_id`,
		f.tenant, f.repo, f.user).Scan(&artifact); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`
		INSERT INTO security_scans (tenant_id, artifact_id, status, scan_type, priority, started_at)
		VALUES ($1, $2, 'running', 'full', 'normal', now()) RETURNING scan_id`, f.tenant, artifact).Scan(&scan); err != nil {
		t.Fatal(err)
	}

	scans := NewScanRepository(db)
	results := func() *models.ScanResults {
		return &models.ScanResults{ScanID: scan, TenantID: f.tenant, OverallScore: 80, RiskLevel: "low", Summary: "fine",
			Recommendations: []string{"update"}, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	}
	saved := results()
	if err := scans.SaveResults(saved); err != nil {
		t.Fatal(err)
	}
	got, err := scans.GetResultsByScanID(scan)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != saved.ID || got.OverallScore != 80 || got.RiskLevel != "low" || got.Summary != "fine" || len(got.Recommendations) != 1 {
		t.Fatalf("saved results = %+v", got)
	}

	// The artifact is deleted while another scan of it runs
	if _, err := db.Exec(`DELETE FROM artifacts WHERE artifact_id = $1`, artifact); err != nil {
		t.Fatal(err)
	}
	if err := scans.SaveResults(results()); !errors.Is(err, ErrScanDeleted) {
		t.Fatalf("results of a deleted scan: got %v, want ErrScanDeleted", err)
	}
}
