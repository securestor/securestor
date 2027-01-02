package service

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/sbom"
	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/vulndb"
)

// VulnerabilityDatabase compares its findings with a scan's (vulndb.DB).
type VulnerabilityDatabase interface {
	Compare(ctx context.Context, tenantID, artifactID, scanID uuid.UUID, components []sbom.Component,
		scanners []vulndb.ScannerFindings, scannerData time.Time) (*vulndb.Comparison, error)
	BaseScores(ctx context.Context, ids []string) (map[string]float64, error)
}

// SetVulnerabilityDatabase compares every completed scan with db. The scan's
// own results stay as they are.
func (s *ScanService) SetVulnerabilityDatabase(db VulnerabilityDatabase) { s.vulnDB = db }

// AddScores fills in the CVSS scores that the scanners did not report. The scan
// is complete without them, so a failure is only logged. Nothing is saved.
func (s *ScanService) AddScores(ctx context.Context, scan *models.SecurityScan) {
	if s.vulnDB == nil || scan == nil || scan.Results == nil || scan.Results.VulnerabilityResults == nil {
		return
	}
	list := scan.Results.VulnerabilityResults.Vulnerabilities
	var ids []string
	for _, v := range list {
		if v.Score == 0 {
			for _, id := range []string{v.CVE, v.ID} {
				if id != "" {
					ids = append(ids, id)
				}
			}
		}
	}
	if len(ids) == 0 {
		return
	}
	known, err := s.vulnDB.BaseScores(ctx, ids)
	if err != nil {
		slog.WarnContext(ctx, "missing cvss scores could not be looked up", "component", "scan", "scan_id", scan.ID, "error", err)
		return
	}
	for i := range list {
		if v := &list[i]; v.Score == 0 {
			if v.Score = known[v.CVE]; v.Score == 0 {
				v.Score = known[v.ID]
			}
		}
	}
}

// compareInBackground runs after the scan is saved: a slow or failing
// comparison must not hold up or change it.
func (s *ScanService) compareInBackground(ctx context.Context, artifact *models.Artifact, scan *models.SecurityScan, doc *sbom.Document, results []*scanner.ScanResult) {
	if s.vulnDB == nil || doc == nil || scan.Status != "completed" {
		return
	}
	tenantID, artifactID, scanID := artifact.TenantID, artifact.ID, scan.ID
	ctx = database.WithTenantScope(context.WithoutCancel(ctx), tenantID)
	go func() {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		log := slog.With("component", "vulndb", "artifact_id", artifactID, "scan_id", scanID)
		defer func() {
			if r := recover(); r != nil {
				log.ErrorContext(ctx, "vulnerability database comparison panicked", "panic", r)
			}
		}()
		built, _ := scanner.GrypeDBBuilt()
		c, err := s.vulnDB.Compare(ctx, tenantID, artifactID, scanID, doc.Components, scannerFindings(results), built)
		if err != nil {
			log.WarnContext(ctx, "vulnerability database comparison failed", "error", err)
			return
		}
		if c == nil {
			return
		}
		log.InfoContext(ctx, "vulnerability database compared", "packages", c.Packages, "both", c.Both,
			"database_only", c.DatabaseOnly, "scanners_only", c.ScannersOnly)
		for _, d := range c.Differences {
			if d.Reason == vulndb.ReasonMalicious { // the download gate refuses the artifact
				log.WarnContext(ctx, "known malicious package in artifact", "package", d.Package, "version", d.Version, "advisories", d.IDs)
			}
		}
	}()
}

// scannerFindings lists what each scanner found in packages. A scanner that
// failed is left out: what it misses says nothing.
func scannerFindings(results []*scanner.ScanResult) []vulndb.ScannerFindings {
	var out []vulndb.ScannerFindings
	for _, r := range results {
		if _, failed := r.Metadata[scanner.ScanErrorMetadataKey]; failed {
			continue
		}
		f := vulndb.ScannerFindings{Scanner: r.ScannerName}
		for _, v := range r.Vulnerabilities {
			if v.Package != "" && v.Version != "" {
				f.Findings = append(f.Findings, vulndb.ScannerFinding{ID: v.ID, CVE: v.CVE, Package: v.Package, Version: v.Version})
			}
		}
		out = append(out, f)
	}
	return out
}
