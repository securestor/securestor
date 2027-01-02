package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanner"
)

// RecheckSBOM matches the artifact's stored SBOM, and the components its latest
// scan read in the package's manifest, against the vulnerability data
// built at built and returns how many findings are new or more severe. The files
// are not read. New findings are recorded as a scan that repeats everything the
// latest one found, so that the download gate, the reports and the policies see
// one complete result and the earlier scan stays as it was. It never removes a
// finding: only a full scan can tell that a vulnerability is gone.
func (s *ScanService) RecheckSBOM(ctx context.Context, artifactID uuid.UUID, built time.Time) (int, error) {
	artifact, err := s.artifactRepo.GetByID(artifactID)
	if err != nil {
		return 0, fmt.Errorf("load artifact: %w", err)
	}
	ctx = database.WithTenantScope(ctx, artifact.TenantID)
	n, err := s.recheckSBOM(ctx, artifact, built)
	if err != nil && !errors.Is(err, context.Canceled) {
		if ferr := s.scanRepo.SBOMCheckFailed(context.WithoutCancel(ctx), artifact.TenantID, artifact.ID, err.Error()); ferr != nil {
			err = errors.Join(err, ferr)
		}
	}
	return n, err
}

func (s *ScanService) recheckSBOM(ctx context.Context, artifact *models.Artifact, built time.Time) (int, error) {
	started := time.Now()
	base, documents, sha, err := s.sbomDocuments(ctx, artifact)
	if err != nil || base == nil {
		return 0, err
	}
	last, err := s.scanRepo.GetSBOMCheck(ctx, artifact.TenantID, artifact.ID)
	if err != nil {
		return 0, err
	}
	check := &repository.SBOMCheck{ScanID: base.ID, SBOMSHA256: sha, DataBuiltAt: built}
	if last != nil {
		check.Reported = last.Reported
	}
	// Scan workflows choose the scanners. Where Grype is not one of them, its
	// findings would come and go with every full scan.
	if base.Results == nil || !matchedWithGrype(base.Results.VulnerabilityResults) {
		return 0, s.scanRepo.SaveSBOMCheck(ctx, artifact.TenantID, artifact.ID, check)
	}

	// An SBOM says what is in a file, so it goes only where the file may go
	ctx, err = s.withZoneLimits(ctx, artifact)
	if err != nil {
		return 0, err
	}
	var found []scanner.Vulnerability
	for _, doc := range documents {
		more, err := s.matchSBOM(ctx, doc)
		if err != nil {
			return 0, fmt.Errorf("match the SBOM: %w", err)
		}
		found = append(found, more...)
	}
	items := s.convertScannerResults([]*scanner.ScanResult{{Vulnerabilities: found}}).Vulnerabilities
	merged, changed := addFindings(base.Results.VulnerabilityResults, items)
	now := time.Now()
	check.CheckedAt = &now
	if len(changed) == 0 {
		return 0, s.scanRepo.SaveSBOMCheck(ctx, artifact.TenantID, artifact.ID, check)
	}

	results := *base.Results
	results.ID, results.VulnerabilityResults = uuid.Nil, merged
	results.DependencyResults = addToDependencies(results.DependencyResults, changed)
	assessResults(&results)
	metadata := maps.Clone(base.Metadata)
	if metadata == nil {
		metadata = map[string]interface{}{}
	}
	delete(metadata, "trigger_workflow_id")
	delete(metadata, "trigger_run_id")
	metadata["trigger"] = "new_vulnerability_data"
	metadata["based_on_scan"] = base.ID.String()
	metadata["vulnerability_data_built_at"] = built.UTC().Format(time.RFC3339)
	metadata["new_findings"] = len(changed)
	scan := &models.SecurityScan{
		TenantID: artifact.TenantID, ArtifactID: artifact.ID, Status: "completed", ScanType: models.ScanKindSBOMRecheck, Priority: "low",
		VulnerabilityScan: base.VulnerabilityScan, MalwareScan: base.MalwareScan, LicenseScan: base.LicenseScan, DependencyScan: base.DependencyScan,
		StartedAt: started, Metadata: metadata,
	}
	if err := s.scanRepo.AddRecheck(ctx, base.ID, artifact.Checksum, scan, &results); errors.Is(err, repository.ErrScanOutdated) {
		return 0, nil // the newer scan makes another check due
	} else if err != nil {
		return 0, err
	}

	// A full scan can miss what this check finds, and this check then adds it
	// again: people hear about it once.
	told := map[string]bool{}
	for _, key := range check.Reported {
		told[key] = true
	}
	var tell []models.VulnerabilityItem
	for _, v := range changed {
		if key := reportKey(v); !told[key] {
			told[key] = true
			tell, check.Reported = append(tell, v), append(check.Reported, key)
		}
	}
	check.ScanID = scan.ID
	if err := s.scanRepo.SaveSBOMCheck(ctx, artifact.TenantID, artifact.ID, check); err != nil {
		return len(changed), err
	}
	s.tellNewFindings(artifact, merged, tell, true)
	if err := s.updateComplianceFromScan(artifact, &results); err != nil {
		slog.WarnContext(ctx, "compliance auto-update failed", "component", "scan", "artifact_id", artifact.ID, "error", err)
	}
	slog.InfoContext(ctx, "new vulnerabilities found in stored sbom", "component", "scan",
		"artifact_id", artifact.ID, "scan_id", scan.ID, "new_findings", len(changed))
	return len(changed), nil
}

// sbomDocuments returns the artifact's latest scan and what to match: its SBOM,
// with its checksum, and what the scan read in the package's own manifest, which
// is not in the SBOM. The scan is nil if there is nothing to match.
func (s *ScanService) sbomDocuments(ctx context.Context, artifact *models.Artifact) (base *models.SecurityScan, documents [][]byte, sha string, err error) {
	base, err = s.scanRepo.LatestCompleted(artifact.ID, true)
	if err != nil || base == nil || s.sbomStore == nil {
		return nil, nil, "", err // without a scan, it is gone meanwhile
	}
	summary, document, err := s.sbomStore.GetSBOMDocument(ctx, artifact.TenantID, artifact.ID)
	switch {
	case err == nil:
		documents, sha = append(documents, document), summary.SHA256
	case !errors.Is(err, embedded.ErrNotFound):
		return nil, nil, "", fmt.Errorf("load the SBOM: %w", err)
	}
	if declared, _ := base.Metadata[scanner.DeclaredSBOMKey].(string); declared != "" {
		documents = append(documents, []byte(declared))
	}
	if len(documents) == 0 {
		return nil, nil, "", nil
	}
	return base, documents, sha, nil
}

func matchedWithGrype(v *models.VulnerabilityResults) bool {
	return v != nil && slices.ContainsFunc(append(slices.Clone(v.Engines), v.FailedEngines...), scanner.MatchesWithGrype)
}

// addFindings returns v with the findings it did not have, and those that are
// more severe now. changed lists both.
func addFindings(v *models.VulnerabilityResults, found []models.VulnerabilityItem) (merged *models.VulnerabilityResults, changed []models.VulnerabilityItem) {
	out := *v
	out.Vulnerabilities = slices.Clone(v.Vulnerabilities)
	known := indexFindings(v.Vulnerabilities)
	added := map[string]bool{}
	for _, f := range found {
		if i, ok := known.find(f); ok {
			if old := &out.Vulnerabilities[i]; severityRank(f) > severityRank(*old) {
				mergeFinding(old, f)
				changed = append(changed, *old)
			}
			continue
		}
		if key := reportKey(f); !added[key] {
			added[key] = true
			out.Vulnerabilities = append(out.Vulnerabilities, f)
			changed = append(changed, f)
		}
	}
	countFindings(&out)
	return &out, changed
}

// addToDependencies counts new findings at the components they are in.
func addToDependencies(d *models.DependencyResults, changed []models.VulnerabilityItem) *models.DependencyResults {
	if d == nil {
		return nil
	}
	out := *d
	out.Dependencies = slices.Clone(d.Dependencies)
	out.SecurityAdvisories = slices.Clone(d.SecurityAdvisories)
	listed := map[string]bool{}
	for _, a := range out.SecurityAdvisories {
		listed[a.ID+"|"+a.Package] = true
	}
	for _, v := range changed {
		for i := range out.Dependencies {
			c := &out.Dependencies[i]
			if !strings.EqualFold(c.Name, v.Component) || c.CurrentVersion != v.Version {
				continue
			}
			severity := strings.ToLower(v.Severity)
			if riskRank(severity) > riskRank(c.MaxSeverity) {
				c.MaxSeverity, c.RiskScore = severity, severityScore(severity)
			}
			id := findingID(v)
			if listed[id+"|"+c.ID] {
				continue // known, only more severe now
			}
			listed[id+"|"+c.ID] = true
			if c.Vulnerabilities == 0 {
				out.VulnerableDependencies++
			}
			c.Vulnerabilities++
			if len(out.SecurityAdvisories) < maxSecurityAdvisories {
				out.SecurityAdvisories = append(out.SecurityAdvisories, models.SecurityAdvisory{
					ID: id, Title: v.Title, Description: v.Description, Severity: severity,
					Package: c.ID, VulnerableRange: c.CurrentVersion, References: v.References,
				})
			}
		}
	}
	return &out
}

// SBOMCheckTimes returns when the artifact's SBOM was last matched against
// vulnerability data, and when that data was built. ok is false if never.
func (s *ScanService) SBOMCheckTimes(ctx context.Context, tenantID, artifactID uuid.UUID) (checked, built time.Time, ok bool, err error) {
	c, err := s.scanRepo.GetSBOMCheck(ctx, tenantID, artifactID)
	if err != nil || c == nil || c.CheckedAt == nil {
		return time.Time{}, time.Time{}, false, err
	}
	return *c.CheckedAt, c.DataBuiltAt, true, nil
}
