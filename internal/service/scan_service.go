package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securestor/securestor/internal/depversions"

	"github.com/google/uuid"
	"github.com/jung-kurt/gofpdf"
	"github.com/securestor/securestor/internal/alerts"
	"github.com/securestor/securestor/internal/artifactdata"
	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/licenses"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/notify"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/sbom"
	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/scanworkflow"
	"github.com/securestor/securestor/internal/storage"
)

type ScanService struct {
	vulnerabilityRepo *repository.VulnerabilityRepository
	complianceRepo    *repository.ComplianceRepository
	scanRepo          *repository.ScanRepository
	artifactRepo      *repository.ArtifactRepository
	blobStorage       *storage.BlobStorage
	scannerManager    *scanner.ScannerManager
	sbomGenerator     *scanner.SBOMGenerator
	tempDir           string
	scanProgress      map[int64]bool
	progressMutex     sync.RWMutex

	// Enterprise encryption services for secure scanning
	encryptionService *encrypt.EncryptionService
	tmkService        *encrypt.TMKService
	auditLogService   *AuditLogService

	// alerts, if set, is notified when a scan finds vulnerabilities at or above ALERT_MIN_SEVERITY.
	alerts *alerts.Notifier
	notify *notify.Service

	// scanSource, if set, may supply the bytes to scan (see ScanSourceProvider).
	scanSource ScanSourceProvider

	// workflows, if set, picks the tenant's scan workflow for each scan;
	// without it every scan runs the built-in workflow for its type.
	workflows *scanworkflow.Resolver
	// artifactFileHook, if set, receives the decrypted artifact file before scanning
	// (used for signature verification and SBOM handling of embedded artifacts).
	artifactFileHook ArtifactFileHook

	// sbomGen produces a CycloneDX SBOM from the plaintext of every scanned artifact, and
	// sbomStore keeps it tenant-scoped with the artifact (see SetGeneratedSBOMStore).
	sbomGen   *sbom.Generator
	sbomStore GeneratedSBOMStore

	// malwareEngine runs ClamAV over every scanned artifact (nil: never run).
	malwareEngine *scanner.MalwareEngine
	// versionChecker finds each dependency's latest release (nil: never).
	versionChecker *depversions.Checker
	// licenseDenylist is the license policy (LICENSE_DENYLIST).
	licenseDenylist licenses.Denylist

	// vulnDB, if set, is compared with each scan's findings (scan_vulndb.go).
	vulnDB VulnerabilityDatabase

	// queue, if set, runs scans on the bounded, durable worker pool (scan_queue.go).
	queue *ScanQueue
}

// GeneratedSBOMStore persists SBOMs generated during scans. embedded.Service implements it:
// documents land in artifact_sboms (source "generated") and are served by the existing
// /api/v1/embedded/artifacts/:id/sbom routes. It must never replace a customer-supplied SBOM
// and returns the artifact's current SBOM after the call.
type GeneratedSBOMStore interface {
	StoreGeneratedSBOM(ctx context.Context, tenantID, artifactID uuid.UUID, data []byte, generator string) (*embedded.SBOMSummary, error)
}

// SetGeneratedSBOMStore enables storing SBOMs generated during scans.
func (s *ScanService) SetGeneratedSBOMStore(store GeneratedSBOMStore) {
	s.sbomStore = store
}

// ArtifactFileHook is called with the plaintext artifact file before the scanners run. The
// returned map is merged into the metadata handed to the scanners for this scan only (it is
// never saved on the artifact), and cleanup, if not nil, runs once the scan has finished.
type ArtifactFileHook func(ctx context.Context, artifact *models.Artifact, path string) (scanMetadata map[string]interface{}, cleanup func())

// SetArtifactFileHook registers a callback invoked with the plaintext artifact file before scanners run.
// ScanSourceProvider can supply the content to scan for an artifact instead of
// the stored blob (for example an OCI image archive assembled from a pushed
// manifest) by streaming it into w. ok=false means "not handled", in which
// case nothing may have been written: the stored artifact data is scanned.
type ScanSourceProvider func(ctx context.Context, artifact *models.Artifact, w io.Writer) (ok bool, err error)

// SetScanSourceProvider registers a ScanSourceProvider.
func (s *ScanService) SetScanSourceProvider(p ScanSourceProvider) {
	s.scanSource = p
}

// SetNotifications enables in-app notifications for scans that find critical
// or high vulnerabilities.
func (s *ScanService) SetNotifications(n *notify.Service) { s.notify = n }

// SetAlerts enables external alerts (Slack, webhook, e-mail) for scans that
// find vulnerabilities.
func (s *ScanService) SetAlerts(n *alerts.Notifier) {
	s.alerts = n
}

func (s *ScanService) SetArtifactFileHook(hook ArtifactFileHook) {
	s.artifactFileHook = hook
}

func NewScanService(
	vulnerabilityRepo *repository.VulnerabilityRepository,
	complianceRepo *repository.ComplianceRepository,
	scanRepo *repository.ScanRepository,
	artifactRepo *repository.ArtifactRepository,
	blobStorage *storage.BlobStorage,
	scannerManager *scanner.ScannerManager,
	tempDir string) *ScanService {

	return &ScanService{
		vulnerabilityRepo: vulnerabilityRepo,
		complianceRepo:    complianceRepo,
		scanRepo:          scanRepo,
		artifactRepo:      artifactRepo,
		blobStorage:       blobStorage,
		scannerManager:    scannerManager,
		sbomGenerator:     scanner.NewSBOMGenerator(tempDir),
		sbomGen:           newSBOMGenerator(tempDir),
		malwareEngine:     scanner.NewMalwareEngineFromEnv(),
		versionChecker:    depversions.NewChecker(depversions.ConfigFromEnv()),
		licenseDenylist:   licenses.DenylistFromEnv(),
		tempDir:           tempDir,
		scanProgress:      make(map[int64]bool),
		// Encryption services will be set via SetEncryptionServices
		encryptionService: nil,
		tmkService:        nil,
		auditLogService:   nil,
	}
}

// SetEncryptionServices sets the encryption services for secure scanning of encrypted artifacts
func (s *ScanService) SetEncryptionServices(
	encryptionService *encrypt.EncryptionService,
	tmkService *encrypt.TMKService,
	auditLogService *AuditLogService,
) {
	s.encryptionService = encryptionService
	s.tmkService = tmkService
	s.auditLogService = auditLogService
	slog.Info("encryption services configured for secure artifact scanning", "component", "scan")
}

// ScanArtifact performs vulnerability scanning on an artifact. Whatever goes
// wrong (content unreadable, temp space, scanners) the scan ends as 'failed'
// with the reason, never stuck as running and never as a clean result.
func (s *ScanService) ScanArtifact(ctx context.Context, artifact *models.Artifact, scan *models.SecurityScan) error {
	err := scanner.WaitReady(ctx)
	if err == nil {
		var release func()
		if release, err = acquireScanSlot(ctx); err == nil {
			defer release()
			err = s.scanArtifact(ctx, artifact, scan)
		}
	}
	if err != nil {
		if ferr := s.failScan(scan, err.Error()); ferr != nil {
			slog.ErrorContext(ctx, "recording scan failure failed", "component", "scan", "artifact_id", artifact.ID, "scan_id", scan.ID, "error", ferr)
		}
	}
	return err
}

func (s *ScanService) scanArtifact(ctx context.Context, artifact *models.Artifact, scan *models.SecurityScan) error {
	slog.DebugContext(ctx, "artifact scan started", "component", "scan", "artifact_id", artifact.ID, "artifact_type", artifact.Type)
	// Create temp directory for scan
	if err := os.MkdirAll(s.tempDir, 0755); err != nil {
		return fmt.Errorf("failed to create temp directory: %w", err)
	}

	// Stream the plaintext into an ephemeral file for the scanners (0600, wiped afterwards)
	tempFile := filepath.Join(s.tempDir, fmt.Sprintf("artifact-%s-%s", artifact.ID, scan.ID))
	out, err := os.OpenFile(tempFile, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	defer wipeAndRemove(tempFile)
	written, err := s.writeScanContent(ctx, artifact, scan, out)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	slog.DebugContext(ctx, "artifact prepared for scanning", "component", "scan", "artifact_id", artifact.ID, "bytes", written)

	// Scanners unpack archives: refuse decompression bombs whatever path the
	// artifact came in by (upload, registry push, import, proxy cache)
	if ArchiveCheck != nil {
		if err := ArchiveCheck(tempFile); err != nil {
			return fmt.Errorf("archive rejected before scanning: %w", err)
		}
	}

	var hookMetadata map[string]interface{}
	if s.artifactFileHook != nil {
		var cleanup func()
		hookMetadata, cleanup = s.artifactFileHook(ctx, artifact, tempFile)
		if cleanup != nil {
			defer cleanup()
		}
	}

	// For Maven artifacts, also copy the POM file for dependency scanning
	var pomFile string
	var sbomFile string
	if artifact.Type == "maven" {
		// Check if this is a filesystem-stored Maven artifact with file_path
		if filePath, ok := artifact.Metadata["file_path"].(string); ok {
			// Derive POM path from JAR path
			pomPath := strings.TrimSuffix(filePath, ".jar") + ".pom"
			if _, err := os.Stat(pomPath); err == nil {
				// POM file exists, copy it to temp directory
				pomFile = filepath.Join(s.tempDir, fmt.Sprintf("artifact-%s-%s.pom", artifact.ID, scan.ID))
				pomData, err := os.ReadFile(pomPath)
				if err == nil {
					if err := os.WriteFile(pomFile, pomData, 0644); err == nil {
						defer os.Remove(pomFile)
						slog.DebugContext(ctx, "maven pom copied for scanning", "component", "scan", "artifact_id", artifact.ID)

						// Generate SBOM for Maven artifact using cdxgen
						slog.DebugContext(ctx, "maven sbom generation started", "component", "scan", "artifact_id", artifact.ID)
						sbomPath, err := s.sbomGenerator.GenerateMavenSBOM(ctx, pomFile, artifact.ID, scan.ID)
						if err != nil {
							slog.WarnContext(ctx, "maven sbom generation failed", "component", "scan", "artifact_id", artifact.ID, "error", err)
						} else {
							sbomFile = sbomPath
							defer os.Remove(sbomPath)
							slog.DebugContext(ctx, "maven sbom generated", "component", "scan", "artifact_id", artifact.ID)

							// Extract SBOM metadata
							sbomMetadata, err := s.sbomGenerator.GetSBOMMetadata(sbomPath)
							if err != nil {
								slog.WarnContext(ctx, "sbom metadata extraction failed", "component", "scan", "artifact_id", artifact.ID, "error", err)
							} else {
								// Add SBOM info to artifact metadata
								if artifact.Metadata == nil {
									artifact.Metadata = make(map[string]interface{})
								}
								artifact.Metadata["sbom_components"] = sbomMetadata["component_count"]
								artifact.Metadata["sbom_generated_at"] = time.Now().Format(time.RFC3339)
								slog.DebugContext(ctx, "sbom component count", "component", "scan", "artifact_id", artifact.ID, "component_count", sbomMetadata["component_count"])
							}
						}
					}
				}
			}
		}
	}

	// Generate and store the artifact's SBOM alongside the scanners. It reads the same
	// plaintext file, so the deferred wait (registered after wipeAndRemove, hence run before
	// it) keeps the file until generation has finished. SBOM problems never fail the scan.
	sbomJob := s.startSBOMGeneration(ctx, artifact, tempFile, sbomFile)
	defer sbomJob.wait()

	// ClamAV reads the same plaintext file, alongside the vulnerability engines.
	// Like the SBOM job its wait is deferred before the file is removed.
	wanted := scanTypesOf(scan)
	scan.VulnerabilityScan = true
	malware := s.startMalwareScan(ctx, wanted.malware, tempFile)
	defer malware.wait()

	// Update scan status to running
	scan.Status = "running"
	if err := s.scanRepo.Update(scan); err != nil {
		return fmt.Errorf("failed to update scan status: %w", err)
	}

	// Initialize scan results
	results := &models.ScanResults{
		ScanID:    scan.ID,
		TenantID:  scan.TenantID,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}

	// Perform real vulnerability scanning using scanner manager
	slog.InfoContext(ctx, "vulnerability scan started", "component", "scan", "artifact_id", artifact.ID, "scan_id", scan.ID)

	// For Maven artifacts with SBOM, use the SBOM file for scanning
	// Otherwise, scan the POM file for dependencies, or the artifact file
	scanFile := tempFile
	if artifact.Type == "maven" {
		if sbomFile != "" {
			// Use SBOM file for comprehensive dependency scanning
			scanFile = sbomFile
			slog.DebugContext(ctx, "scanning maven artifact using generated sbom", "component", "scan", "artifact_id", artifact.ID)
		} else if pomFile != "" {
			// Fall back to POM file if SBOM generation failed
			scanFile = pomFile
			slog.DebugContext(ctx, "scanning maven pom for dependencies", "component", "scan", "artifact_id", artifact.ID)
		}
	}

	// Use real scanners to scan the artifact
	scanMetadata := artifact.Metadata
	if len(hookMetadata) > 0 {
		scanMetadata = make(map[string]interface{}, len(artifact.Metadata)+len(hookMetadata))
		for k, v := range artifact.Metadata {
			scanMetadata[k] = v
		}
		for k, v := range hookMetadata {
			scanMetadata[k] = v
		}
	}
	if scan.Metadata == nil {
		scan.Metadata = make(map[string]interface{})
	}
	scanResults, err := s.runWorkflow(ctx, artifact, scan, scanFile, written, scanMetadata)
	scan.Metadata[sbom.MetaGeneration] = sbomJob.wait()
	if err != nil {
		// No scanner produced a result. Record the scan as failed, never as a
		// clean result: the download gate blocks artifacts whose latest scan
		// failed (DOWNLOAD_GATE_BLOCK_FAILED), and the UI shows the error.
		slog.ErrorContext(ctx, "no scanner could scan artifact", "component", "scan", "artifact_id", artifact.ID, "scan_id", scan.ID, "error", err)
		return s.failScan(scan, fmt.Sprintf("Scanner failed: %v", err))
	} else {
		// Convert scanner results to our model format
		vulnResults := s.convertScannerResults(scanResults)
		vulnerabilityCoverage(vulnResults, scanResults)
		results.VulnerabilityResults = vulnResults
		if failures := scannerFailures(scanResults); len(failures) > 0 {
			slog.WarnContext(ctx, "scan had scanner failures", "component", "scan", "artifact_id", artifact.ID, "scan_id", scan.ID, "failures", failures)
		}
		slog.InfoContext(ctx, "vulnerability scan completed", "component", "scan", "artifact_id", artifact.ID, "scan_id", scan.ID, "vulnerabilities", vulnResults.TotalFound)
	}

	results.MalwareResults = malware.wait()
	doc, noDoc := sbomJob.document()
	results.LicenseResults = buildLicenseResults(wanted.license, doc, noDoc, s.licenseDenylist)
	results.DependencyResults = buildDependencyResults(wanted.dependency, doc, noDoc, results.VulnerabilityResults)
	annotateOutdated(ctx, s.versionChecker, results.DependencyResults)
	assessResults(results)
	slog.InfoContext(ctx, "scan types completed", "component", "scan", "artifact_id", artifact.ID, "scan_id", scan.ID,
		"malware", results.MalwareResults.Status, "malware_threats", results.MalwareResults.ThreatsFound,
		"license", results.LicenseResults.Status, "license_violations", len(results.LicenseResults.PolicyViolations),
		"dependency", results.DependencyResults.Status, "dependencies", results.DependencyResults.TotalDependencies)

	// Save scan results
	if err := s.scanRepo.SaveResults(results); err != nil {
		return fmt.Errorf("failed to save scan results: %w", err)
	}

	if v := results.VulnerabilityResults; v != nil && v.Critical+v.High > 0 {
		severity := notify.SeverityHigh
		if v.Critical > 0 {
			severity = notify.SeverityCritical
		}
		// Keyed on the counts, so a re-scan with the same findings stays quiet
		// and one that finds more (or fewer) tells people again.
		s.notify.Publish(notify.Event{
			TenantID: artifact.TenantID, Category: notify.CategoryVulnerabilities, Severity: severity,
			Title:        fmt.Sprintf("%s %s: %d critical, %d high vulnerabilities", artifact.Name, artifact.Version, v.Critical, v.High),
			Message:      fmt.Sprintf("The latest scan found %d critical, %d high, %d medium and %d low findings.", v.Critical, v.High, v.Medium, v.Low),
			Link:         "artifact:" + artifact.ID.String(),
			ResourceType: "artifact", ResourceID: artifact.ID.String(),
			DedupeKey: fmt.Sprintf("vulns:%s:%d:%d", artifact.ID, v.Critical, v.High),
		})
	}
	if m := results.MalwareResults; m != nil && m.ThreatsFound > 0 {
		s.notify.Publish(notify.Event{
			TenantID: artifact.TenantID, Category: notify.CategoryVulnerabilities, Severity: notify.SeverityCritical,
			Title:        fmt.Sprintf("Malware detected in %s %s", artifact.Name, artifact.Version),
			Message:      fmt.Sprintf("ClamAV flagged %d file(s), first: %s. Downloads of this artifact are blocked.", m.InfectedFiles, m.Threats[0].Name),
			Link:         "artifact:" + artifact.ID.String(),
			ResourceType: "artifact", ResourceID: artifact.ID.String(),
			DedupeKey: fmt.Sprintf("malware:%s:%d", artifact.ID, m.ThreatsFound),
		})
	}
	if v := results.VulnerabilityResults; v != nil && s.alerts.ShouldAlert(v.Critical, v.High) {
		s.alerts.SendAsync(alerts.Event{
			Type:         alerts.EventVulnerabilitiesFound,
			TenantID:     artifact.TenantID.String(),
			ArtifactID:   artifact.ID.String(),
			ArtifactName: artifact.Name,
			Version:      artifact.Version,
			ArtifactType: artifact.Type,
			Critical:     v.Critical,
			High:         v.High,
			Medium:       v.Medium,
			Low:          v.Low,
		})
	}

	// Update scan record
	now := time.Now()
	scan.CompletedAt = &now
	duration := int64(now.Sub(scan.StartedAt).Seconds())
	scan.Duration = &duration
	scan.Status = "completed"
	if current, err := s.scanRepo.GetByUUID(scan.ID); err == nil && (current.Status == "superseded" || current.Status == "cancelled") {
		// The content was replaced or the scan cancelled while it ran: keep
		// that status so these results are never used for the new content.
		scan.Status = current.Status
	}
	scan.Results = results

	if err := s.scanRepo.Update(scan); err != nil {
		return fmt.Errorf("failed to update scan record: %w", err)
	}

	s.compareInBackground(ctx, artifact, scan, doc, scanResults)

	// Auto-calculate and update compliance from the scan's results
	if err := s.updateComplianceFromScan(artifact, results); err != nil {
		slog.WarnContext(ctx, "compliance auto-update failed", "component", "scan", "artifact_id", artifact.ID.String(), "error", err)
		// Don't fail the scan if compliance update fails
	}

	slog.InfoContext(ctx, "security scan completed", "component", "scan", "artifact_id", artifact.ID.String(), "scan_id", scan.ID)
	return nil
}

// failScan marks a scan as failed with a reason. It returns nil: the failure
// is the scan's outcome, recorded for the gate and the UI.
func (s *ScanService) failScan(scan *models.SecurityScan, reason string) error {
	now := time.Now()
	scan.CompletedAt = &now
	duration := int64(now.Sub(scan.StartedAt).Seconds())
	scan.Duration = &duration
	scan.Status = "failed"
	scan.ErrorMessage = &reason
	if current, err := s.scanRepo.GetByUUID(scan.ID); err == nil && (current.Status == "superseded" || current.Status == "cancelled") {
		scan.Status = current.Status
	}
	if err := s.scanRepo.Update(scan); err != nil {
		return fmt.Errorf("failed to record failed scan: %w", err)
	}
	return nil
}

// updateComplianceFromScan records the artifact's compliance after a scan, as
// a new entry (earlier ones are its history).
func (s *ScanService) updateComplianceFromScan(artifact *models.Artifact, results *models.ScanResults) error {
	status, score, detail, ok := ComplianceFromScan(results.VulnerabilityResults, results.MalwareResults)
	if !ok {
		return nil
	}
	audit, err := s.complianceRepo.GetByArtifactID(artifact.ID)
	if err != nil || audit == nil {
		audit = &models.ComplianceAudit{ArtifactID: artifact.ID}
	}
	audit.TenantID = artifact.TenantID
	audit.Status, audit.Score, audit.SecurityScan = status, score, detail
	audit.Auditor, audit.AuditedAt = "Auto-Scan", time.Now()
	return s.complianceRepo.Create(audit)
}

// CreateScan creates a new scan record
func (s *ScanService) CreateScan(scan *models.SecurityScan) error {
	return s.scanRepo.Create(scan)
}

// GetScanByUUID retrieves a scan by its UUID
func (s *ScanService) GetScanByUUID(scanID uuid.UUID) (*models.SecurityScan, error) {
	return s.scanRepo.GetByUUID(scanID)
}

// GetActiveScan retrieves active scan for an artifact
//
// A scan left initiated or running with no queue job (the server stopped
// between recording the scan and queueing it, or the job was lost) would
// otherwise block new scans of the artifact for ever: once it is older than
// orphanScanGrace it is marked failed and not returned.
func (s *ScanService) GetActiveScan(artifactID uuid.UUID) (*models.SecurityScan, error) {
	scan, err := s.scanRepo.GetActiveScan(artifactID)
	if err != nil || scan == nil || s.queue == nil {
		return scan, err
	}
	last := scan.UpdatedAt
	if scan.StartedAt.After(last) {
		last = scan.StartedAt
	}
	if time.Since(last) < orphanScanGrace {
		return scan, nil
	}
	queued, qerr := s.queue.HasJob(context.Background(), scan.ID)
	if qerr != nil || queued {
		return scan, nil // when unsure, keep treating it as active
	}
	slog.Warn("releasing a scan no worker holds", "component", "scan", "scan_id", scan.ID, "artifact_id", artifactID, "status", scan.Status, "last_update", last)
	if ferr := s.failScan(scan, "abandoned: no scan worker held this scan (the server restarted or the job was lost); start a new scan"); ferr != nil {
		return scan, nil
	}
	return nil, nil
}

// orphanScanGrace is how long a scan may be active without a queue job before
// it counts as abandoned: well past the moment between recording a scan and
// queueing it.
const orphanScanGrace = 2 * scanLease

// GetScanHistory retrieves scan history for an artifact
func (s *ScanService) GetScanHistory(artifactID uuid.UUID, limit, offset int) ([]*models.SecurityScan, int, error) {
	return s.scanRepo.GetHistory(artifactID, limit, offset)
}

// CancelScanByUUID cancels an active scan by its UUID
func (s *ScanService) CancelScanByUUID(scanID uuid.UUID) error {
	scan, err := s.scanRepo.GetByUUID(scanID)
	if err != nil {
		return err
	}

	if scan.Status != "running" && scan.Status != "initiated" {
		return errors.New("scan cannot be cancelled")
	}

	scan.Status = "cancelled"
	now := time.Now()
	scan.CompletedAt = &now

	if scan.StartedAt.Before(now) {
		duration := int64(now.Sub(scan.StartedAt).Seconds())
		scan.Duration = &duration
	}

	return s.scanRepo.Update(scan)
}

// GetAvailableScanners reports, for each scan type, which engines are really
// installed on this server and whether the scan type can run.
func (s *ScanService) GetAvailableScanners() []*models.ScannerInfo {
	now := time.Now()
	var vulnEngines []string
	if s.scannerManager != nil {
		vulnEngines = s.scannerManager.RegisteredScanners()
	}
	vuln := &models.ScannerInfo{
		ID: "vulnerability", Name: "Vulnerability Scan", Type: "vulnerability", Enabled: len(vulnEngines) > 0,
		Status: "healthy", LastUpdate: now, Capabilities: []string{"cve-detection", "secrets", "binary-hardening"},
		Config: map[string]interface{}{"engines": vulnEngines},
	}
	if len(vulnEngines) == 0 {
		vuln.Status = "unhealthy"
		vuln.Config["message"] = "no vulnerability engine (grype, trivy, osv-scanner, dep-scan...) is installed"
	}

	malware := &models.ScannerInfo{
		ID: "malware", Name: "Malware Scan", Type: "malware", LastUpdate: now,
		Capabilities: []string{"virus-detection", "trojan-detection", "archive-scanning"},
		Config:       map[string]interface{}{"engines": []string{"ClamAV"}},
	}
	switch e := s.malwareEngine; {
	case e == nil || !e.Available():
		malware.Status = "unhealthy"
		malware.Config["message"] = "ClamAV is not installed"
	default:
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		ver, sigVer, sigDate := e.Version(ctx)
		cancel()
		malware.Enabled, malware.Version = true, ver
		malware.Config["mode"] = e.Name()
		if sigVer == "" {
			malware.Status = "unhealthy"
			malware.Config["message"] = "no virus signature database is installed (run freshclam)"
		} else {
			malware.Status = "healthy"
			malware.Config["signature_version"] = sigVer
			malware.Config["signature_date"] = sigDate
		}
	}

	sbomErr := s.sbomGen.Ready()
	sbomInfo := func(id, name string, caps []string) *models.ScannerInfo {
		info := &models.ScannerInfo{
			ID: id, Name: name, Type: id, Enabled: sbomErr == nil, Status: "healthy", LastUpdate: now,
			Capabilities: caps, Config: map[string]interface{}{"engines": []string{"SBOM (syft / cdxgen)"}},
		}
		if sbomErr != nil {
			info.Status = "unhealthy"
			info.Config["message"] = sbomErr.Error()
		}
		return info
	}
	license := sbomInfo("license", "License Scan", []string{"spdx-classification", "copyleft-detection", "license-policy"})
	license.Config["denied_licenses"] = s.licenseDenylist.IDs()
	dependency := sbomInfo("dependency", "Dependency Scan", []string{"component-inventory", "vulnerable-dependencies", "ecosystems"})

	return []*models.ScannerInfo{vuln, malware, license, dependency}
}

// CheckScannerHealth reports the health of each scan type.
func (s *ScanService) CheckScannerHealth() []*models.ScannerHealth {
	var out []*models.ScannerHealth
	for _, info := range s.GetAvailableScanners() {
		start := time.Now()
		h := &models.ScannerHealth{ScannerID: info.ID, Name: info.Name, Status: info.Status, LastCheck: start}
		if msg, ok := info.Config["message"].(string); ok {
			h.ErrorMessage = msg
		}
		h.ResponseTime = time.Since(start).Milliseconds()
		out = append(out, h)
	}
	return out
}

// scannerFailures lists scanners that failed to run, formatted as "name: error"
func scannerFailures(scanResults []*scanner.ScanResult) []string {
	var failures []string
	for _, result := range scanResults {
		if msg, ok := result.Metadata[scanner.ScanErrorMetadataKey].(string); ok {
			failures = append(failures, fmt.Sprintf("%s: %s", result.ScannerName, msg))
		}
	}
	return failures
}

// convertScannerResults converts scanner results to our model format
func (s *ScanService) convertScannerResults(scanResults []*scanner.ScanResult) *models.VulnerabilityResults {
	slog.Debug("converting scanner results", "component", "scan", "scanner_count", len(scanResults))

	vulnResults := &models.VulnerabilityResults{
		Vulnerabilities: []models.VulnerabilityItem{},
	}

	// Aggregate vulnerabilities from all scanners. Engines overlap (Syft/Grype and the SBOM
	// scanner both match packages), so a finding another scanner already reported is merged
	// into the first; repeats within one scanner are separate findings. Scanners name the
	// same finding differently (its CVE or an advisory ID), so either one matches.
	type findingKey struct{ id, component, version string }
	reported := map[findingKey]int{}
	for _, result := range scanResults {
		earlier := len(vulnResults.Vulnerabilities)
		slog.Debug("scanner result", "component", "scan", "scanner", result.ScannerName, "vulnerabilities", len(result.Vulnerabilities))
		for _, vuln := range result.Vulnerabilities {
			vulnItem := models.VulnerabilityItem{
				ID:           vuln.ID,
				CVE:          vuln.CVE, // Populate CVE field from scanner result
				Title:        vuln.Title,
				Description:  vuln.Description,
				Severity:     vuln.Severity,
				Score:        vuln.CVSS,
				Component:    vuln.Package,
				Version:      vuln.Version,
				FixedVersion: vuln.FixedIn,
				References:   vuln.References,
				Status:       "open",
			}
			at, merged := len(vulnResults.Vulnerabilities), false
			for _, id := range []string{vuln.ID, vuln.CVE} {
				if i, seen := reported[findingKey{id, vuln.Package, vuln.Version}]; seen && i < earlier && id != "" {
					at, merged = i, true
					break
				}
			}
			if merged {
				mergeFinding(&vulnResults.Vulnerabilities[at], vulnItem)
			} else {
				vulnResults.Vulnerabilities = append(vulnResults.Vulnerabilities, vulnItem)
			}
			for _, id := range []string{vuln.ID, vuln.CVE} {
				key := findingKey{id, vuln.Package, vuln.Version}
				if _, seen := reported[key]; !seen {
					reported[key] = at
				}
			}
		}
	}

	// Calculate counts by severity
	for _, vuln := range vulnResults.Vulnerabilities {
		vulnResults.TotalFound++
		switch strings.ToUpper(strings.TrimSpace(vuln.Severity)) {
		case "CRITICAL":
			vulnResults.Critical++
		case "HIGH":
			vulnResults.High++
		case "MEDIUM":
			vulnResults.Medium++
		case "LOW":
			vulnResults.Low++
		default:
			vulnResults.Info++
		}
	}

	// For now, assume all vulnerabilities are unfixed
	vulnResults.Unfixed = vulnResults.TotalFound

	return vulnResults
}

// mergeFinding folds another scanner's report of the same finding into dst: the higher
// severity wins, so merging never weakens a gate, and missing details are filled in.
func mergeFinding(dst *models.VulnerabilityItem, src models.VulnerabilityItem) {
	if riskRank(src.Severity) > riskRank(dst.Severity) {
		dst.Severity = src.Severity
	}
	if src.Score > dst.Score {
		dst.Score = src.Score
	}
	for _, f := range []struct {
		dst *string
		src string
	}{
		{&dst.CVE, src.CVE}, {&dst.Title, src.Title},
		{&dst.Description, src.Description}, {&dst.FixedVersion, src.FixedVersion},
	} {
		if *f.dst == "" {
			*f.dst = f.src
		}
	}
	if len(dst.References) == 0 {
		dst.References = src.References
	}
	// Keep the advisory's own ID next to the CVE, whichever scanner came first:
	// a waiver may name either.
	if dst.ID == dst.CVE && src.ID != "" {
		dst.ID = src.ID
	}
}

// ListVulnerableArtifacts returns artifacts with vulnerabilities
func (s *ScanService) ListVulnerableArtifacts(tenantID uuid.UUID, severity string, minCVSS string, hidden ...uuid.UUID) ([]map[string]interface{}, error) {
	// Artifacts of this tenant with vulnerabilities
	filter := &models.ArtifactFilter{
		Vulnerabilities: "has_vulnerabilities",
		Limit:           1000,

		ExcludeRepositories: hidden,
	}

	artifacts, _, err := s.artifactRepo.ListByTenant(tenantID, filter)
	if err != nil {
		return nil, err
	}

	var result []map[string]interface{}
	// Convert minCVSS to float for comparison if needed
	_, _ = strconv.ParseFloat(minCVSS, 64)

	for _, artifact := range artifacts {
		if artifact.Vulnerabilities == nil {
			continue
		}

		// Filter by severity
		if severity != "" {
			switch severity {
			case "critical":
				if artifact.Vulnerabilities.Critical == 0 {
					continue
				}
			case "high":
				if artifact.Vulnerabilities.High == 0 {
					continue
				}
			}
		}

		result = append(result, map[string]interface{}{
			"id":              artifact.ID,
			"name":            artifact.Name,
			"version":         artifact.Version,
			"type":            artifact.Type,
			"repository":      artifact.Repository,
			"vulnerabilities": artifact.Vulnerabilities,
			"compliance":      artifact.Compliance,
		})
	}

	return result, nil
}

// GetSecurityDashboard returns security statistics
func (s *ScanService) GetSecurityDashboard(tenantID uuid.UUID, hidden ...uuid.UUID) (map[string]interface{}, error) {
	slog.Debug("security dashboard generation started", "component", "dashboard", "tenant_id", tenantID)
	startTime := time.Now()

	// Initialize statistics structure
	stats := map[string]interface{}{
		"total_artifacts_scanned":        0,
		"artifacts_with_critical":        0,
		"artifacts_with_high":            0,
		"artifacts_with_vulnerabilities": 0,
		"artifacts_clean":                0,
		"total_vulnerabilities":          0,
		"critical_vulnerabilities":       0,
		"high_vulnerabilities":           0,
		"medium_vulnerabilities":         0,
		"low_vulnerabilities":            0,
		"top_vulnerable_artifacts":       []map[string]interface{}{},
		"recent_scans":                   []map[string]interface{}{},
		"generated_at":                   time.Now().Format(time.RFC3339),
	}

	// Get all scans with a reasonable limit for statistics
	allScans, totalScans, err := s.scanRepo.GetAllWithFiltersByTenant(tenantID, models.ScanFilter{Limit: 10000, ExcludeRepositories: hidden})
	if err != nil {
		slog.Error("dashboard scan retrieval failed", "component", "dashboard", "tenant_id", tenantID, "error", err)
		return stats, fmt.Errorf("failed to retrieve scan data: %w", err)
	}

	slog.Debug("dashboard processing scans", "component", "dashboard", "tenant_id", tenantID, "scans", len(allScans), "total_scans", totalScans)

	// Track unique artifacts and aggregate vulnerabilities
	scannedArtifacts := make(map[uuid.UUID]bool)
	vulnerabilityByArtifact := make(map[uuid.UUID]*models.VulnerabilityResults)
	artifactNames := make(map[uuid.UUID]string)
	var recentScans []map[string]interface{}

	// Process each scan to build statistics
	for _, scan := range allScans {
		// Track unique artifacts
		scannedArtifacts[scan.ArtifactID] = true

		// Get artifact name for reporting
		if artifact, err := s.artifactRepo.GetByID(scan.ArtifactID); err == nil {
			artifactNames[scan.ArtifactID] = artifact.Name
		}

		// Process scan results if available
		if scan.Results != nil && scan.Results.VulnerabilityResults != nil {
			vulnResults := scan.Results.VulnerabilityResults

			// Aggregate total vulnerabilities across all scans
			stats["total_vulnerabilities"] = stats["total_vulnerabilities"].(int) + vulnResults.TotalFound
			stats["critical_vulnerabilities"] = stats["critical_vulnerabilities"].(int) + vulnResults.Critical
			stats["high_vulnerabilities"] = stats["high_vulnerabilities"].(int) + vulnResults.High
			stats["medium_vulnerabilities"] = stats["medium_vulnerabilities"].(int) + vulnResults.Medium
			stats["low_vulnerabilities"] = stats["low_vulnerabilities"].(int) + vulnResults.Low

			// Track per-artifact vulnerabilities for top vulnerable artifacts
			if existingVuln, exists := vulnerabilityByArtifact[scan.ArtifactID]; exists {
				// Keep the latest or most severe scan result
				if vulnResults.TotalFound > existingVuln.TotalFound {
					vulnerabilityByArtifact[scan.ArtifactID] = vulnResults
				}
			} else {
				vulnerabilityByArtifact[scan.ArtifactID] = vulnResults
			}

			// Count artifacts by severity
			if vulnResults.Critical > 0 {
				stats["artifacts_with_critical"] = stats["artifacts_with_critical"].(int) + 1
			}
			if vulnResults.High > 0 {
				stats["artifacts_with_high"] = stats["artifacts_with_high"].(int) + 1
			}
			if vulnResults.TotalFound > 0 {
				stats["artifacts_with_vulnerabilities"] = stats["artifacts_with_vulnerabilities"].(int) + 1
			} else {
				stats["artifacts_clean"] = stats["artifacts_clean"].(int) + 1
			}
		}

		// Collect recent scans (limit to 10 most recent)
		if len(recentScans) < 10 {
			scanInfo := map[string]interface{}{
				"scan_id":       scan.ID,
				"artifact_id":   scan.ArtifactID,
				"artifact_name": artifactNames[scan.ArtifactID],
				"scan_type":     scan.ScanType,
				"status":        scan.Status,
				"started_at":    scan.StartedAt.Format(time.RFC3339),
			}
			if scan.CompletedAt != nil {
				scanInfo["completed_at"] = scan.CompletedAt.Format(time.RFC3339)
			}
			if scan.Results != nil && scan.Results.VulnerabilityResults != nil {
				scanInfo["vulnerabilities_found"] = scan.Results.VulnerabilityResults.TotalFound
				scanInfo["risk_level"] = scan.Results.RiskLevel
				scanInfo["score"] = scan.Results.OverallScore
			}
			recentScans = append(recentScans, scanInfo)
		}
	}

	// Set total artifacts scanned
	stats["total_artifacts_scanned"] = len(scannedArtifacts)

	// Build top vulnerable artifacts list (top 10 by total vulnerability count)
	type artifactVuln struct {
		ArtifactID uuid.UUID
		Name       string
		TotalVulns int
		Critical   int
		High       int
		Medium     int
		Low        int
		RiskLevel  string
		Score      int
	}

	var topVulnList []artifactVuln
	for artifactID, vulnResults := range vulnerabilityByArtifact {
		if vulnResults.TotalFound > 0 {
			riskLevel := "low"
			if vulnResults.Critical > 0 {
				riskLevel = "critical"
			} else if vulnResults.High > 0 {
				riskLevel = "high"
			} else if vulnResults.Medium > 0 {
				riskLevel = "medium"
			}

			score := s.calculateScore(vulnResults)

			topVulnList = append(topVulnList, artifactVuln{
				ArtifactID: artifactID,
				Name:       artifactNames[artifactID],
				TotalVulns: vulnResults.TotalFound,
				Critical:   vulnResults.Critical,
				High:       vulnResults.High,
				Medium:     vulnResults.Medium,
				Low:        vulnResults.Low,
				RiskLevel:  riskLevel,
				Score:      score,
			})
		}
	}

	// Sort by total vulnerabilities (descending) and take top 10
	for i := 0; i < len(topVulnList); i++ {
		for j := i + 1; j < len(topVulnList); j++ {
			if topVulnList[j].TotalVulns > topVulnList[i].TotalVulns {
				topVulnList[i], topVulnList[j] = topVulnList[j], topVulnList[i]
			}
		}
	}

	// Limit to top 10
	if len(topVulnList) > 10 {
		topVulnList = topVulnList[:10]
	}

	// Convert to map format
	var topVulnMaps []map[string]interface{}
	for _, av := range topVulnList {
		topVulnMaps = append(topVulnMaps, map[string]interface{}{
			"artifact_id":           av.ArtifactID,
			"artifact_name":         av.Name,
			"total_vulnerabilities": av.TotalVulns,
			"critical":              av.Critical,
			"high":                  av.High,
			"medium":                av.Medium,
			"low":                   av.Low,
			"risk_level":            av.RiskLevel,
			"security_score":        av.Score,
		})
	}

	stats["top_vulnerable_artifacts"] = topVulnMaps
	stats["recent_scans"] = recentScans

	// Add additional analytics
	stats["scan_completion_rate"] = calculateCompletionRate(allScans)
	stats["average_vulnerabilities_per_artifact"] = calculateAverageVulnerabilities(vulnerabilityByArtifact)
	stats["distribution"] = map[string]int{
		"critical": stats["critical_vulnerabilities"].(int),
		"high":     stats["high_vulnerabilities"].(int),
		"medium":   stats["medium_vulnerabilities"].(int),
		"low":      stats["low_vulnerabilities"].(int),
	}

	duration := time.Since(startTime)
	slog.Info("security dashboard generated", "component", "dashboard", "tenant_id", tenantID, "duration_ms", duration.Milliseconds(), "artifacts_scanned", stats["total_artifacts_scanned"], "vulnerabilities", stats["total_vulnerabilities"])

	return stats, nil
}

// Helper function to calculate scan completion rate
func calculateCompletionRate(scans []*models.SecurityScan) float64 {
	if len(scans) == 0 {
		return 0.0
	}

	completed := 0
	for _, scan := range scans {
		if scan.Status == "completed" {
			completed++
		}
	}

	return float64(completed) / float64(len(scans)) * 100.0
}

// Helper function to calculate average vulnerabilities per artifact
func calculateAverageVulnerabilities(vulnerabilityByArtifact map[uuid.UUID]*models.VulnerabilityResults) float64 {
	if len(vulnerabilityByArtifact) == 0 {
		return 0.0
	}

	total := 0
	for _, vulnResults := range vulnerabilityByArtifact {
		total += vulnResults.TotalFound
	}

	return float64(total) / float64(len(vulnerabilityByArtifact))
}

// RefreshScan queues a low-priority scan of an artifact on the system's
// behalf, so its findings follow the scanners' current vulnerability data
// after release. It returns nil without scanning when a scan is already
// waiting or running.
func (s *ScanService) RefreshScan(ctx context.Context, artifactID uuid.UUID) error {
	_, err := s.Rescan(ctx, artifactID, map[string]interface{}{"trigger": "scheduled_refresh"})
	return err
}

// Rescan queues a low-priority system scan of an artifact with metadata
// describing what triggered it. queued is false when a scan is already
// waiting or running; ErrScanQueueFull means the tenant's queue is full.
func (s *ScanService) Rescan(ctx context.Context, artifactID uuid.UUID, metadata map[string]interface{}) (queued bool, err error) {
	if active, err := s.GetActiveScan(artifactID); err == nil && active != nil {
		return false, nil
	}
	artifact, err := s.artifactRepo.GetByID(artifactID)
	if err != nil {
		return false, fmt.Errorf("load artifact: %w", err)
	}
	scan := &models.SecurityScan{
		TenantID:          artifact.TenantID,
		ArtifactID:        artifact.ID,
		Status:            "initiated",
		ScanType:          "full",
		Priority:          "low",
		VulnerabilityScan: true,
		DependencyScan:    true,
		InitiatedBy:       nil, // a system trigger, not a user
		StartedAt:         time.Now(),
		Metadata:          metadata,
	}
	if scan.Metadata == nil {
		scan.Metadata = map[string]interface{}{}
	}
	if err := s.scanRepo.Create(scan); err != nil {
		return false, fmt.Errorf("create scan: %w", err)
	}
	if err := s.Submit(ctx, artifact, scan); err != nil {
		return false, err
	}
	return true, nil
}

// GenerateSecurityReport generates a security report in specified format
func (s *ScanService) GenerateSecurityReport(tenantID uuid.UUID, format string, hidden ...uuid.UUID) ([]byte, error) {
	stats, err := s.GetSecurityDashboard(tenantID, hidden...)
	if err != nil {
		return nil, err
	}

	switch format {
	case "json":
		return json.MarshalIndent(stats, "", "  ")
	case "csv":
		return s.generateCSVReport(stats)
	case "pdf":
		return s.generatePDFReport(stats)
	default:
		return nil, fmt.Errorf("unsupported format: %s", format)
	}
}

// generateCSVReport generates a comprehensive CSV security report
func (s *ScanService) generateCSVReport(stats map[string]interface{}) ([]byte, error) {
	var buf strings.Builder

	// Write CSV header with metadata
	buf.WriteString("SecureStor Security Report\n")
	buf.WriteString(fmt.Sprintf("Generated At,%s\n", stats["generated_at"]))
	buf.WriteString("\n")

	// Section 1: Summary Statistics
	buf.WriteString("=== SUMMARY STATISTICS ===\n")
	buf.WriteString("Metric,Value\n")
	buf.WriteString(fmt.Sprintf("Total Artifacts Scanned,%v\n", stats["total_artifacts_scanned"]))
	buf.WriteString(fmt.Sprintf("Artifacts with Critical Vulnerabilities,%v\n", stats["artifacts_with_critical"]))
	buf.WriteString(fmt.Sprintf("Artifacts with High Vulnerabilities,%v\n", stats["artifacts_with_high"]))
	buf.WriteString(fmt.Sprintf("Artifacts with Vulnerabilities,%v\n", stats["artifacts_with_vulnerabilities"]))
	buf.WriteString(fmt.Sprintf("Clean Artifacts,%v\n", stats["artifacts_clean"]))
	buf.WriteString(fmt.Sprintf("Scan Completion Rate,%.2f%%\n", stats["scan_completion_rate"]))
	buf.WriteString(fmt.Sprintf("Average Vulnerabilities per Artifact,%.2f\n", stats["average_vulnerabilities_per_artifact"]))
	buf.WriteString("\n")

	// Section 2: Vulnerability Breakdown
	buf.WriteString("=== VULNERABILITY BREAKDOWN ===\n")
	buf.WriteString("Severity,Count\n")
	buf.WriteString(fmt.Sprintf("Total,%v\n", stats["total_vulnerabilities"]))
	buf.WriteString(fmt.Sprintf("Critical,%v\n", stats["critical_vulnerabilities"]))
	buf.WriteString(fmt.Sprintf("High,%v\n", stats["high_vulnerabilities"]))
	buf.WriteString(fmt.Sprintf("Medium,%v\n", stats["medium_vulnerabilities"]))
	buf.WriteString(fmt.Sprintf("Low,%v\n", stats["low_vulnerabilities"]))
	buf.WriteString("\n")

	// Section 3: Top Vulnerable Artifacts
	buf.WriteString("=== TOP VULNERABLE ARTIFACTS ===\n")
	buf.WriteString("Artifact ID,Artifact Name,Total Vulnerabilities,Critical,High,Medium,Low,Risk Level,Security Score\n")

	if topVulnerable, ok := stats["top_vulnerable_artifacts"].([]map[string]interface{}); ok {
		for _, artifact := range topVulnerable {
			buf.WriteString(fmt.Sprintf("%v,\"%v\",%v,%v,%v,%v,%v,%v,%v\n",
				artifact["artifact_id"],
				escapeCSVField(fmt.Sprintf("%v", artifact["artifact_name"])),
				artifact["total_vulnerabilities"],
				artifact["critical"],
				artifact["high"],
				artifact["medium"],
				artifact["low"],
				artifact["risk_level"],
				artifact["security_score"],
			))
		}
	}
	buf.WriteString("\n")

	// Section 4: Recent Scans
	buf.WriteString("=== RECENT SCANS ===\n")
	buf.WriteString("Scan ID,Artifact ID,Artifact Name,Scan Type,Status,Started At,Completed At,Vulnerabilities Found,Risk Level,Score\n")

	if recentScans, ok := stats["recent_scans"].([]map[string]interface{}); ok {
		for _, scan := range recentScans {
			completedAt := ""
			if ca, exists := scan["completed_at"]; exists {
				completedAt = fmt.Sprintf("%v", ca)
			}

			vulnsFound := ""
			if vf, exists := scan["vulnerabilities_found"]; exists {
				vulnsFound = fmt.Sprintf("%v", vf)
			}

			riskLevel := ""
			if rl, exists := scan["risk_level"]; exists {
				riskLevel = fmt.Sprintf("%v", rl)
			}

			score := ""
			if sc, exists := scan["score"]; exists {
				score = fmt.Sprintf("%v", sc)
			}

			buf.WriteString(fmt.Sprintf("%v,%v,\"%v\",%v,%v,%v,%v,%v,%v,%v\n",
				scan["scan_id"],
				scan["artifact_id"],
				escapeCSVField(fmt.Sprintf("%v", scan["artifact_name"])),
				scan["scan_type"],
				scan["status"],
				scan["started_at"],
				completedAt,
				vulnsFound,
				riskLevel,
				score,
			))
		}
	}
	buf.WriteString("\n")

	// Section 5: Distribution Analysis
	buf.WriteString("=== SEVERITY DISTRIBUTION ===\n")
	buf.WriteString("Severity,Count,Percentage\n")

	if distribution, ok := stats["distribution"].(map[string]int); ok {
		totalVulns := stats["total_vulnerabilities"].(int)
		if totalVulns > 0 {
			buf.WriteString(fmt.Sprintf("Critical,%d,%.2f%%\n",
				distribution["critical"],
				float64(distribution["critical"])/float64(totalVulns)*100))
			buf.WriteString(fmt.Sprintf("High,%d,%.2f%%\n",
				distribution["high"],
				float64(distribution["high"])/float64(totalVulns)*100))
			buf.WriteString(fmt.Sprintf("Medium,%d,%.2f%%\n",
				distribution["medium"],
				float64(distribution["medium"])/float64(totalVulns)*100))
			buf.WriteString(fmt.Sprintf("Low,%d,%.2f%%\n",
				distribution["low"],
				float64(distribution["low"])/float64(totalVulns)*100))
		}
	}
	buf.WriteString("\n")

	// Section 6: Recommendations
	buf.WriteString("=== SECURITY RECOMMENDATIONS ===\n")
	criticalCount := stats["critical_vulnerabilities"].(int)
	highCount := stats["high_vulnerabilities"].(int)

	if criticalCount > 0 {
		buf.WriteString(fmt.Sprintf("URGENT,Address %d critical vulnerabilities immediately\n", criticalCount))
	}
	if highCount > 0 {
		buf.WriteString(fmt.Sprintf("HIGH PRIORITY,Address %d high severity vulnerabilities as soon as possible\n", highCount))
	}
	buf.WriteString("BEST PRACTICE,Regularly update dependencies to latest secure versions\n")
	buf.WriteString("BEST PRACTICE,Implement automated security scanning in CI/CD pipeline\n")
	buf.WriteString("BEST PRACTICE,Review and remediate vulnerabilities within SLA timeframes\n")
	buf.WriteString("\n")

	// Footer
	buf.WriteString("=== END OF REPORT ===\n")
	buf.WriteString(fmt.Sprintf("Report generated by SecureStor at %s\n", stats["generated_at"]))

	slog.Info("csv security report generated", "component", "report", "sections", 6)

	return []byte(buf.String()), nil
}

// escapeCSVField escapes special characters in CSV fields
func escapeCSVField(field string) string {
	// If field contains comma, quote, or newline, wrap in quotes and escape quotes
	if strings.ContainsAny(field, ",\"\n") {
		return strings.ReplaceAll(field, "\"", "\"\"")
	}
	return field
}

// generatePDFReport generates a comprehensive PDF security report with professional formatting
func (s *ScanService) generatePDFReport(stats map[string]interface{}) ([]byte, error) {
	startTime := time.Now()

	// Create new PDF document (Portrait, millimeters, A4)
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetAutoPageBreak(true, 15)

	// Define color constants
	headerBgColor := struct{ r, g, b int }{41, 128, 185}  // Professional blue
	sectionBgColor := struct{ r, g, b int }{52, 152, 219} // Lighter blue
	criticalColor := struct{ r, g, b int }{231, 76, 60}   // Red
	highColor := struct{ r, g, b int }{230, 126, 34}      // Orange
	mediumColor := struct{ r, g, b int }{241, 196, 15}    // Yellow
	lowColor := struct{ r, g, b int }{46, 204, 113}       // Green

	// Helper function to add section headers
	addSectionHeader := func(title string) {
		pdf.SetFillColor(sectionBgColor.r, sectionBgColor.g, sectionBgColor.b)
		pdf.SetTextColor(255, 255, 255)
		pdf.SetFont("Arial", "B", 14)
		pdf.CellFormat(0, 10, title, "0", 1, "L", true, 0, "")
		pdf.Ln(2)
		pdf.SetTextColor(0, 0, 0)
	}

	// Page 1: Title and Executive Summary
	pdf.AddPage()

	// Title Header
	pdf.SetFillColor(headerBgColor.r, headerBgColor.g, headerBgColor.b)
	pdf.Rect(0, 0, 210, 40, "F")
	pdf.SetTextColor(255, 255, 255)
	pdf.SetFont("Arial", "B", 24)
	pdf.SetY(15)
	pdf.CellFormat(0, 10, "SecureStor", "0", 1, "C", false, 0, "")
	pdf.SetFont("Arial", "", 16)
	pdf.CellFormat(0, 8, "Security Report", "0", 1, "C", false, 0, "")
	pdf.SetTextColor(0, 0, 0)
	pdf.Ln(10)

	// Metadata
	pdf.SetFont("Arial", "I", 10)
	generatedAt := stats["generated_at"].(string)
	pdf.CellFormat(0, 6, fmt.Sprintf("Generated: %s", generatedAt), "0", 1, "C", false, 0, "")
	pdf.Ln(8)

	// Executive Summary
	addSectionHeader("Executive Summary")
	pdf.SetFont("Arial", "", 10)

	totalScanned := getIntValue(stats, "total_artifacts_scanned")
	totalVulns := getIntValue(stats, "total_vulnerabilities")
	criticalVulns := getIntValue(stats, "critical_vulnerabilities")
	highVulns := getIntValue(stats, "high_vulnerabilities")
	artifactsClean := getIntValue(stats, "artifacts_clean")

	summaryText := fmt.Sprintf("This security report provides a comprehensive analysis of %d scanned artifacts. "+
		"A total of %d vulnerabilities were identified, including %d critical and %d high severity issues. "+
		"%d artifacts were found to be clean with no vulnerabilities.",
		totalScanned, totalVulns, criticalVulns, highVulns, artifactsClean)

	pdf.MultiCell(0, 6, summaryText, "0", "L", false)
	pdf.Ln(8)

	// Key Metrics in a box
	addSectionHeader("Key Metrics")

	// Create a bordered table for key metrics
	pdf.SetFillColor(240, 240, 240)
	pdf.SetFont("Arial", "B", 10)
	pdf.CellFormat(95, 8, "Metric", "1", 0, "L", true, 0, "")
	pdf.CellFormat(95, 8, "Value", "1", 1, "L", true, 0, "")

	pdf.SetFont("Arial", "", 10)
	metrics := []struct{ key, value string }{
		{"Total Artifacts Scanned", fmt.Sprintf("%d", totalScanned)},
		{"Total Vulnerabilities", fmt.Sprintf("%d", totalVulns)},
		{"Critical Vulnerabilities", fmt.Sprintf("%d", criticalVulns)},
		{"High Vulnerabilities", fmt.Sprintf("%d", highVulns)},
		{"Medium Vulnerabilities", fmt.Sprintf("%d", getIntValue(stats, "medium_vulnerabilities"))},
		{"Low Vulnerabilities", fmt.Sprintf("%d", getIntValue(stats, "low_vulnerabilities"))},
		{"Clean Artifacts", fmt.Sprintf("%d", artifactsClean)},
		{"Scan Completion Rate", fmt.Sprintf("%.2f%%", getFloatValue(stats, "scan_completion_rate"))},
		{"Avg Vulnerabilities/Artifact", fmt.Sprintf("%.2f", getFloatValue(stats, "average_vulnerabilities_per_artifact"))},
	}

	for i, metric := range metrics {
		fillColor := i%2 == 0
		pdf.CellFormat(95, 7, metric.key, "1", 0, "L", fillColor, 0, "")
		pdf.CellFormat(95, 7, metric.value, "1", 1, "L", fillColor, 0, "")
	}
	pdf.Ln(8)

	// Severity Distribution
	addSectionHeader("Severity Distribution")

	if distribution, ok := stats["distribution"].(map[string]int); ok {
		pdf.SetFillColor(240, 240, 240)
		pdf.SetFont("Arial", "B", 10)
		pdf.CellFormat(63, 8, "Severity", "1", 0, "L", true, 0, "")
		pdf.CellFormat(63, 8, "Count", "1", 0, "L", true, 0, "")
		pdf.CellFormat(64, 8, "Percentage", "1", 1, "L", true, 0, "")

		pdf.SetFont("Arial", "", 10)
		severities := []struct {
			name  string
			count int
			color struct{ r, g, b int }
		}{
			{"Critical", distribution["critical"], criticalColor},
			{"High", distribution["high"], highColor},
			{"Medium", distribution["medium"], mediumColor},
			{"Low", distribution["low"], lowColor},
		}

		for i, sev := range severities {
			fillColor := i%2 == 0
			percentage := 0.0
			if totalVulns > 0 {
				percentage = float64(sev.count) / float64(totalVulns) * 100
			}

			// Color-coded severity name
			pdf.SetFillColor(240, 240, 240)
			if !fillColor {
				pdf.SetFillColor(255, 255, 255)
			}
			pdf.SetTextColor(sev.color.r, sev.color.g, sev.color.b)
			pdf.SetFont("Arial", "B", 10)
			pdf.CellFormat(63, 7, sev.name, "1", 0, "L", true, 0, "")

			pdf.SetTextColor(0, 0, 0)
			pdf.SetFont("Arial", "", 10)
			pdf.CellFormat(63, 7, fmt.Sprintf("%d", sev.count), "1", 0, "L", true, 0, "")
			pdf.CellFormat(64, 7, fmt.Sprintf("%.2f%%", percentage), "1", 1, "L", true, 0, "")
		}
	}
	pdf.Ln(8)

	// Page 2: Top Vulnerable Artifacts
	pdf.AddPage()
	addSectionHeader("Top Vulnerable Artifacts")

	if topVulnerable, ok := stats["top_vulnerable_artifacts"].([]map[string]interface{}); ok && len(topVulnerable) > 0 {
		// Table header
		pdf.SetFillColor(240, 240, 240)
		pdf.SetFont("Arial", "B", 9)
		pdf.CellFormat(60, 7, "Artifact Name", "1", 0, "L", true, 0, "")
		pdf.CellFormat(20, 7, "Total", "1", 0, "C", true, 0, "")
		pdf.CellFormat(20, 7, "Critical", "1", 0, "C", true, 0, "")
		pdf.CellFormat(20, 7, "High", "1", 0, "C", true, 0, "")
		pdf.CellFormat(25, 7, "Medium", "1", 0, "C", true, 0, "")
		pdf.CellFormat(20, 7, "Low", "1", 0, "C", true, 0, "")
		pdf.CellFormat(25, 7, "Risk", "1", 1, "C", true, 0, "")

		pdf.SetFont("Arial", "", 8)
		for i, artifact := range topVulnerable {
			if i >= 15 { // Limit to 15 for space
				break
			}

			fillColor := i%2 == 0
			artifactName := truncateString(fmt.Sprintf("%v", artifact["artifact_name"]), 35)

			pdf.CellFormat(60, 6, artifactName, "1", 0, "L", fillColor, 0, "")
			pdf.CellFormat(20, 6, fmt.Sprintf("%v", artifact["total_vulnerabilities"]), "1", 0, "C", fillColor, 0, "")

			// Color-coded critical count
			critCount := getIntValue(artifact, "critical")
			if critCount > 0 {
				pdf.SetTextColor(criticalColor.r, criticalColor.g, criticalColor.b)
				pdf.SetFont("Arial", "B", 8)
			}
			pdf.CellFormat(20, 6, fmt.Sprintf("%d", critCount), "1", 0, "C", fillColor, 0, "")
			pdf.SetTextColor(0, 0, 0)
			pdf.SetFont("Arial", "", 8)

			// Color-coded high count
			highCount := getIntValue(artifact, "high")
			if highCount > 0 {
				pdf.SetTextColor(highColor.r, highColor.g, highColor.b)
				pdf.SetFont("Arial", "B", 8)
			}
			pdf.CellFormat(20, 6, fmt.Sprintf("%d", highCount), "1", 0, "C", fillColor, 0, "")
			pdf.SetTextColor(0, 0, 0)
			pdf.SetFont("Arial", "", 8)

			pdf.CellFormat(25, 6, fmt.Sprintf("%v", artifact["medium"]), "1", 0, "C", fillColor, 0, "")
			pdf.CellFormat(20, 6, fmt.Sprintf("%v", artifact["low"]), "1", 0, "C", fillColor, 0, "")

			riskLevel := fmt.Sprintf("%v", artifact["risk_level"])
			pdf.CellFormat(25, 6, strings.ToUpper(riskLevel), "1", 1, "C", fillColor, 0, "")
		}
	} else {
		pdf.SetFont("Arial", "I", 10)
		pdf.Cell(0, 6, "No vulnerable artifacts found.")
		pdf.Ln(6)
	}
	pdf.Ln(8)

	// Recent Scans
	addSectionHeader("Recent Security Scans")

	if recentScans, ok := stats["recent_scans"].([]map[string]interface{}); ok && len(recentScans) > 0 {
		pdf.SetFillColor(240, 240, 240)
		pdf.SetFont("Arial", "B", 8)
		pdf.CellFormat(50, 7, "Artifact", "1", 0, "L", true, 0, "")
		pdf.CellFormat(25, 7, "Type", "1", 0, "L", true, 0, "")
		pdf.CellFormat(25, 7, "Status", "1", 0, "L", true, 0, "")
		pdf.CellFormat(20, 7, "Vulns", "1", 0, "C", true, 0, "")
		pdf.CellFormat(25, 7, "Risk", "1", 0, "C", true, 0, "")
		pdf.CellFormat(45, 7, "Started At", "1", 1, "L", true, 0, "")

		pdf.SetFont("Arial", "", 7)
		for i, scan := range recentScans {
			if i >= 12 { // Limit to 12 scans
				break
			}

			fillColor := i%2 == 0
			artifactName := truncateString(fmt.Sprintf("%v", scan["artifact_name"]), 30)
			scanType := truncateString(fmt.Sprintf("%v", scan["scan_type"]), 15)
			status := fmt.Sprintf("%v", scan["status"])

			vulnsFound := ""
			if vf, exists := scan["vulnerabilities_found"]; exists {
				vulnsFound = fmt.Sprintf("%v", vf)
			}

			riskLevel := ""
			if rl, exists := scan["risk_level"]; exists {
				riskLevel = fmt.Sprintf("%v", rl)
			}

			startedAt := truncateString(fmt.Sprintf("%v", scan["started_at"]), 19)

			pdf.CellFormat(50, 5, artifactName, "1", 0, "L", fillColor, 0, "")
			pdf.CellFormat(25, 5, scanType, "1", 0, "L", fillColor, 0, "")
			pdf.CellFormat(25, 5, status, "1", 0, "L", fillColor, 0, "")
			pdf.CellFormat(20, 5, vulnsFound, "1", 0, "C", fillColor, 0, "")
			pdf.CellFormat(25, 5, riskLevel, "1", 0, "C", fillColor, 0, "")
			pdf.CellFormat(45, 5, startedAt, "1", 1, "L", fillColor, 0, "")
		}
	}
	pdf.Ln(8)

	// Page 3: Recommendations
	pdf.AddPage()
	addSectionHeader("Security Recommendations")

	pdf.SetFont("Arial", "", 10)
	recommendations := []string{}

	if criticalVulns > 0 {
		recommendations = append(recommendations,
			fmt.Sprintf("🔴 URGENT: Address %d critical vulnerabilities immediately. Critical vulnerabilities pose severe security risks.", criticalVulns))
	}
	if highVulns > 0 {
		recommendations = append(recommendations,
			fmt.Sprintf("🟠 HIGH PRIORITY: Address %d high severity vulnerabilities as soon as possible.", highVulns))
	}
	if getIntValue(stats, "medium_vulnerabilities") > 0 {
		recommendations = append(recommendations,
			fmt.Sprintf("🟡 MEDIUM PRIORITY: Plan remediation for %d medium severity vulnerabilities.", getIntValue(stats, "medium_vulnerabilities")))
	}

	recommendations = append(recommendations,
		"✓ BEST PRACTICE: Regularly update dependencies to latest secure versions",
		"✓ BEST PRACTICE: Implement automated security scanning in CI/CD pipeline",
		"✓ BEST PRACTICE: Review and remediate vulnerabilities within SLA timeframes",
		"✓ BEST PRACTICE: Maintain an inventory of all artifacts and their security status",
		"✓ BEST PRACTICE: Establish a vulnerability disclosure and response process",
	)

	for i, rec := range recommendations {
		// Use bullet points
		pdf.SetFont("Arial", "", 10)
		pdf.MultiCell(0, 6, fmt.Sprintf("%d. %s", i+1, rec), "0", "L", false)
		pdf.Ln(2)
	}
	pdf.Ln(8)

	// Compliance and Risk Assessment
	addSectionHeader("Risk Assessment")

	pdf.SetFont("Arial", "", 10)
	riskText := ""
	if criticalVulns > 0 || highVulns > 0 {
		riskText = "🔴 HIGH RISK: Critical or high severity vulnerabilities detected. Immediate action required."
	} else if getIntValue(stats, "medium_vulnerabilities") > 0 {
		riskText = "🟡 MODERATE RISK: Medium severity vulnerabilities detected. Plan remediation activities."
	} else if totalVulns > 0 {
		riskText = "🟢 LOW RISK: Only low severity vulnerabilities detected. Monitor and address as resources permit."
	} else {
		riskText = "🟢 MINIMAL RISK: No vulnerabilities detected in scanned artifacts. Continue monitoring."
	}

	pdf.MultiCell(0, 6, riskText, "0", "L", false)
	pdf.Ln(8)

	// Footer with metadata
	pdf.SetY(-20)
	pdf.SetFont("Arial", "I", 8)
	pdf.SetTextColor(128, 128, 128)
	pdf.CellFormat(0, 5, "This report is confidential and intended for authorized personnel only.", "0", 1, "C", false, 0, "")
	pdf.CellFormat(0, 5, fmt.Sprintf("Generated by SecureStor Security Platform | %s", generatedAt), "0", 1, "C", false, 0, "")

	// Output PDF to bytes buffer
	var buf bytes.Buffer
	err := pdf.Output(&buf)
	if err != nil {
		slog.Error("pdf report generation failed", "component", "report", "error", err)
		return nil, fmt.Errorf("failed to generate PDF: %w", err)
	}

	duration := time.Since(startTime)
	slog.Info("pdf security report generated", "component", "report", "bytes", buf.Len(), "duration_ms", duration.Milliseconds())

	return buf.Bytes(), nil
}

// Helper function to safely get int values from map
func getIntValue(m map[string]interface{}, key string) int {
	if val, ok := m[key]; ok {
		switch v := val.(type) {
		case int:
			return v
		case int64:
			return int(v)
		case float64:
			return int(v)
		}
	}
	return 0
}

// Helper function to safely get float values from map
func getFloatValue(m map[string]interface{}, key string) float64 {
	if val, ok := m[key]; ok {
		switch v := val.(type) {
		case float64:
			return v
		case int:
			return float64(v)
		case int64:
			return float64(v)
		}
	}
	return 0.0
}

// Helper function to truncate strings for PDF display
func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

// calculateScore calculates an overall security score
func (s *ScanService) calculateScore(vulnResults *models.VulnerabilityResults) int {
	if vulnResults.TotalFound == 0 {
		return 100
	}

	// Simple scoring algorithm
	score := 100
	score -= vulnResults.Critical * 20
	score -= vulnResults.High * 10
	score -= vulnResults.Medium * 5
	score -= vulnResults.Low * 1

	if score < 0 {
		score = 0
	}

	return score
}

// Tenant-aware methods for multi-tenant isolation

// ListScans returns a page of the tenant's scans, newest first, with a summary
// of what each found, and how many match in all.
func (s *ScanService) ListScans(tenantID uuid.UUID, filter models.ScanFilter) ([]*models.SecurityScan, int, error) {
	scans, total, err := s.scanRepo.GetAllWithFiltersByTenant(tenantID, filter)
	if err != nil {
		return nil, 0, err
	}
	return scans, total, s.scanRepo.AddSummaries(tenantID, scans)
}

func (s *ScanService) GetLatestScanResultByTenant(artifactID, tenantID uuid.UUID) (*models.SecurityScan, error) {
	return s.scanRepo.GetLatestResultByTenant(artifactID, tenantID)
}

// writeScanContent streams the plaintext to scan into out.
func (s *ScanService) writeScanContent(ctx context.Context, artifact *models.Artifact, scan *models.SecurityScan, out *os.File) (int64, error) {
	counter := &countWriter{w: out}
	if s.scanSource != nil {
		ok, err := s.scanSource(ctx, artifact, counter)
		if err != nil {
			return 0, fmt.Errorf("failed to prepare artifact for scanning: %w", err)
		}
		if ok {
			return counter.n, nil
		}
	}

	copyFile := func(path string) (int64, error) {
		f, err := os.Open(path)
		if err != nil {
			return 0, fmt.Errorf("failed to read artifact file %s: %w", path, err)
		}
		defer f.Close()
		return io.Copy(out, f)
	}
	storageType, _ := artifact.Metadata["storage_type"].(string)
	if artifact.Type == "docker" && storageType != "erasure_coded" {
		if at, _ := artifact.Metadata["artifact_type"].(string); at == "manifest" {
			if ociPath, ok := artifact.Metadata["storage_path"].(string); ok {
				return copyFile(ociPath)
			}
		}
	}
	if storageType != "erasure_coded" && (artifact.Type == "maven" || artifact.Type == "npm") {
		filePath, ok := artifact.Metadata["file_path"].(string)
		if !ok {
			return 0, fmt.Errorf("file_path not found in artifact metadata for %s artifact", artifact.Type)
		}
		return copyFile(filePath)
	}
	if _, ok := artifact.Metadata["storage_id"].(string); !ok {
		return 0, fmt.Errorf("storage ID not found in artifact metadata")
	}

	store := &artifactdata.Store{Blobs: s.blobStorage, Encryption: s.encryptionService, KMSKeyID: os.Getenv("AWS_KMS_KEY_ID")}
	start := time.Now()
	content, err := store.Open(ctx, artifact)
	if err != nil {
		if artifact.Encrypted {
			slog.ErrorContext(ctx, "artifact decrypt for scan failed", "component", "scan", "audit_event", "ARTIFACT_DECRYPT_FAILED", "artifact_id", artifact.ID.String(), "error", err)
		}
		return 0, fmt.Errorf("failed to open artifact: %w", err)
	}
	defer content.Close()
	n, err := io.Copy(out, content)
	if err != nil {
		return 0, fmt.Errorf("failed to read artifact: %w", err)
	}
	if artifact.Encrypted {
		// Decrypted segment by segment straight into the 0600 scan file
		slog.InfoContext(ctx, "artifact decrypted for scan", "component", "scan", "audit_event", "ARTIFACT_DECRYPTED_FOR_SCAN", "artifact_id", artifact.ID.String(), "scan_id", scan.ID, "plaintext_bytes", n, "decrypt_duration_ms", time.Since(start).Milliseconds(), "algorithm", artifact.EncryptionAlgorithm, "key_version", artifact.EncryptionVersion)
	}
	return n, nil
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// wipeAndRemove overwrites a temporary plaintext file with random bytes, in
// fixed-size chunks, before deleting it.
func wipeAndRemove(path string) {
	if f, err := os.OpenFile(path, os.O_WRONLY, 0600); err == nil {
		if st, err := f.Stat(); err == nil {
			buf := make([]byte, 1<<20)
			for off := int64(0); off < st.Size(); off += int64(len(buf)) {
				n := min(int64(len(buf)), st.Size()-off)
				rand.Read(buf[:n])
				f.WriteAt(buf[:n], off)
			}
			f.Sync()
		}
		f.Close()
	}
	os.Remove(path)
}

// sbomGenerationJob is SBOM generation running concurrently with the scanners.
type sbomGenerationJob struct {
	done    chan struct{}
	outcome map[string]interface{}
	// doc is the SBOM generated from this artifact's content, whether or not it
	// was stored; license and dependency analysis read it. nil when none was made.
	doc *sbom.Document
}

// document waits for generation and returns the generated SBOM, or nil with
// the reason there is none.
func (j *sbomGenerationJob) document() (*sbom.Document, string) {
	out := j.wait()
	if j.doc != nil {
		return j.doc, ""
	}
	status, _ := out["status"].(string)
	reason, _ := out["error"].(string)
	switch status {
	case sbom.GenStatusDisabled:
		return nil, "SBOM generation is disabled (SBOM_GENERATION_ENABLED), so components could not be listed"
	case sbom.GenStatusEmpty:
		return nil, "no software components were found in this artifact"
	}
	if reason == "" {
		reason = status
	}
	return nil, "SBOM generation " + status + ": " + reason
}

// wait blocks until generation has finished and returns its outcome (scan metadata).
func (j *sbomGenerationJob) wait() map[string]interface{} {
	<-j.done
	return j.outcome
}

// startSBOMGeneration generates a CycloneDX SBOM for the artifact (from cdxgenPath when the
// Maven/cdxgen path already produced one, otherwise with syft on plaintextPath) and stores
// it via sbomStore, in the background.
func (s *ScanService) startSBOMGeneration(ctx context.Context, artifact *models.Artifact, plaintextPath, cdxgenPath string) *sbomGenerationJob {
	job := &sbomGenerationJob{done: make(chan struct{})}
	switch {
	case !s.sbomGen.Enabled():
		job.outcome = map[string]interface{}{"status": sbom.GenStatusDisabled}
	default:
		go func() {
			defer close(job.done)
			defer func() {
				if r := recover(); r != nil {
					slog.ErrorContext(ctx, "sbom generation panicked", "component", "sbom", "artifact_id", artifact.ID, "panic", r)
					job.outcome = map[string]interface{}{"status": sbom.GenStatusFailed, "error": "internal error"}
				}
			}()
			job.outcome, job.doc = s.generateAndStoreSBOM(ctx, artifact, plaintextPath, cdxgenPath)
		}()
		return job
	}
	close(job.done)
	return job
}

// It also returns the generated document, even when it could not be stored.
func (s *ScanService) generateAndStoreSBOM(ctx context.Context, artifact *models.Artifact, plaintextPath, cdxgenPath string) (map[string]interface{}, *sbom.Document) {
	var gen *sbom.Generated
	var err error
	if cdxgenPath != "" {
		// cdxgen resolved the POM's full dependency tree: richer than analysing the jar.
		if data, rerr := readFileLimited(cdxgenPath, sbom.MaxDocumentBytes); rerr == nil {
			gen, err = sbom.NewGenerated(data, sbom.ToolCdxgen)
		} else {
			err = rerr
		}
		if err != nil {
			slog.WarnContext(ctx, "cdxgen output unusable, falling back to syft", "component", "sbom", "artifact_id", artifact.ID, "error", err)
			gen = nil
		}
	}
	if gen == nil {
		hint := artifact.Name
		for _, k := range []string{"original_filename", "filename"} {
			if v, ok := artifact.Metadata[k].(string); ok && v != "" {
				hint = v
				break
			}
		}
		gen, err = s.sbomGen.Generate(ctx, plaintextPath, hint, artifact.Type)
	}
	if err != nil {
		status := sbom.GenerationStatus(err)
		if status == sbom.GenStatusEmpty {
			slog.InfoContext(ctx, "no sbom components found in artifact", "component", "sbom", "artifact_id", artifact.ID, "artifact_type", artifact.Type)
		} else {
			slog.ErrorContext(ctx, "sbom generation failed", "component", "sbom", "artifact_id", artifact.ID, "artifact_type", artifact.Type, "error", err)
		}
		return map[string]interface{}{"status": status, "error": sbom.ErrorText(err)}, nil
	}

	outcome := gen.Metadata()
	if s.sbomStore == nil {
		outcome["status"] = sbom.GenStatusSkipped
		outcome["error"] = "no SBOM store configured"
		return outcome, gen.Doc
	}
	current, err := s.sbomStore.StoreGeneratedSBOM(ctx, artifact.TenantID, artifact.ID, gen.Data, gen.GeneratorID())
	switch {
	case err != nil:
		slog.ErrorContext(ctx, "generated sbom store failed", "component", "sbom", "artifact_id", artifact.ID, "error", err)
		outcome["status"] = sbom.GenStatusStoreFailed
		outcome["error"] = sbom.ErrorText(err)
	case current.Source == embedded.SBOMSourceGenerated && current.SHA256 == gen.SHA256():
		outcome["status"] = sbom.GenStatusGenerated
		outcome["sbom_id"] = current.ID.String()
		slog.InfoContext(ctx, "sbom stored", "component", "sbom", "generator", gen.GeneratorID(), "artifact_id", artifact.ID, "component_count", len(gen.Doc.Components), "sha256", gen.SHA256())
	default:
		outcome["status"] = sbom.GenStatusKeptExisting
		outcome["current_source"] = current.Source
		outcome["sbom_id"] = current.ID.String()
	}
	return outcome, gen.Doc
}

// readFileLimited reads at most limit bytes of path, failing if the file is larger.
func readFileLimited(path string, limit int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", sbom.ErrOutputTooLarge, filepath.Base(path), limit)
	}
	return data, nil
}

// ArchiveCheck refuses unsafe archives before the scanners unpack them. The
// server sets it to validation.ValidateArchiveContent (that package imports
// this one, so it cannot be called directly).
var ArchiveCheck func(path string) error

// Scans are CPU-, memory- and disk-heavy, and bulk scans start many at once.
// A process-wide limit (SCAN_CONCURRENCY, default half the CPUs, at least 2)
// keeps them from starving the API; the rest wait for a slot.
var (
	scanSlotsOnce sync.Once
	scanSlots     chan struct{}
)

func scanConcurrency() int {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("SCAN_CONCURRENCY"))); err == nil && v > 0 {
		return v
	}
	n := runtime.NumCPU() / 2
	if n < 2 {
		n = 2
	}
	return n
}

func acquireScanSlot(ctx context.Context) (func(), error) {
	scanSlotsOnce.Do(func() { scanSlots = make(chan struct{}, scanConcurrency()) })
	select {
	case scanSlots <- struct{}{}:
		return func() { <-scanSlots }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("no scan slot became free before the deadline: %w", ctx.Err())
	}
}

func newSBOMGenerator(tempDir string) *sbom.Generator {
	g := sbom.NewGenerator(sbom.GeneratorConfigFromEnv(tempDir), nil)
	g.UseRemote(scanner.RemoteSBOMGenerator())
	return g
}

// SetWorkflowResolver makes scans run the tenant's scan workflows.
func (s *ScanService) SetWorkflowResolver(r *scanworkflow.Resolver) { s.workflows = r }

// runWorkflow runs the scanners of the workflow that applies to the artifact
// and records which workflow, version and steps ran in the scan's metadata.
func (s *ScanService) runWorkflow(ctx context.Context, artifact *models.Artifact, scan *models.SecurityScan,
	scanFile string, size int64, metadata map[string]interface{}) ([]*scanner.ScanResult, error) {
	if s.workflows == nil {
		scan.Metadata["workflow_id"] = scanworkflow.SystemID(s.scannerManager.SystemWorkflowFor(artifact.Type))
		return s.scannerManager.ScanWithAll(ctx, scanFile, artifact.Type, metadata)
	}

	filename, _ := metadata["original_filename"].(string)
	if filename == "" {
		filename = artifact.Name
	}
	res, err := s.workflows.Resolve(ctx, scan.TenantID, scanworkflow.Subject{
		RepositoryID: artifact.RepositoryID,
		Type:         artifact.Type,
		Tags:         artifact.Tags,
		SizeBytes:    size,
		Filename:     filename,
	})
	if err != nil {
		return nil, fmt.Errorf("choose scan workflow: %w", err)
	}
	wf := res.Workflow
	scan.Metadata["workflow_id"] = wf.ID
	scan.Metadata["workflow_name"] = wf.Name
	scan.Metadata["workflow_version"] = wf.Version
	scan.Metadata["workflow_steps"] = res.Plan
	slog.InfoContext(ctx, "scan workflow chosen", "component", "scan", "artifact_id", artifact.ID, "scan_id", scan.ID,
		"workflow_id", wf.ID, "workflow_version", wf.Version)

	if len(res.Blocking) > 0 {
		return nil, fmt.Errorf("workflow %q requires %s, which is not installed on this server", wf.Name, stepNames(res.Blocking))
	}
	if wf.System {
		return s.scannerManager.ScanWithAll(ctx, scanFile, artifact.Type, metadata)
	}

	run := scanner.StepRun{
		WorkflowName: wf.Name,
		Timeouts:     map[string]time.Duration{},
		Concurrency:  wf.Execution.MaxConcurrency,
		Timeout:      time.Duration(wf.Execution.TimeoutSeconds) * time.Second,
	}
	for _, p := range res.Plan {
		if p.Outcome == scanworkflow.StepRun {
			run.Scanners = append(run.Scanners, p.Scanner)
			run.Timeouts[p.Scanner] = time.Duration(p.TimeoutSeconds) * time.Second
		}
	}
	if len(run.Scanners) == 0 {
		return nil, fmt.Errorf("no step of workflow %q applies to this artifact", wf.Name)
	}
	results, err := s.scannerManager.ScanWithSteps(ctx, scanFile, artifact.Type, metadata, run)
	if err != nil {
		return nil, err
	}
	if wf.Execution.FailurePolicy == scanworkflow.FailureOnRequired {
		if failed := failedRequired(res.Plan, results); len(failed) > 0 {
			return nil, fmt.Errorf("required steps of workflow %q failed: %s", wf.Name, strings.Join(failed, ", "))
		}
	}
	return results, nil
}

func stepNames(steps []scanworkflow.PlannedStep) string {
	names := make([]string, len(steps))
	for i, p := range steps {
		names[i] = p.Scanner
	}
	return strings.Join(names, ", ")
}

// failedRequired names the required steps that ran and failed.
func failedRequired(plan []scanworkflow.PlannedStep, results []*scanner.ScanResult) []string {
	failed := map[string]bool{}
	for _, r := range results {
		if _, ok := r.Metadata[scanner.ScanErrorMetadataKey].(string); ok {
			failed[r.ScannerName] = true
		}
	}
	var out []string
	for _, p := range plan {
		if p.Required && p.Outcome == scanworkflow.StepRun && failed[p.Scanner] {
			out = append(out, p.Scanner)
		}
	}
	return out
}
