package scanner

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"time"
)

// ScannerManager manages multiple vulnerability scanners using unified pipeline
type ScannerManager struct {
	registry *ScannerRegistry
	pipeline *ScanPipeline
	// missing lists the scanners this server knows but whose programs are not
	// installed. Written only while the manager is built.
	missing []ScannerInfo
}

// NewScannerManager creates a new scanner manager with unified pipeline
func NewScannerManager() *ScannerManager {
	registry := NewScannerRegistry()

	sm := &ScannerManager{
		registry: registry,
		pipeline: NewScanPipeline(registry),
	}

	// Register all available scanners
	sm.registerAllScanners()

	// Fetch the Grype vulnerability database now, once, rather than inside the
	// first scans' timeouts.
	if remote == nil {
		WarmGrypeDB()
	}

	return sm
}

// registerAllScanners registers all available scanners in the registry
func (sm *ScannerManager) registerAllScanners() {
	// SBOM generation & CVE scanning
	sm.RegisterScanner(NewSyftScanner()) // Syft: SBOM generation + Grype CVE scan
	sm.RegisterScanner(NewOSVScanner())  // OSV-Scanner: SBOM-based CVE scan

	// Dependency-level CVE scanning
	sm.RegisterScanner(NewDepScanScanner()) // dep-scan: Application package scanning

	// OS & container scanning
	sm.RegisterScanner(NewTrivyScanner())          // Trivy: OS package vulnerabilities
	sm.RegisterScanner(NewDockerManifestScanner()) // Docker/OCI manifest scanning

	// Secret detection
	sm.RegisterScanner(NewTruffleHogScanner()) // TruffleHog: Secrets and credentials

	// Code security analysis
	sm.RegisterScanner(NewBanditScanner()) // Bandit: Python code security analysis
	sm.RegisterScanner(NewBlintScanner())  // Blint: binary hardening analysis

	// Package-specific scanners
	sm.RegisterScanner(NewNPMPackageScanner()) // NPM package vulnerabilities
	sm.RegisterScanner(NewNuGetScanner())      // NuGet: install scripts, MSBuild imports, typosquats, dependency CVEs

	// Helm chart scanner
	sm.RegisterScanner(NewHelmChartScanner()) // Helm: Chart security and best practices
	sm.RegisterScanner(NewTerraformScanner()) // Terraform: insecure settings in modules

	// AI/ML Model Security Scanners
	sm.RegisterScanner(NewAIModelScanner())         // AI Model: Malware, serialization exploits, integrity, licenses, secrets
	sm.RegisterScanner(NewAIModelBackdoorScanner()) // AI Model: Enterprise backdoor/trojan detection

	// Embedded & IoT scanners (firmware, sdk, fpga, ota)
	sm.RegisterScanner(NewEmbeddedIntegrityScanner())
	sm.RegisterScanner(NewFirmwareAnalysisScanner())
	sm.RegisterScanner(NewFirmwareSBOMScanner())

	// Dataset Security Scanners
	sm.RegisterScanner(NewDatasetScanner()) // Dataset: PII detection, format validation, data poisoning, harmful content
}

// RegisterScanner adds a new scanner to the registry
func (sm *ScannerManager) RegisterScanner(scanner Scanner) {
	if remote != nil { // known here, installed in the scan workers
		sm.missing = append(sm.missing, ScannerInfo{Name: scanner.Name(), SupportedTypes: append([]string(nil), scanner.SupportedTypes()...)})
		return
	}
	if !scanner.IsAvailable() {
		slog.Info("scanner not available, skipping", "scanner", scanner.Name())
		sm.missing = append(sm.missing, ScannerInfo{Name: scanner.Name(), SupportedTypes: append([]string(nil), scanner.SupportedTypes()...)})
		return // Skip unavailable scanners
	}

	// Register scanner in the registry
	err := sm.registry.RegisterScanner(scanner)
	if err != nil {
		slog.Warn("scanner registration failed", "scanner", scanner.Name(), "error", err)
	}
}

// RegisteredScanners lists the names of the scanners that are installed and registered.
func (sm *ScannerManager) RegisteredScanners() []string {
	if remote != nil {
		names := []string{}
		for _, info := range remoteScanners() {
			names = append(names, info.Name)
		}
		return names
	}
	sm.registry.mu.RLock()
	defer sm.registry.mu.RUnlock()
	names := make([]string, 0, len(sm.registry.scanners))
	for name := range sm.registry.scanners {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// GetScannersForType returns all scanners that support the given artifact type
func (sm *ScannerManager) GetScannersForType(artifactType string) []Scanner {
	scanners, err := sm.registry.GetScannersByArtifactType(artifactType)
	if err != nil {
		slog.Warn("no scanners resolved for artifact type", "artifact_type", artifactType, "error", err)
		return []Scanner{}
	}

	// Extract scanner names for debug logging
	scannerNames := make([]string, len(scanners))
	for i, scanner := range scanners {
		scannerNames[i] = scanner.Name()
	}

	slog.Debug("resolved scanners for artifact type", "artifact_type", artifactType, "scanners", scannerNames)
	return scanners
}

// ScanWithAll scans artifact with all available scanners using unified pipeline
func (sm *ScannerManager) ScanWithAll(ctx context.Context, artifactPath string, artifactType string, metadata ...map[string]interface{}) ([]*ScanResult, error) {
	slog.DebugContext(ctx, "scan with all scanners starting", "artifact_path", artifactPath, "artifact_type", artifactType)
	artifactType = terraformScanType(artifactPath, artifactType)
	if remote != nil {
		var meta map[string]interface{}
		if len(metadata) > 0 {
			meta = metadata[0]
		}
		return runRemoteScan(ctx, &Job{Kind: JobScanAll, ArtifactType: artifactType, Needs: sm.workflowNeeds(artifactType)}, artifactPath, meta)
	}

	// Get the appropriate workflow for this artifact type
	workflow := sm.registry.GetWorkflowForType(artifactType)
	workflowName := "generic" // fallback
	if workflow != nil {
		workflowName = workflow.Name
	}

	// Extract metadata if provided
	var artifactMetadata map[string]interface{}
	var artifactName string
	if len(metadata) > 0 && metadata[0] != nil {
		artifactMetadata = metadata[0]
		// Try to extract original filename from metadata
		if origName, ok := artifactMetadata["original_filename"].(string); ok && origName != "" {
			artifactName = origName
		}
	}

	// Create scan request for the unified pipeline
	request := &ScanRequest{
		ArtifactPath:     artifactPath,
		ArtifactType:     artifactType,
		ArtifactName:     artifactName,
		ArtifactMetadata: artifactMetadata,
		WorkflowName:     workflowName,
	}
	// The built-in workflow's timeout bounds the run and each of its scanners: large types
	// (models, datasets) need longer than the pipeline's 5-minute default.
	if workflow != nil {
		if d, err := time.ParseDuration(workflow.Timeout); err == nil && d > 0 {
			request.Timeout = d
			request.ScannerTimeouts = make(map[string]time.Duration, len(workflow.Scanners))
			for _, name := range workflow.Scanners {
				request.ScannerTimeouts[name] = d
			}
		}
	}

	// Execute unified scanning pipeline
	aggregated, err := sm.pipeline.Execute(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("pipeline execution failed: %w", err)
	}

	// Return the individual scanner results from the aggregated result
	if aggregated != nil && len(aggregated.ScannerResults) > 0 {
		return aggregated.ScannerResults, nil
	}

	return []*ScanResult{}, nil
}

// ScannerInfo describes an installed scanner for workflow authors.
type ScannerInfo struct {
	Name           string   `json:"name"`
	SupportedTypes []string `json:"supported_types"`
}

// Scanners lists the installed scanners, by name.
func (sm *ScannerManager) Scanners() []ScannerInfo {
	if remote != nil {
		return remoteScanners()
	}
	sm.registry.mu.RLock()
	defer sm.registry.mu.RUnlock()
	out := make([]ScannerInfo, 0, len(sm.registry.scanners))
	for name, s := range sm.registry.scanners {
		out = append(out, ScannerInfo{Name: name, SupportedTypes: append([]string(nil), s.SupportedTypes()...)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Installed reports which scanners are installed, by name.
func (sm *ScannerManager) Installed() map[string]bool {
	if remote != nil {
		out := map[string]bool{}
		for _, info := range remoteScanners() {
			out[info.Name] = true
		}
		return out
	}
	sm.registry.mu.RLock()
	defer sm.registry.mu.RUnlock()
	out := make(map[string]bool, len(sm.registry.scanners))
	for name := range sm.registry.scanners {
		out[name] = true
	}
	return out
}

// SystemWorkflows returns copies of the built-in workflows, by name.
func (sm *ScannerManager) SystemWorkflows() []WorkflowConfig {
	sm.registry.mu.RLock()
	defer sm.registry.mu.RUnlock()
	out := make([]WorkflowConfig, 0, len(sm.registry.workflows))
	for _, w := range sm.registry.workflows {
		c := *w
		c.ArtifactTypes = append([]string(nil), w.ArtifactTypes...)
		c.Scanners = append([]string(nil), w.Scanners...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// SystemWorkflowFor returns the name of the built-in workflow that scans an
// artifact type when no tenant workflow applies.
func (sm *ScannerManager) SystemWorkflowFor(artifactType string) string {
	if w := sm.registry.GetWorkflowForType(artifactType); w != nil {
		return w.Name
	}
	return "generic"
}

// StepRun is an explicit list of scanners to run, from a tenant workflow.
type StepRun struct {
	WorkflowName string
	Scanners     []string
	Timeouts     map[string]time.Duration
	Concurrency  int
	Timeout      time.Duration
}

// ScanWithSteps runs the named installed scanners. Names that are not
// installed are left out; the caller has already planned for them.
func (sm *ScannerManager) ScanWithSteps(ctx context.Context, artifactPath, artifactType string, metadata map[string]interface{}, run StepRun) ([]*ScanResult, error) {
	if remote != nil {
		return runRemoteScan(ctx, &Job{Kind: JobScanSteps, ArtifactType: artifactType, Steps: &run, Needs: run.Scanners}, artifactPath, metadata)
	}
	sm.registry.mu.RLock()
	scanners := make([]Scanner, 0, len(run.Scanners))
	for _, name := range run.Scanners {
		if s, ok := sm.registry.scanners[name]; ok {
			scanners = append(scanners, s)
		}
	}
	sm.registry.mu.RUnlock()
	if len(scanners) == 0 {
		return nil, fmt.Errorf("workflow %s has no installed scanner to run for this artifact", run.WorkflowName)
	}
	request := &ScanRequest{
		ArtifactPath:     artifactPath,
		ArtifactType:     artifactType,
		ArtifactMetadata: metadata,
		WorkflowName:     run.WorkflowName,
		Scanners:         scanners,
		Concurrency:      run.Concurrency,
		Timeout:          run.Timeout,
		ScannerTimeouts:  run.Timeouts,
	}
	if name, ok := metadata["original_filename"].(string); ok {
		request.ArtifactName = name
	}
	aggregated, err := sm.pipeline.Execute(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("pipeline execution failed: %w", err)
	}
	if aggregated == nil {
		return []*ScanResult{}, nil
	}
	return aggregated.ScannerResults, nil
}

// AggregateScanResults combines results from multiple scanners using unified aggregator
func (sm *ScannerManager) AggregateScanResults(results []*ScanResult) *ScanResult {
	if len(results) == 0 {
		return nil
	}

	// Use the unified aggregator
	aggregated := sm.pipeline.aggregator.Aggregate(results)

	// Convert AggregatedScanResult to ScanResult for backward compatibility
	return &ScanResult{
		ScannerName:     "Aggregated",
		ArtifactType:    aggregated.ArtifactType,
		Vulnerabilities: aggregated.Vulnerabilities,
		Summary:         aggregated.Summary,
		ScanDuration:    aggregated.ScanDuration.Seconds(),
		Metadata: map[string]interface{}{
			"scanners_used":    extractScannerNames(aggregated.ScannerResults),
			"scanner_count":    aggregated.TotalScanners,
			"successful_scans": aggregated.SuccessfulScans,
			"failed_scans":     aggregated.FailedScans,
			"workflow_name":    aggregated.WorkflowName,
		},
	}
}

// extractScannerNames extracts scanner names from results
func extractScannerNames(results []*ScanResult) []string {
	names := make([]string, len(results))
	for i, result := range results {
		names[i] = result.ScannerName
	}
	return names
}
