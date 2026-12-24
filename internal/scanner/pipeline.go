package scanner

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// ScanPipeline represents a unified scanning pipeline
type ScanPipeline struct {
	registry   *ScannerRegistry
	executor   *ParallelExecutor
	aggregator *ResultAggregator
}

// ScanRequest encapsulates all scanning parameters
type ScanRequest struct {
	ArtifactPath     string
	ArtifactType     string
	ArtifactName     string                 // Original artifact/filename
	ArtifactMetadata map[string]interface{} // Artifact metadata including original_filename
	WorkflowName     string
	Scanners         []Scanner
	Concurrency      int
	Timeout          time.Duration
	// ScannerTimeouts bounds individual scanners by name; others get
	// DefaultScannerTimeout.
	ScannerTimeouts map[string]time.Duration
	Options         ScanOptions
}

// ScanOptions provides additional scanning configuration
type ScanOptions struct {
	FailFast        bool
	RetryCount      int
	SkipUnavailable bool
	Priority        []string // Scanner priority order
}

// NewScanPipeline creates a new unified scanning pipeline
func NewScanPipeline(registry *ScannerRegistry) *ScanPipeline {
	return &ScanPipeline{
		registry:   registry,
		executor:   NewParallelExecutor(),
		aggregator: NewResultAggregator(),
	}
}

// Execute runs the complete scanning pipeline
func (p *ScanPipeline) Execute(ctx context.Context, request *ScanRequest) (*AggregatedScanResult, error) {
	slog.InfoContext(ctx, "scan pipeline started", "component", "scan_pipeline", "artifact_type", request.ArtifactType)

	// Step 1: Validate request
	if err := p.validateRequest(request); err != nil {
		return nil, fmt.Errorf("invalid scan request: %w", err)
	}

	// Step 2: Select scanners based on workflow or type
	scanners, err := p.selectScanners(request)
	if err != nil {
		return nil, fmt.Errorf("scanner selection failed: %w", err)
	}

	slog.DebugContext(ctx, "scanners selected", "component", "scan_pipeline", "scanner_count", len(scanners), "scanners", getScannerNames(scanners))

	// Step 3: Execute scanners in parallel
	results, err := p.executor.Execute(ctx, request, scanners)
	if err != nil {
		return nil, fmt.Errorf("parallel execution failed: %w", err)
	}

	slog.DebugContext(ctx, "parallel execution completed", "component", "scan_pipeline", "result_count", len(results))

	// Step 4: Aggregate results
	aggregated := p.aggregator.Aggregate(results)
	aggregated.ArtifactPath = request.ArtifactPath
	aggregated.ArtifactType = request.ArtifactType
	aggregated.WorkflowName = request.WorkflowName

	slog.InfoContext(ctx, "scan pipeline completed", "component", "scan_pipeline", "vulnerability_count", len(aggregated.Vulnerabilities))

	return aggregated, nil
}

// validateRequest validates the scan request
func (p *ScanPipeline) validateRequest(request *ScanRequest) error {
	if request.ArtifactPath == "" {
		return fmt.Errorf("artifact path is required")
	}
	if request.ArtifactType == "" {
		return fmt.Errorf("artifact type is required")
	}
	if request.Timeout == 0 {
		request.Timeout = 5 * time.Minute // Default timeout
	}
	if request.Concurrency == 0 {
		request.Concurrency = 10 // Default concurrency
	}
	return nil
}

// selectScanners selects appropriate scanners based on workflow or artifact type
func (p *ScanPipeline) selectScanners(request *ScanRequest) ([]Scanner, error) {
	// If scanners are explicitly provided, use them
	if len(request.Scanners) > 0 {
		return request.Scanners, nil
	}

	// If workflow is specified, use workflow-based selection
	if request.WorkflowName != "" {
		return p.registry.GetScannersByWorkflow(request.WorkflowName)
	}

	// Fall back to type-based selection
	return p.registry.GetScannersForType(request.ArtifactType), nil
}

// getScannerNames extracts scanner names for logging
func getScannerNames(scanners []Scanner) []string {
	names := make([]string, len(scanners))
	for i, scanner := range scanners {
		names[i] = scanner.Name()
	}
	return names
}
