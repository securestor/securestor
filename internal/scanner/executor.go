package scanner

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// ParallelExecutor executes scanners in parallel with proper error handling
type ParallelExecutor struct {
}

// ExecutionResult represents the result of executing a single scanner
type ExecutionResult struct {
	Scanner   Scanner
	Result    *ScanResult
	Error     error
	Duration  time.Duration
	StartTime time.Time
	EndTime   time.Time
}

// DefaultScannerTimeout bounds one scanner when the request names no timeout for it.
const DefaultScannerTimeout = 5 * time.Minute

// NewParallelExecutor creates a new parallel executor
func NewParallelExecutor() *ParallelExecutor {
	return &ParallelExecutor{}
}

// Execute runs scanners in parallel with proper synchronization
func (e *ParallelExecutor) Execute(ctx context.Context, request *ScanRequest, scanners []Scanner) ([]*ScanResult, error) {
	if len(scanners) == 0 {
		return nil, fmt.Errorf("no scanners provided")
	}

	slog.DebugContext(ctx, "starting parallel scanner execution", "component", "executor", "scanner_count", len(scanners))

	// Create context with timeout
	execCtx, cancel := context.WithTimeout(ctx, request.Timeout)
	defer cancel()

	// Create channels for results and errors
	resultChan := make(chan *ExecutionResult, len(scanners))

	// Start scanners in parallel, at most request.Concurrency at a time
	limit := request.Concurrency
	if limit <= 0 || limit > len(scanners) {
		limit = len(scanners)
	}
	slots := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i, scanner := range scanners {
		wg.Add(1)
		go func(idx int, s Scanner) {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-execCtx.Done():
				resultChan <- &ExecutionResult{Scanner: s, Error: fmt.Errorf("scanner %s did not start: %w", s.Name(), execCtx.Err()),
					StartTime: time.Now(), EndTime: time.Now()}
				return
			}
			e.executeSingleScanner(execCtx, idx, s, request, resultChan)
		}(i, scanner)
	}

	// Wait for all scanners to complete
	go func() {
		wg.Wait()
		close(resultChan)
	}()

	// Collect results
	var results []*ScanResult
	var errors []error
	var executionResults []*ExecutionResult

	for execResult := range resultChan {
		executionResults = append(executionResults, execResult)

		if execResult.Error != nil {
			slog.WarnContext(ctx, "scanner failed", "component", "executor", "scanner", execResult.Scanner.Name(), "error", execResult.Error)
			errors = append(errors, execResult.Error)

			// If FailFast is enabled, cancel remaining scanners
			if request.Options.FailFast {
				cancel()
				break
			}
		} else {
			slog.DebugContext(ctx, "scanner completed", "component", "executor", "scanner", execResult.Scanner.Name(),
				"vulnerability_count", len(execResult.Result.Vulnerabilities), "duration", execResult.Duration)
			results = append(results, execResult.Result)
		}
	}

	// Log execution summary
	e.logExecutionSummary(executionResults)

	// Check if we have any results
	if len(results) == 0 && len(errors) > 0 {
		if !request.Options.SkipUnavailable {
			return nil, fmt.Errorf("all scanners failed: %v", errors)
		}
	}

	// Keep a marker for failed scanners so partial failures are not reported as clean scans
	if len(results) > 0 {
		for _, execResult := range executionResults {
			if execResult.Error != nil {
				results = append(results, &ScanResult{
					ScannerName:  execResult.Scanner.Name(),
					ArtifactType: request.ArtifactType,
					Metadata:     map[string]interface{}{ScanErrorMetadataKey: execResult.Error.Error()},
				})
			}
		}
	}

	return results, nil
}

// executeSingleScanner executes a single scanner with proper error handling
func (e *ParallelExecutor) executeSingleScanner(ctx context.Context, index int, scanner Scanner, request *ScanRequest, resultChan chan<- *ExecutionResult) {
	startTime := time.Now()

	slog.DebugContext(ctx, "starting scanner", "component", "executor", "index", index, "scanner", scanner.Name(), "artifact_type", request.ArtifactType)

	execResult := &ExecutionResult{
		Scanner:   scanner,
		StartTime: startTime,
	}

	// Check if scanner is available
	if !scanner.IsAvailable() {
		execResult.Error = fmt.Errorf("scanner %s is not available", scanner.Name())
		execResult.EndTime = time.Now()
		execResult.Duration = execResult.EndTime.Sub(execResult.StartTime)
		resultChan <- execResult
		return
	}

	// Execute scanner with retry logic
	maxRetries := request.Options.RetryCount
	if maxRetries == 0 {
		maxRetries = 1 // At least one attempt
	}

	var lastError error
	for attempt := 1; attempt <= maxRetries; attempt++ {
		if attempt > 1 {
			slog.InfoContext(ctx, "retrying scanner", "component", "executor", "scanner", scanner.Name(), "attempt", attempt, "max_retries", maxRetries)
		}

		// Create a timeout context for this specific scanner
		timeout := DefaultScannerTimeout
		if t, ok := request.ScannerTimeouts[scanner.Name()]; ok && t > 0 {
			timeout = t
		}
		scanCtx, scanCancel := context.WithTimeout(ctx, timeout)

		var result *ScanResult
		var err error

		// Try ScanWithMetadata if the scanner supports it
		if metadataScanner, ok := scanner.(interface {
			ScanWithMetadata(context.Context, string, string, map[string]interface{}) (*ScanResult, error)
		}); ok && request.ArtifactMetadata != nil {
			slog.DebugContext(ctx, "scanning with metadata", "component", "executor", "scanner", scanner.Name())
			result, err = metadataScanner.ScanWithMetadata(scanCtx, request.ArtifactPath, request.ArtifactType, request.ArtifactMetadata)
		} else {
			if request.ArtifactMetadata != nil {
				slog.DebugContext(ctx, "scanner does not accept metadata, scanning without it", "component", "executor", "scanner", scanner.Name())
			}
			result, err = scanner.Scan(scanCtx, request.ArtifactPath, request.ArtifactType)
		}
		scanCancel()

		if err == nil {
			execResult.Result = result
			execResult.EndTime = time.Now()
			execResult.Duration = execResult.EndTime.Sub(execResult.StartTime)
			resultChan <- execResult
			return
		}

		lastError = err

		// Check if context was cancelled (no point in retrying)
		if ctx.Err() != nil {
			break
		}

		// Wait before retry (exponential backoff)
		if attempt < maxRetries {
			retryDelay := time.Duration(attempt) * 500 * time.Millisecond
			select {
			case <-ctx.Done():
				lastError = ctx.Err()
				break
			case <-time.After(retryDelay):
				continue
			}
		}
	}

	execResult.Error = fmt.Errorf("scanner %s failed after %d attempts: %w", scanner.Name(), maxRetries, lastError)
	execResult.EndTime = time.Now()
	execResult.Duration = execResult.EndTime.Sub(execResult.StartTime)
	resultChan <- execResult
}

// logExecutionSummary logs a summary of the execution results
func (e *ParallelExecutor) logExecutionSummary(results []*ExecutionResult) {
	successful := 0
	failed := 0
	totalVulns := 0
	totalDuration := time.Duration(0)

	for _, result := range results {
		if result.Error != nil {
			failed++
		} else {
			successful++
			if result.Result != nil {
				totalVulns += len(result.Result.Vulnerabilities)
			}
		}
		totalDuration += result.Duration
	}

	slog.Info("scanner execution summary", "component", "executor", "successful", successful, "failed", failed,
		"vulnerability_count", totalVulns, "total_duration", totalDuration)

	// Log individual scanner performance
	for _, result := range results {
		if result.Error != nil {
			slog.Debug("scanner result", "component", "executor", "scanner", result.Scanner.Name(), "status", "failed",
				"duration", result.Duration, "error", result.Error)
			continue
		}
		vulns := 0
		if result.Result != nil {
			vulns = len(result.Result.Vulnerabilities)
		}
		slog.Debug("scanner result", "component", "executor", "scanner", result.Scanner.Name(), "status", "success",
			"duration", result.Duration, "vulnerability_count", vulns)
	}
}
