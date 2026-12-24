package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
)

// TruffleHogScanner implements secret detection using TruffleHog
type TruffleHogScanner struct {
	trufflehogPath string
}

func NewTruffleHogScanner() *TruffleHogScanner {
	return &TruffleHogScanner{
		trufflehogPath: "trufflehog",
	}
}

func (s *TruffleHogScanner) Name() string {
	return "TruffleHog Secret Scanner"
}

func (s *TruffleHogScanner) SupportedTypes() []string {
	return []string{"generic", "docker", "git", "archive"}
}

func (s *TruffleHogScanner) IsAvailable() bool {
	_, err := exec.LookPath(s.trufflehogPath)
	return err == nil
}

func (s *TruffleHogScanner) Supports(artifactType string) bool {
	supportedTypes := s.SupportedTypes()
	for _, t := range supportedTypes {
		if t == artifactType {
			return true
		}
	}
	return false
}

func (s *TruffleHogScanner) Scan(ctx context.Context, artifactPath string, artifactType string) (*ScanResult, error) {
	return s.ScanWithMetadata(ctx, artifactPath, artifactType, nil)
}

// ScanWithMetadata performs scanning with artifact metadata for better reporting
func (s *TruffleHogScanner) ScanWithMetadata(ctx context.Context, artifactPath string, artifactType string, metadata map[string]interface{}) (*ScanResult, error) {
	startTime := time.Now()

	// Findings name the uploaded file. Keep this local: scans run concurrently on one scanner.
	original := originalFilename(metadata)
	if original == "" {
		slog.DebugContext(ctx, "trufflehog metadata has no original filename", "has_metadata", metadata != nil)
	}

	// TruffleHog filesystem scan with JSON output
	// In v3.63+, findings go to stdout, summary goes to stderr
	args := []string{
		"filesystem",
		"--json",
		"--no-update",
		"--no-filter-unverified", // Show all unverified results, not just first per chunk
	}
	verify := VerifySecrets()
	if !verify {
		args = append(args, "--no-verification")
	}
	args = append(args, artifactPath)

	cmd := toolenv.Command(ctx, s.trufflehogPath, args...)

	// Capture both stdout (findings) and stderr (summary) separately
	var stdout, stderr []byte
	var err error

	stdoutPipe, _ := cmd.StdoutPipe()
	stderrPipe, _ := cmd.StderrPipe()

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("trufflehog command failed to start: %w", err)
	}

	// Read stdout (actual findings in JSON)
	stdout, _ = io.ReadAll(stdoutPipe)
	// Read stderr (summary/logs)
	stderr, _ = io.ReadAll(stderrPipe)

	err = cmd.Wait()

	// Output sizes only: stdout carries the secret findings themselves.
	slog.DebugContext(ctx, "trufflehog command finished", "stdout_bytes", len(stdout), "stderr_bytes", len(stderr), "error", err)

	// TruffleHog returns exit code 183 if results are found (with --fail flag)
	// Without --fail, it returns 0 even with findings
	if err != nil {
		return nil, fmt.Errorf("trufflehog command failed: %w, stderr: %s", err, string(stderr))
	}

	vulnerabilities, err := s.parseTruffleHogOutput(stdout, original, verify)
	if err != nil {
		return nil, fmt.Errorf("failed to parse trufflehog output: %w", err)
	}

	summary := calculateSummary(vulnerabilities)
	duration := time.Since(startTime).Seconds()

	return &ScanResult{
		ScannerName:     s.Name(),
		ScannerVersion:  s.getVersion(),
		ArtifactType:    artifactType,
		Vulnerabilities: vulnerabilities,
		Summary:         summary,
		ScanDuration:    duration,
		Metadata: map[string]interface{}{
			"scan_type": "secret_detection",
			"tool":      "trufflehog",
		},
	}, nil
}

func (s *TruffleHogScanner) getVersion() string {
	cmd := toolenv.Command(context.Background(), s.trufflehogPath, "--version")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "unknown"
	}
	return string(output)
}

// extractComponentName returns the uploaded file's name when known, otherwise a meaningful
// name taken from the scanned path.
func (s *TruffleHogScanner) extractComponentName(filePath, original string) string {
	// Handle empty or missing file path
	if filePath == "" {
		return "Artifact Content"
	}

	if original != "" {
		return original
	}

	// If it's a temp path like /app/storage/temp/artifact-37-40, return generic name
	if len(filePath) > 20 && (filePath[:20] == "/app/storage/temp/ar" ||
		(len(filePath) > 15 && filePath[:15] == "/app/storage/te") ||
		(len(filePath) > 5 && filePath[:5] == "/tmp/")) {
		return "Temporary Artifact File"
	}

	// Extract filename from path for more specific identification
	lastSlash := -1
	for i := len(filePath) - 1; i >= 0; i-- {
		if filePath[i] == '/' {
			lastSlash = i
			break
		}
	}

	if lastSlash >= 0 && lastSlash < len(filePath)-1 {
		filename := filePath[lastSlash+1:]
		if filename != "" {
			// Common file types that might contain secrets
			if len(filename) > 4 {
				ext := filename[len(filename)-4:]
				switch ext {
				case ".pem", ".key", ".crt":
					return "Certificate/Key File"
				case ".env", ".cfg", ".ini":
					return "Configuration File"
				case ".yml", "yaml":
					return "YAML Config"
				case ".xml", "json":
					return "Structured Data File"
				}
			}

			// Check for common secret-containing filenames
			if filename == "id_rsa" || filename == "id_dsa" || filename == "id_ed25519" {
				return "SSH Private Key"
			}
			if filename == ".env" || filename == "environment" {
				return "Environment File"
			}
			if filename == "docker-compose.yml" || filename == "dockerfile" {
				return "Docker Configuration"
			}

			return filename
		}
	}

	return filePath
}

// VerifySecrets reports whether TruffleHog may try the secrets it finds, by
// logging in with them at the service they belong to. Off unless
// SCAN_VERIFY_SECRETS is true: it sends credentials found in artifacts to
// third parties, and uses accounts whose owners did not ask for it.
func VerifySecrets() bool {
	on, _ := strconv.ParseBool(strings.TrimSpace(os.Getenv("SCAN_VERIFY_SECRETS")))
	return on
}

// TruffleHogResult represents TruffleHog JSON output
type TruffleHogResult struct {
	SourceMetadata TruffleHogSource       `json:"SourceMetadata"`
	SourceID       int64                  `json:"SourceID"`
	SourceType     int                    `json:"SourceType"`
	SourceName     string                 `json:"SourceName"`
	DetectorType   int                    `json:"DetectorType"`
	DetectorName   string                 `json:"DetectorName"`
	Verified       bool                   `json:"Verified"`
	Raw            string                 `json:"Raw"`
	RawV2          string                 `json:"RawV2"`
	Redacted       string                 `json:"Redacted"`
	ExtraData      map[string]interface{} `json:"ExtraData"`
}

type TruffleHogSource struct {
	Data TruffleHogData `json:"Data"`
}

type TruffleHogData struct {
	Filesystem TruffleHogFilesystem `json:"Filesystem"`
}

type TruffleHogFilesystem struct {
	File string `json:"file"`
	Line int64  `json:"line"`
}

func (s *TruffleHogScanner) parseTruffleHogOutput(output []byte, original string, checked bool) ([]Vulnerability, error) {
	// TruffleHog outputs one JSON object per line
	lines := make([]string, 0)
	currentLine := ""

	for _, b := range output {
		if b == '\n' {
			if currentLine != "" {
				lines = append(lines, currentLine)
				currentLine = ""
			}
		} else {
			currentLine += string(b)
		}
	}
	if currentLine != "" {
		lines = append(lines, currentLine)
	}

	var vulnerabilities []Vulnerability

	for idx, line := range lines {
		if line == "" {
			continue
		}

		var result TruffleHogResult
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			// The line itself is not logged: it can contain a detected secret.
			slog.Warn("trufflehog output line could not be parsed", "line_index", idx, "error", err)
			continue // Skip malformed lines
		}

		// Determine severity based on verification and detector type
		severity := "MEDIUM"
		if result.Verified {
			severity = "HIGH"
		}

		// Get detector name, fallback to "Unknown" if empty
		detectorName := result.DetectorName
		if detectorName == "" {
			detectorName = "Unknown Secret Type"
		}

		// Create vulnerability ID for secrets
		vulnID := fmt.Sprintf("SECRET-%s-%d", detectorName, idx)

		// Extract file path and line number
		filePath := result.SourceMetadata.Data.Filesystem.File
		lineNumber := result.SourceMetadata.Data.Filesystem.Line

		componentName := s.extractComponentName(filePath, original)

		// Format line information
		lineInfo := fmt.Sprintf("Line %d", lineNumber)
		if lineNumber == 0 {
			lineInfo = "Unknown line"
		}

		// Create more detailed description using componentName (readable filename)
		description := fmt.Sprintf("Potential %s secret detected. ", detectorName)
		if componentName != "" {
			description += fmt.Sprintf("Found in: %s (line %d). ", componentName, lineNumber)
		}
		if checked {
			description += fmt.Sprintf("Verified: %v", result.Verified)
		} else {
			description += "Not checked whether it is still valid"
		}

		// Add redacted snippet if available
		if result.Redacted != "" {
			description += fmt.Sprintf(". Redacted value: %s", result.Redacted)
		}

		vulnerability := Vulnerability{
			ID:          vulnID,
			Severity:    severity,
			Title:       fmt.Sprintf("%s Secret Found", detectorName),
			Description: description,
			Package:     componentName,
			Version:     lineInfo,
			CVSS:        0, // Secrets don't have CVSS scores
			References:  []string{},
		}

		vulnerabilities = append(vulnerabilities, vulnerability)
	}

	return vulnerabilities, nil
}
