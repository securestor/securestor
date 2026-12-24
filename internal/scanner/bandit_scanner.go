package scanner

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
)

// BanditScanner implements Python code security scanning using Bandit
type BanditScanner struct {
	banditPath string
}

func NewBanditScanner() *BanditScanner {
	return &BanditScanner{
		banditPath: "bandit", // assumes bandit is in PATH
	}
}

func (s *BanditScanner) Name() string {
	return "Bandit"
}

func (s *BanditScanner) SupportedTypes() []string {
	return []string{"python", "pypi", "wheel", "sdist"}
}

func (s *BanditScanner) IsAvailable() bool {
	// First try to find bandit in PATH
	_, err := exec.LookPath(s.banditPath)
	if err == nil {
		return true
	}

	// If not found, try using python3 -m bandit
	cmd := toolenv.Command(context.Background(), "python3", "-m", "bandit", "--help")
	err = cmd.Run()
	return err == nil
}

func (s *BanditScanner) Supports(artifactType string) bool {
	supportedTypes := s.SupportedTypes()
	for _, t := range supportedTypes {
		if t == artifactType {
			return true
		}
	}
	return false
}

func (s *BanditScanner) Scan(ctx context.Context, artifactPath string, artifactType string) (*ScanResult, error) {
	slog.DebugContext(ctx, "bandit scan starting", "artifact_path", artifactPath, "artifact_type", artifactType)
	startTime := time.Now()

	// Determine scan target - for Python packages, extract and scan contents
	scanTarget := artifactPath
	var tempDir string
	var cleanup func()

	// For Python packages (tar.gz, whl), extract first
	if strings.HasSuffix(artifactPath, ".tar.gz") || strings.HasSuffix(artifactPath, ".whl") || artifactType == "pypi" {
		var err error
		tempDir, err = s.extractPythonPackage(artifactPath)
		if err != nil {
			slog.ErrorContext(ctx, "bandit python package extraction failed", "artifact_path", artifactPath, "error", err)
			return nil, fmt.Errorf("failed to extract Python package: %w", err)
		}
		scanTarget = tempDir

		// Count extracted files for diagnostics
		var fileCount, pyFileCount int
		err = filepath.Walk(tempDir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if !info.IsDir() {
				fileCount++
				if strings.HasSuffix(path, ".py") {
					pyFileCount++
				}
			}
			return nil
		})
		if err != nil {
			slog.WarnContext(ctx, "bandit could not walk extracted package", "temp_dir", tempDir, "error", err)
		}
		slog.DebugContext(ctx, "bandit extracted python package", "temp_dir", tempDir, "file_count", fileCount, "python_file_count", pyFileCount)

		cleanup = func() {
			os.RemoveAll(tempDir)
		}
		defer cleanup()
	}

	// Try to run bandit - first via PATH, then via python module
	var cmd *exec.Cmd
	if _, err := exec.LookPath(s.banditPath); err == nil {
		// Bandit available in PATH
		slog.DebugContext(ctx, "bandit using binary from path", "bandit_path", s.banditPath)
		cmd = toolenv.Command(ctx, s.banditPath, "-r", scanTarget, "-f", "json", "--exit-zero")
	} else {
		// Use python3 -m bandit
		slog.DebugContext(ctx, "bandit using python3 module")
		cmd = toolenv.Command(ctx, "python3", "-m", "bandit", "-r", scanTarget, "-f", "json", "--exit-zero")
	}

	output, err := cmd.CombinedOutput()
	slog.DebugContext(ctx, "bandit command finished", "output_bytes", len(output), "error", err)

	if err != nil {
		return nil, fmt.Errorf("bandit command failed: %w, output: %s", err, string(output))
	}

	vulnerabilities, err := s.parseBanditOutput(output)
	if err != nil {
		slog.ErrorContext(ctx, "bandit output parse failed", "output_bytes", len(output), "error", err)
		return nil, fmt.Errorf("failed to parse bandit output: %w", err)
	}

	slog.DebugContext(ctx, "bandit parsed vulnerabilities", "vulnerability_count", len(vulnerabilities))

	summary := calculateSummary(vulnerabilities)
	duration := time.Since(startTime).Seconds()

	return &ScanResult{
		ScannerName:     s.Name(),
		ScannerVersion:  s.getVersion(),
		ArtifactType:    artifactType,
		Vulnerabilities: vulnerabilities,
		Summary:         summary,
		ScanDuration:    duration,
	}, nil
}

func (s *BanditScanner) parseBanditOutput(output []byte) ([]Vulnerability, error) {
	// Filter out log lines before JSON - Bandit outputs log messages that break JSON parsing
	outputStr := string(output)

	// Find the first occurrence of '{' which should be the start of JSON
	jsonStart := strings.Index(outputStr, "{")
	if jsonStart == -1 {
		return nil, fmt.Errorf("no JSON found in bandit output")
	}

	// Extract only the JSON part
	jsonOutput := outputStr[jsonStart:]

	var banditResult struct {
		Results []struct {
			TestID          string `json:"test_id"`
			TestName        string `json:"test_name"`
			IssueText       string `json:"issue_text"`
			IssueSeverity   string `json:"issue_severity"`
			IssueConfidence string `json:"issue_confidence"`
			Filename        string `json:"filename"`
			LineNumber      int    `json:"line_number"`
			Code            string `json:"code"`
			MoreInfo        string `json:"more_info"`
			IssueCWE        struct {
				ID   int    `json:"id"`
				Link string `json:"link"`
			} `json:"issue_cwe"`
		} `json:"results"`
		Metrics struct {
			Total struct {
				ConfidenceHigh   int `json:"CONFIDENCE.HIGH"`
				ConfidenceMedium int `json:"CONFIDENCE.MEDIUM"`
				ConfidenceLow    int `json:"CONFIDENCE.LOW"`
				SeverityHigh     int `json:"SEVERITY.HIGH"`
				SeverityMedium   int `json:"SEVERITY.MEDIUM"`
				SeverityLow      int `json:"SEVERITY.LOW"`
			} `json:"_totals"`
		} `json:"metrics"`
	}

	if err := json.Unmarshal([]byte(jsonOutput), &banditResult); err != nil {
		return nil, fmt.Errorf("failed to parse bandit JSON output: %w", err)
	}

	var vulnerabilities []Vulnerability
	for _, result := range banditResult.Results {
		severity := strings.ToUpper(result.IssueSeverity)

		// Create vulnerability ID combining test ID with CWE if available
		vulnID := result.TestID
		if result.IssueCWE.ID != 0 {
			vulnID = fmt.Sprintf("%s-CWE-%d", result.TestID, result.IssueCWE.ID)
		}

		vuln := Vulnerability{
			ID:          vulnID,
			Severity:    severity,
			Title:       result.TestName,
			Description: result.IssueText,
			Package:     extractPackageFromPath(result.Filename),
			Version:     "unknown",
			References: []string{
				result.MoreInfo,
				result.IssueCWE.Link,
			},
			CVSS: s.severityToScore(severity),
		}

		vulnerabilities = append(vulnerabilities, vuln)
	}

	return vulnerabilities, nil
}

// extractPackageFromPath attempts to extract a package name from file path
func extractPackageFromPath(filePath string) string {
	// Extract just the directory or file name without full path
	parts := strings.Split(filePath, "/")
	if len(parts) > 0 {
		fileName := parts[len(parts)-1]
		// Remove file extension if present
		if strings.Contains(fileName, ".") {
			return strings.Split(fileName, ".")[0]
		}
		return fileName
	}
	return "unknown"
}

// severityToScore converts Bandit severity to CVSS-like score
func (s *BanditScanner) severityToScore(severity string) float64 {
	switch strings.ToUpper(severity) {
	case "HIGH":
		return 7.5
	case "MEDIUM":
		return 5.0
	case "LOW":
		return 2.5
	default:
		return 0.0
	}
}

func (s *BanditScanner) getVersion() string {
	// Try bandit --version first
	if _, err := exec.LookPath(s.banditPath); err == nil {
		cmd := toolenv.Command(context.Background(), s.banditPath, "--version")
		if output, err := cmd.Output(); err == nil {
			return strings.TrimSpace(string(output))
		}
	}

	// Fallback to python3 -m bandit --version
	cmd := toolenv.Command(context.Background(), "python3", "-m", "bandit", "--version")
	if output, err := cmd.Output(); err == nil {
		return strings.TrimSpace(string(output))
	}

	return "unknown"
}

// extractPythonPackage extracts a Python package (tar.gz or whl) to a temporary directory for scanning
func (s *BanditScanner) extractPythonPackage(packagePath string) (string, error) {
	// Create temporary directory
	tempDir, err := os.MkdirTemp("", "bandit-scan-")
	if err != nil {
		return "", err
	}

	// Check file type by reading magic bytes instead of just relying on extension
	file, err := os.Open(packagePath)
	if err != nil {
		slog.Warn("bandit could not open package for type detection", "package_path", packagePath, "error", err)
		return tempDir, nil
	}
	defer file.Close()

	// Read first few bytes to detect file type
	magic := make([]byte, 10)
	n, err := file.Read(magic)
	if err != nil && n == 0 {
		slog.Warn("bandit could not read package magic bytes", "package_path", packagePath, "error", err)
		return tempDir, nil
	}

	// Check for gzip magic bytes (1f 8b)
	isGzip := n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b
	// Check for ZIP magic bytes (50 4b) for .whl files
	isZip := n >= 2 && magic[0] == 0x50 && magic[1] == 0x4b

	// Handle .whl files (which are ZIP archives) or files with ZIP magic
	if strings.HasSuffix(packagePath, ".whl") || isZip {
		slog.Debug("bandit extracting package as zip", "package_path", packagePath)
		return s.extractZipPackage(packagePath, tempDir)
	}

	// Handle .tar.gz files or files with gzip magic
	if strings.HasSuffix(packagePath, ".tar.gz") || isGzip {
		slog.Debug("bandit extracting package as tar.gz", "package_path", packagePath)
		return s.extractTarGzPackage(packagePath, tempDir)
	}

	slog.Warn("bandit found no extraction method for package, it is neither gzip nor zip", "package_path", packagePath)
	return tempDir, nil
}

// extractTarGzPackage extracts a .tar.gz file to the specified directory
func (s *BanditScanner) extractTarGzPackage(packagePath, destDir string) (string, error) {
	file, err := os.Open(packagePath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	gzReader, err := gzip.NewReader(file)
	if err != nil {
		return "", err
	}
	defer gzReader.Close()

	tarReader := tar.NewReader(gzReader)
	extractedFiles := 0

	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}

		targetPath := filepath.Join(destDir, header.Name)

		// Ensure we don't extract outside the destination directory (path traversal protection)
		if !strings.HasPrefix(targetPath, filepath.Clean(destDir)+string(os.PathSeparator)) {
			continue
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, 0755); err != nil {
				return "", err
			}
		case tar.TypeReg:
			// Ensure parent directory exists
			if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
				return "", err
			}

			file, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY, os.FileMode(header.Mode))
			if err != nil {
				return "", err
			}

			_, err = io.Copy(file, tarReader)
			file.Close()
			if err != nil {
				return "", err
			}
			extractedFiles++
		}
	}

	slog.Debug("bandit tar.gz extraction complete", "files_extracted", extractedFiles)
	return destDir, nil
}

// extractZipPackage extracts a .whl (ZIP) file to the specified directory
func (s *BanditScanner) extractZipPackage(packagePath, destDir string) (string, error) {
	// For now, use unzip command if available
	cmd := toolenv.Command(context.Background(), "unzip", "-q", packagePath, "-d", destDir)
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("failed to extract wheel file: %w", err)
	}
	return destDir, nil
}
