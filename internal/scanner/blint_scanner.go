package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
)

const blintScannerName = "OWASP BlInt"

// BlintScanner analyzes binary hardening properties; it is not a CVE scanner.
type BlintScanner struct {
	blintPath string
}

func NewBlintScanner() *BlintScanner {
	return &BlintScanner{blintPath: "blint"}
}

func (s *BlintScanner) Name() string { return blintScannerName }

func (s *BlintScanner) SupportedTypes() []string {
	return []string{"generic", "firmware", "ota", "sdk", "fpga"}
}

func (s *BlintScanner) IsAvailable() bool {
	_, err := exec.LookPath(s.blintPath)
	return err == nil
}

func (s *BlintScanner) Supports(artifactType string) bool {
	for _, supported := range s.SupportedTypes() {
		if supported == artifactType {
			return true
		}
	}
	return false
}

func (s *BlintScanner) Scan(ctx context.Context, artifactPath string, artifactType string) (*ScanResult, error) {
	return s.ScanWithMetadata(ctx, artifactPath, artifactType, nil)
}

func (s *BlintScanner) ScanWithMetadata(ctx context.Context, artifactPath string, artifactType string, metadata map[string]interface{}) (*ScanResult, error) {
	start := time.Now()

	// Source code, scripts and configs hold no binary to analyze
	if isPlainText(artifactPath) {
		return &ScanResult{
			ScannerName:     s.Name(),
			ArtifactType:    artifactType,
			Vulnerabilities: []Vulnerability{},
			ScanDuration:    time.Since(start).Seconds(),
			Metadata: map[string]interface{}{
				"skipped":     true,
				"skip_reason": "Text file - Blint analyzes compiled binaries",
			},
		}, nil
	}

	original := originalFilename(metadata)
	artifactPath, cleanup, err := stageForBlint(artifactPath, original)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	reportDir, err := os.MkdirTemp("", "securestor-blint-")
	if err != nil {
		return nil, fmt.Errorf("create Blint report directory: %w", err)
	}
	defer os.RemoveAll(reportDir)

	cmd := toolenv.Command(ctx, s.blintPath, "-i", artifactPath, "-o", reportDir, "--no-banner")
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("run Blint: %w", err)
	}

	coverageData, err := os.ReadFile(filepath.Join(reportDir, "analysis-coverage.json"))
	if err != nil {
		return nil, fmt.Errorf("read Blint coverage: %w", err)
	}
	var coverage struct {
		Units *struct {
			Attempted int `json:"attempted"`
			Succeeded int `json:"succeeded"`
			Failed    int `json:"failed"`
			Skipped   int `json:"skipped"`
		} `json:"units"`
	}
	if err := json.Unmarshal(coverageData, &coverage); err != nil {
		return nil, fmt.Errorf("parse Blint coverage: %w", err)
	}
	if coverage.Units == nil || coverage.Units.Attempted == 0 || coverage.Units.Succeeded != coverage.Units.Attempted || coverage.Units.Failed != 0 || coverage.Units.Skipped != 0 {
		return nil, fmt.Errorf("Blint did not fully analyze the input; it may not be a supported binary")
	}

	var vulnerabilities []Vulnerability
	findingsData, err := os.ReadFile(filepath.Join(reportDir, "findings.json"))
	if err == nil {
		var report struct {
			Findings *[]struct {
				ID          string `json:"id"`
				Title       string `json:"title"`
				Description string `json:"description"`
				Severity    string `json:"severity"`
				ExeName     string `json:"exe_name"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(findingsData, &report); err != nil {
			return nil, fmt.Errorf("parse Blint findings: %w", err)
		}
		if report.Findings == nil {
			return nil, fmt.Errorf("invalid Blint findings report")
		}
		for _, finding := range *report.Findings {
			if finding.ID == "" {
				return nil, fmt.Errorf("invalid Blint finding: missing ID")
			}
			vulnerabilities = append(vulnerabilities, Vulnerability{
				ID:          finding.ID,
				Severity:    normalizeSeverity(finding.Severity),
				Title:       finding.Title,
				Description: finding.Description,
				Package:     blintComponent(finding.ExeName, artifactPath, original),
			})
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read Blint findings: %w", err)
	}

	return &ScanResult{
		ScannerName:     s.Name(),
		ArtifactType:    artifactType,
		Vulnerabilities: vulnerabilities,
		Summary:         calculateSummary(vulnerabilities),
		ScanDuration:    time.Since(start).Seconds(),
		Metadata:        map[string]interface{}{"analyzed_units": coverage.Units.Succeeded},
	}, nil
}

// blintComponent replaces the server's temp path, which Blint reports for a plain binary,
// with the uploaded file's name. Binaries inside app packages keep Blint's member name.
func blintComponent(exeName, scannedPath, original string) string {
	rest, ok := strings.CutPrefix(exeName, scannedPath)
	if !ok {
		return exeName
	}
	if original == "" {
		original = filepath.Base(scannedPath)
	}
	return original + rest
}
