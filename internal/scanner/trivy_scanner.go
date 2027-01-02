package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
)

// TrivyScanner implements OS and container scanning using Trivy
type TrivyScanner struct {
	trivyPath string
}

func NewTrivyScanner() *TrivyScanner {
	return &TrivyScanner{
		trivyPath: "trivy",
	}
}

func (s *TrivyScanner) Name() string {
	return "Trivy OS/Container Scanner"
}

func (s *TrivyScanner) SupportedTypes() []string {
	return []string{"docker", "generic", "maven", "npm", "pypi"}
}

func (s *TrivyScanner) IsAvailable() bool {
	_, err := exec.LookPath(s.trivyPath)
	return err == nil
}

func (s *TrivyScanner) Supports(artifactType string) bool {
	supportedTypes := s.SupportedTypes()
	for _, t := range supportedTypes {
		if t == artifactType {
			return true
		}
	}
	return false
}

func (s *TrivyScanner) Scan(ctx context.Context, artifactPath string, artifactType string) (*ScanResult, error) {
	startTime := time.Now()

	// "trivy fs" does not unpack image layers, so saved Docker images need image mode
	scanType := "filesystem"
	args := []string{
		"fs", // Filesystem scan
		"--format", "json",
		"--severity", "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
		"--quiet", // Suppress progress messages and logs
		artifactPath,
	}
	if artifactType == "docker" && isTarArchive(artifactPath) {
		scanType = "image"
		args = []string{
			"image",
			"--input", artifactPath,
			"--format", "json",
			"--severity", "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
			"--quiet",
		}
	}
	if LimitsOf(ctx) != (Limits{}) {
		args = append(args, "--offline-scan") // a POM names the servers that Trivy would ask
	}
	cmd := toolenv.Command(ctx, s.trivyPath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("trivy timed out (%v); the vulnerability DB may still be downloading, stderr: %s", ctx.Err(), stderr.String())
		}
		return nil, fmt.Errorf("trivy command failed: %w, stderr: %s", err, stderr.String())
	}
	// Only stdout carries the JSON report; stderr holds logs
	output := stdout.Bytes()

	slog.DebugContext(ctx, "trivy command finished", "output_bytes", len(output))

	vulnerabilities, err := s.parseTrivyOutput(output)
	if err != nil {
		return nil, fmt.Errorf("failed to parse trivy output: %w", err)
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
			"scan_type": scanType,
			"tool":      "trivy",
		},
	}, nil
}

// decodeFirstJSONObject decodes the first top-level JSON object in data, ignoring any
// leading log lines and trailing content. A top-level object starts at column 0.
func decodeFirstJSONObject(data []byte, v interface{}) error {
	start := 0
	if !bytes.HasPrefix(data, []byte("{")) {
		i := bytes.Index(data, []byte("\n{"))
		if i < 0 {
			return fmt.Errorf("no JSON object found in output")
		}
		start = i + 1
	}
	return json.NewDecoder(bytes.NewReader(data[start:])).Decode(v)
}

// isTarArchive reports whether the file has a tar header ("ustar" magic at offset 257)
func isTarArchive(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	header := make([]byte, 262)
	if _, err := io.ReadFull(f, header); err != nil {
		return false
	}
	return string(header[257:262]) == "ustar"
}

func (s *TrivyScanner) getVersion() string {
	cmd := toolenv.Command(context.Background(), s.trivyPath, "--version")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "unknown"
	}
	return string(output)
}

// TrivyResult represents Trivy JSON output structure
type TrivyResult struct {
	SchemaVersion int           `json:"SchemaVersion"`
	ArtifactName  string        `json:"ArtifactName"`
	ArtifactType  string        `json:"ArtifactType"`
	Results       []TrivyTarget `json:"Results"`
}

type TrivyTarget struct {
	Target          string               `json:"Target"`
	Class           string               `json:"Class"`
	Type            string               `json:"Type"`
	Vulnerabilities []TrivyVulnerability `json:"Vulnerabilities"`
}

type TrivyVulnerability struct {
	VulnerabilityID  string                 `json:"VulnerabilityID"`
	PkgName          string                 `json:"PkgName"`
	PkgPath          string                 `json:"PkgPath"`
	InstalledVersion string                 `json:"InstalledVersion"`
	FixedVersion     string                 `json:"FixedVersion"`
	Severity         string                 `json:"Severity"`
	Title            string                 `json:"Title"`
	Description      string                 `json:"Description"`
	References       []string               `json:"References"`
	CVSS             map[string]interface{} `json:"CVSS"`
}

func (s *TrivyScanner) parseTrivyOutput(output []byte) ([]Vulnerability, error) {
	var result TrivyResult
	if err := decodeFirstJSONObject(output, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal trivy JSON: %w", err)
	}

	var vulnerabilities []Vulnerability

	for _, target := range result.Results {
		for _, vuln := range target.Vulnerabilities {
			// Extract CVSS score
			var cvssScore float64
			if vuln.CVSS != nil {
				if nvd, ok := vuln.CVSS["nvd"].(map[string]interface{}); ok {
					if v3, ok := nvd["V3Score"].(float64); ok {
						cvssScore = v3
					} else if v2, ok := nvd["V2Score"].(float64); ok {
						cvssScore = v2
					}
				}
			}

			vulnerability := Vulnerability{
				ID:          vuln.VulnerabilityID,
				CVE:         ExtractCVE(vuln.VulnerabilityID),
				Severity:    normalizeSeverity(vuln.Severity),
				Title:       vuln.Title,
				Description: vuln.Description,
				Package:     vuln.PkgName,
				Version:     vuln.InstalledVersion,
				FixedIn:     vuln.FixedVersion,
				CVSS:        cvssScore,
				References:  vuln.References,
			}

			vulnerabilities = append(vulnerabilities, vulnerability)
		}
	}

	return vulnerabilities, nil
}
