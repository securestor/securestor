package scanner

import (
	"bytes"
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

// OSVScanner implements SBOM-based vulnerability scanning using OSV-Scanner
type OSVScanner struct {
	osvPath string
}

func NewOSVScanner() *OSVScanner {
	return &OSVScanner{
		osvPath: "osv-scanner",
	}
}

func (s *OSVScanner) Name() string {
	return "OSV-Scanner (SBOM-based CVE)"
}

func (s *OSVScanner) SupportedTypes() []string {
	return []string{"sbom", "generic", "maven", "npm", "pypi", "docker"}
}

func (s *OSVScanner) IsAvailable() bool {
	_, err := exec.LookPath(s.osvPath)
	return err == nil
}

func (s *OSVScanner) Supports(artifactType string) bool {
	supportedTypes := s.SupportedTypes()
	for _, t := range supportedTypes {
		if t == artifactType {
			return true
		}
	}
	return false
}

func (s *OSVScanner) Scan(ctx context.Context, artifactPath string, artifactType string) (*ScanResult, error) {
	return s.ScanWithMetadata(ctx, artifactPath, artifactType, nil)
}

func (s *OSVScanner) ScanWithMetadata(ctx context.Context, artifactPath string, artifactType string, metadata map[string]interface{}) (*ScanResult, error) {
	startTime := time.Now()

	// OSV-Scanner requires dependency manifests/lock files, not binary artifacts
	// Check if this is a supported file type
	if !s.isValidLockFile(artifactPath) {
		// Return empty result for binary artifacts - this is expected behavior
		return &ScanResult{
			ScannerName:     s.Name(),
			ScannerVersion:  s.getVersion(),
			ArtifactType:    artifactType,
			Vulnerabilities: []Vulnerability{},
			Summary:         VulnerabilitySummary{},
			ScanDuration:    time.Since(startTime).Seconds(),
			Metadata: map[string]interface{}{
				"scan_type":   "osv",
				"skipped":     true,
				"skip_reason": "Binary artifact - OSV-Scanner requires dependency manifests (package-lock.json, pom.xml, requirements.txt, etc.)",
			},
		}, nil
	}

	if !LimitsOf(ctx).Online("osv-scanner") {
		return nil, errOffline
	}

	// OSV-Scanner with JSON output
	args := []string{
		"--format", "json",
		"--lockfile", artifactPath,
	}

	cmd := toolenv.Command(ctx, s.osvPath, args...)
	// The report goes to stdout; stderr has progress messages, which would break the JSON
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		// OSV-Scanner returns non-zero exit code when vulnerabilities are found
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
			// This is expected when vulnerabilities are found
		} else if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 127 {
			// File not suitable for scanning - return empty result
			return &ScanResult{
				ScannerName:     s.Name(),
				ScannerVersion:  s.getVersion(),
				ArtifactType:    artifactType,
				Vulnerabilities: []Vulnerability{},
				Summary:         VulnerabilitySummary{},
				ScanDuration:    time.Since(startTime).Seconds(),
				Metadata: map[string]interface{}{
					"scan_type":   "osv",
					"skipped":     true,
					"skip_reason": "File format not suitable for OSV-Scanner",
				},
			}, nil
		} else {
			return nil, fmt.Errorf("osv-scanner command failed: %w, output: %s", err, stderr.String())
		}
	}

	vulnerabilities, err := s.parseOSVOutput(output)
	if err != nil {
		return nil, fmt.Errorf("failed to parse osv-scanner output: %w", err)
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
			"scan_type": "sbom_cve",
			"tool":      "osv-scanner",
		},
	}, nil
}

func (s *OSVScanner) getVersion() string {
	cmd := toolenv.Command(context.Background(), s.osvPath, "--version")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "unknown"
	}
	return string(output)
}

// isValidLockFile checks if the file is a dependency manifest/lock file
func (s *OSVScanner) isValidLockFile(filePath string) bool {
	// Check file extension and name patterns
	fileName := filepath.Base(filePath)

	// Common lock files and manifests
	validPatterns := []string{
		"package-lock.json",
		"yarn.lock",
		"pnpm-lock.yaml",
		"Gemfile.lock",
		"Cargo.lock",
		"composer.lock",
		"poetry.lock",
		"Pipfile.lock",
		"requirements.txt",
		"pom.xml",
		"build.gradle",
		"go.mod",
		"go.sum",
		"package.json",
		"mix.lock",
		"pubspec.lock",
	}

	for _, pattern := range validPatterns {
		if fileName == pattern {
			return true
		}
	}

	// Check if file starts with text (not binary)
	data, err := os.ReadFile(filePath)
	if err != nil {
		return false
	}

	// Read first 512 bytes to detect binary
	if len(data) > 512 {
		data = data[:512]
	}

	// Simple binary detection - check for null bytes
	for _, b := range data {
		if b == 0 {
			return false // Binary file
		}
	}

	// Check if it's valid JSON, YAML, XML, or text format
	contentStr := string(data)
	if strings.HasPrefix(strings.TrimSpace(contentStr), "{") ||
		strings.HasPrefix(strings.TrimSpace(contentStr), "[") ||
		strings.HasPrefix(strings.TrimSpace(contentStr), "<") ||
		strings.Contains(contentStr, ":") {
		return true
	}

	return false
}

// OSVResult represents OSV-Scanner JSON output
type OSVResult struct {
	Results []OSVPackageResult `json:"results"`
}

type OSVPackageResult struct {
	Source   OSVSource    `json:"source"`
	Packages []OSVPackage `json:"packages"`
}

type OSVSource struct {
	Path string `json:"path"`
	Type string `json:"type"`
}

type OSVPackage struct {
	Package         OSVPackageInfo     `json:"package"`
	Vulnerabilities []OSVVulnerability `json:"vulnerabilities"`
}

type OSVPackageInfo struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
}

type OSVVulnerability struct {
	ID         string         `json:"id"`
	Aliases    []string       `json:"aliases"`
	Summary    string         `json:"summary"`
	Details    string         `json:"details"`
	Severity   []OSVSeverity  `json:"severity"`
	Affected   []OSVAffected  `json:"affected"`
	References []OSVReference `json:"references"`
}

type OSVSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type OSVAffected struct {
	Package          OSVPackageInfo         `json:"package"`
	Ranges           []OSVRange             `json:"ranges"`
	DatabaseSpecific map[string]interface{} `json:"database_specific"`
}

type OSVRange struct {
	Type   string     `json:"type"`
	Events []OSVEvent `json:"events"`
}

type OSVEvent struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

type OSVReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

func (s *OSVScanner) parseOSVOutput(output []byte) ([]Vulnerability, error) {
	var result OSVResult
	if err := json.Unmarshal(output, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal OSV JSON: %w", err)
	}

	var vulnerabilities []Vulnerability

	for _, packageResult := range result.Results {
		for _, pkg := range packageResult.Packages {
			// Other scanners report Maven's group:artifact as the artifact alone
			name := pkg.Package.Name
			if pkg.Package.Ecosystem == "Maven" {
				name = name[strings.LastIndex(name, ":")+1:]
			}
			for _, vuln := range pkg.Vulnerabilities {
				// Extract CVSS score
				var cvssScore float64
				var severity string = "MEDIUM" // Default

				for _, sev := range vuln.Severity {
					if sev.Type == "CVSS_V3" {
						// Parse CVSS score from string like "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
						if len(sev.Score) > 10 {
							// Extract base score - simplified parsing
							if sev.Score[9:11] == "H/" {
								cvssScore = 7.5 // High severity approximation
								severity = "HIGH"
							}
						}
					}
				}

				// Extract fixed version
				var fixedVersion string
				for _, affected := range vuln.Affected {
					for _, rng := range affected.Ranges {
						for _, event := range rng.Events {
							if event.Fixed != "" {
								fixedVersion = event.Fixed
								break
							}
						}
					}
				}

				// Extract references
				var references []string
				for _, ref := range vuln.References {
					references = append(references, ref.URL)
				}

				// The CVE, under which other scanners report the same finding
				cve := ExtractCVE(vuln.ID)
				for _, alias := range vuln.Aliases {
					if cve == "" {
						cve = ExtractCVE(alias)
					}
				}

				vulnerability := Vulnerability{
					ID:          vuln.ID,
					CVE:         cve,
					Severity:    severity,
					Title:       vuln.Summary,
					Description: vuln.Details,
					Package:     name,
					Version:     pkg.Package.Version,
					FixedIn:     fixedVersion,
					CVSS:        cvssScore,
					References:  references,
				}

				vulnerabilities = append(vulnerabilities, vulnerability)
			}
		}
	}

	return vulnerabilities, nil
}
