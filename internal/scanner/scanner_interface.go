package scanner

import (
	"context"
	"regexp"
)

// Scanner defines the interface for vulnerability scanners
type Scanner interface {
	// Name returns the scanner name
	Name() string

	// SupportedTypes returns artifact types this scanner supports
	SupportedTypes() []string

	// Scan performs vulnerability scanning on an artifact
	Scan(ctx context.Context, artifactPath string, artifactType string) (*ScanResult, error)

	// IsAvailable checks if the scanner binary is available
	IsAvailable() bool

	// Supports checks if scanner supports given artifact type
	Supports(artifactType string) bool
}

// ScanResult represents the output of a vulnerability scan
// ScanErrorMetadataKey is set in ScanResult.Metadata when a scanner failed to run
const ScanErrorMetadataKey = "scan_error"

type ScanResult struct {
	ScannerName     string                 `json:"scanner_name"`
	ScannerVersion  string                 `json:"scanner_version"`
	ArtifactType    string                 `json:"artifact_type"`
	Vulnerabilities []Vulnerability        `json:"vulnerabilities"`
	Summary         VulnerabilitySummary   `json:"summary"`
	ScanDuration    float64                `json:"scan_duration_seconds"`
	Metadata        map[string]interface{} `json:"metadata,omitempty"`
}

// Vulnerability represents a single vulnerability
type Vulnerability struct {
	ID          string   `json:"id"`            // Internal ID (CVE-2021-1234 or SECRET-Signable-1)
	CVE         string   `json:"cve,omitempty"` // CVE number if this is a CVE vulnerability
	Severity    string   `json:"severity"`      // CRITICAL, HIGH, MEDIUM, LOW
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Package     string   `json:"package"`
	Version     string   `json:"version"`
	FixedIn     string   `json:"fixed_in,omitempty"`
	References  []string `json:"references,omitempty"`
	CVSS        float64  `json:"cvss,omitempty"`
	PackageRef  string   `json:"package_ref,omitempty"` // the package in the SBOM Grype was given
}

// VulnerabilitySummary provides a count of vulnerabilities by severity
type VulnerabilitySummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Decision is the OPA decision
type Decision struct {
	Allow  bool   `json:"allow"`
	Action string `json:"action"` // allow, warn, quarantine, block
	Reason string `json:"reason"`

	RiskScore int    `json:"risk_score"`
	RiskLevel string `json:"risk_level"`
}

// ExtractCVE extracts CVE ID from vulnerability ID if it's a proper CVE
func ExtractCVE(id string) string {
	cvePattern := regexp.MustCompile(`^CVE-\d{4}-\d+$`)
	if cvePattern.MatchString(id) {
		return id
	}
	return ""
}
