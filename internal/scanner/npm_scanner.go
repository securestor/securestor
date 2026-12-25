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
	"github.com/securestor/securestor/internal/unpack"
)

// NPMPackageScanner implements dependency and npm-specific security checks.
type NPMPackageScanner struct {
	depScanPath string
	pythonPath  string
}

func NewNPMPackageScanner() *NPMPackageScanner {
	return &NPMPackageScanner{
		depScanPath: "depscan",
		pythonPath:  "python3",
	}
}

func (s *NPMPackageScanner) Name() string {
	return "NPM Package Scanner (OWASP dep-scan + Blint)"
}

func (s *NPMPackageScanner) SupportedTypes() []string {
	return []string{"npm", "nodejs", "javascript"}
}

func (s *NPMPackageScanner) IsAvailable() bool {
	// Check if OWASP dep-scan is available
	if _, err := exec.LookPath(s.depScanPath); err == nil {
		return true
	}

	// Check if dep-scan is available via Python module
	cmd := toolenv.Command(context.Background(), s.pythonPath, "-c", "import depscan")
	if err := cmd.Run(); err == nil {
		return true
	}

	return false
}

func (s *NPMPackageScanner) Supports(artifactType string) bool {
	supportedTypes := s.SupportedTypes()
	for _, t := range supportedTypes {
		if t == artifactType {
			return true
		}
	}
	return false
}

// NPMPackageData represents extracted npm package information
type NPMPackageData struct {
	PackageJSON     *PackageJSON      `json:"package_json"`
	Dependencies    []string          `json:"dependencies"`
	DevDependencies []string          `json:"dev_dependencies"`
	Scripts         map[string]string `json:"scripts"`
	MainFile        string            `json:"main_file"`
	HasPackageLock  bool              `json:"has_package_lock"`
	HasNodeModules  bool              `json:"has_node_modules"`
}

// PackageJSON represents the npm package.json structure for scanning
type PackageJSON struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Description          string            `json:"description,omitempty"`
	Main                 string            `json:"main,omitempty"`
	Scripts              map[string]string `json:"scripts,omitempty"`
	Keywords             []string          `json:"keywords,omitempty"`
	Author               interface{}       `json:"author,omitempty"`
	License              string            `json:"license,omitempty"`
	Dependencies         map[string]string `json:"dependencies,omitempty"`
	DevDependencies      map[string]string `json:"devDependencies,omitempty"`
	PeerDependencies     map[string]string `json:"peerDependencies,omitempty"`
	OptionalDependencies map[string]string `json:"optionalDependencies,omitempty"`
	Engines              map[string]string `json:"engines,omitempty"`
}

func (s *NPMPackageScanner) Scan(ctx context.Context, artifactPath string, artifactType string) (*ScanResult, error) {
	startTime := time.Now()

	// Extract and analyze npm package
	packageData, err := s.extractNPMPackage(ctx, artifactPath)
	if err != nil {
		return nil, fmt.Errorf("failed to extract npm package: %w", err)
	}

	// Perform multiple scanning approaches
	var allVulnerabilities []Vulnerability
	var scanErrors []string

	// 1. OWASP dep-scan for dependency vulnerabilities
	tools := []string{"npm-security-checks"}
	depScanProblem := ""
	if _, err := exec.LookPath(depScanProgram); err == nil && !depScanOff() {
		tools = append(tools, "owasp-dep-scan")
		if found, _, err := runDepScan(ctx, artifactPath, artifactType, nil); err != nil {
			depScanProblem = err.Error()
			scanErrors = append(scanErrors, depScanProblem)
		} else {
			allVulnerabilities = append(allVulnerabilities, found...)
		}
	}

	// 2. NPM-specific security checks
	if npmVulns, err := s.runNPMSecurityChecks(packageData); err != nil {
		scanErrors = append(scanErrors, fmt.Sprintf("npm security checks failed: %v", err))
	} else {
		allVulnerabilities = append(allVulnerabilities, npmVulns...)
	}

	// Deduplicate vulnerabilities
	uniqueVulns := s.deduplicateVulnerabilities(allVulnerabilities)

	// Calculate severity counts
	criticalCount, highCount, mediumCount, lowCount := s.calculateSeverityCounts(uniqueVulns)

	result := &ScanResult{
		ScannerName:     s.Name(),
		ScannerVersion:  "1.0.0",
		ArtifactType:    artifactType,
		Vulnerabilities: uniqueVulns,
		Summary: VulnerabilitySummary{
			Critical: criticalCount,
			High:     highCount,
			Medium:   mediumCount,
			Low:      lowCount,
			Total:    len(uniqueVulns),
		},
		ScanDuration: time.Since(startTime).Seconds(),
		Metadata: map[string]interface{}{
			"package_name":         packageData.PackageJSON.Name,
			"package_version":      packageData.PackageJSON.Version,
			"dependency_count":     len(packageData.Dependencies),
			"dev_dependency_count": len(packageData.DevDependencies),
			"has_package_lock":     packageData.HasPackageLock,
			"scan_tools_used":      tools,
			"scan_approaches":      []string{"dependency_analysis", "npm_specific_checks"},
			"scan_errors":          scanErrors,
			"main_file":            packageData.MainFile,
			"script_count":         len(packageData.Scripts),
		},
	}
	if depScanProblem != "" {
		// Keeps the other checks' findings, and says that some may be missing
		result.Metadata[ScanErrorMetadataKey] = depScanProblem
	}

	return result, nil
}

const maxPackageJSON = 16 << 20

// extractNPMPackage extracts npm package information from tarball
func (s *NPMPackageScanner) extractNPMPackage(ctx context.Context, tarballPath string) (*NPMPackageData, error) {
	// Create temporary directory for extraction
	tempDir, err := os.MkdirTemp("", "npm-scan-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tempDir)

	// Extract tarball
	if err := unpack.File(ctx, tarballPath, tempDir); err != nil {
		return nil, err
	}

	// Look for package.json in package/ directory
	packageJsonPath := filepath.Join(tempDir, "package", "package.json")
	info, err := os.Stat(packageJsonPath)
	if os.IsNotExist(err) {
		return nil, fmt.Errorf("package.json not found in tarball")
	}
	if err != nil {
		return nil, err
	}
	if info.Size() > maxPackageJSON {
		return nil, fmt.Errorf("package.json is larger than %d MB", maxPackageJSON>>20)
	}

	// Parse package.json
	data, err := os.ReadFile(packageJsonPath)
	if err != nil {
		return nil, err
	}

	var packageJSON PackageJSON
	if err := json.Unmarshal(data, &packageJSON); err != nil {
		return nil, err
	}

	// Extract dependency information
	dependencies := make([]string, 0)
	for name, version := range packageJSON.Dependencies {
		dependencies = append(dependencies, fmt.Sprintf("%s@%s", name, version))
	}

	devDependencies := make([]string, 0)
	for name, version := range packageJSON.DevDependencies {
		devDependencies = append(devDependencies, fmt.Sprintf("%s@%s", name, version))
	}

	// Check for additional files
	packageDir := filepath.Join(tempDir, "package")
	hasPackageLock := false
	if _, err := os.Stat(filepath.Join(packageDir, "package-lock.json")); err == nil {
		hasPackageLock = true
	}

	hasNodeModules := false
	if _, err := os.Stat(filepath.Join(packageDir, "node_modules")); err == nil {
		hasNodeModules = true
	}

	return &NPMPackageData{
		PackageJSON:     &packageJSON,
		Dependencies:    dependencies,
		DevDependencies: devDependencies,
		Scripts:         packageJSON.Scripts,
		MainFile:        packageJSON.Main,
		HasPackageLock:  hasPackageLock,
		HasNodeModules:  hasNodeModules,
	}, nil
}

// runNPMSecurityChecks runs npm-specific security checks
func (s *NPMPackageScanner) runNPMSecurityChecks(packageData *NPMPackageData) ([]Vulnerability, error) {
	var vulnerabilities []Vulnerability

	// Check for risky scripts
	if riskyScripts := s.checkRiskyScripts(packageData.Scripts); len(riskyScripts) > 0 {
		for script, issue := range riskyScripts {
			vuln := Vulnerability{
				ID:          fmt.Sprintf("NPM-RISKY-SCRIPT-%s", strings.ToUpper(script)),
				Severity:    "MEDIUM",
				Title:       fmt.Sprintf("Risky npm script: %s", script),
				Description: issue,
				Package:     packageData.PackageJSON.Name,
				Version:     packageData.PackageJSON.Version,
			}
			vulnerabilities = append(vulnerabilities, vuln)
		}
	}

	// Check for suspicious dependencies
	if suspiciousDeps := s.checkSuspiciousDependencies(packageData.Dependencies); len(suspiciousDeps) > 0 {
		for _, dep := range suspiciousDeps {
			vuln := Vulnerability{
				ID:          "NPM-SUSPICIOUS-DEPENDENCY",
				Severity:    "LOW",
				Title:       "Suspicious dependency pattern",
				Description: fmt.Sprintf("Dependency %s matches suspicious pattern", dep),
				Package:     packageData.PackageJSON.Name,
				Version:     packageData.PackageJSON.Version,
			}
			vulnerabilities = append(vulnerabilities, vuln)
		}
	}

	// Check for missing security fields
	if securityIssues := s.checkSecurityFields(packageData.PackageJSON); len(securityIssues) > 0 {
		for _, issue := range securityIssues {
			vuln := Vulnerability{
				ID:          "NPM-SECURITY-CONFIG",
				Severity:    "INFO",
				Title:       "Security configuration issue",
				Description: issue,
				Package:     packageData.PackageJSON.Name,
				Version:     packageData.PackageJSON.Version,
			}
			vulnerabilities = append(vulnerabilities, vuln)
		}
	}

	return vulnerabilities, nil
}

// checkRiskyScripts identifies potentially risky npm scripts
func (s *NPMPackageScanner) checkRiskyScripts(scripts map[string]string) map[string]string {
	risky := make(map[string]string)
	riskyPatterns := map[string]string{
		"curl":        "Script contains curl command which could download external content",
		"wget":        "Script contains wget command which could download external content",
		"rm -rf":      "Script contains dangerous rm -rf command",
		"eval":        "Script uses eval which can execute arbitrary code",
		"sudo":        "Script requires sudo privileges",
		"npm install": "Script runs npm install which could install malicious packages",
	}

	for scriptName, scriptContent := range scripts {
		for pattern, warning := range riskyPatterns {
			if strings.Contains(scriptContent, pattern) {
				risky[scriptName] = warning
				break
			}
		}
	}

	return risky
}

// checkSuspiciousDependencies identifies potentially suspicious dependencies
func (s *NPMPackageScanner) checkSuspiciousDependencies(dependencies []string) []string {
	var suspicious []string
	suspiciousPatterns := []string{
		"env",
		"exec",
		"shell",
		"crypto-random-string",
		"request-",
		"node-",
	}

	for _, dep := range dependencies {
		for _, pattern := range suspiciousPatterns {
			if strings.Contains(strings.ToLower(dep), pattern) {
				suspicious = append(suspicious, dep)
				break
			}
		}
	}

	return suspicious
}

// checkSecurityFields checks for missing security-related fields in package.json
func (s *NPMPackageScanner) checkSecurityFields(packageJSON *PackageJSON) []string {
	var issues []string

	if packageJSON.License == "" {
		issues = append(issues, "No license specified in package.json")
	}

	if packageJSON.Author == nil {
		issues = append(issues, "No author specified in package.json")
	}

	if len(packageJSON.Keywords) == 0 {
		issues = append(issues, "No keywords specified in package.json")
	}

	// Check for missing engines specification
	if len(packageJSON.Engines) == 0 {
		issues = append(issues, "No engines specification - may not work on all Node.js versions")
	}

	return issues
}

func (s *NPMPackageScanner) deduplicateVulnerabilities(vulns []Vulnerability) []Vulnerability {
	seen := make(map[string]bool)
	var unique []Vulnerability

	for _, vuln := range vulns {
		key := fmt.Sprintf("%s-%s-%s", vuln.ID, vuln.Package, vuln.Version)
		if !seen[key] {
			seen[key] = true
			unique = append(unique, vuln)
		}
	}

	return unique
}

func (s *NPMPackageScanner) calculateSeverityCounts(vulns []Vulnerability) (critical, high, medium, low int) {
	for _, vuln := range vulns {
		switch strings.ToUpper(vuln.Severity) {
		case "CRITICAL":
			critical++
		case "HIGH":
			high++
		case "MEDIUM":
			medium++
		case "LOW", "INFO":
			low++
		}
	}
	return
}
