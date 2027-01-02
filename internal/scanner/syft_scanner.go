package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/securestor/securestor/internal/sbom"
	"github.com/securestor/securestor/internal/toolenv"
	"github.com/securestor/securestor/internal/unpack"
)

// SyftScanner implements vulnerability scanning using Syft + Grype
type SyftScanner struct {
	syftPath  string
	grypePath string
}

const syftGrypeScannerName = "Syft/Grype"

func NewSyftScanner() *SyftScanner {
	return &SyftScanner{
		syftPath:  "syft",  // assumes syft is in PATH
		grypePath: "grype", // assumes grype is in PATH
	}
}

func (s *SyftScanner) Name() string {
	return syftGrypeScannerName
}

func (s *SyftScanner) SupportedTypes() []string {
	return []string{"docker", "npm", "maven", "pypi", "go", "cargo", "apt", "rpm", "conan", "terraform", "generic"}
}

func (s *SyftScanner) IsAvailable() bool {
	_, err := exec.LookPath(s.syftPath)
	if err != nil {
		return false
	}
	_, err = exec.LookPath(s.grypePath)
	return err == nil
}

func (s *SyftScanner) Supports(artifactType string) bool {
	supportedTypes := s.SupportedTypes()
	for _, t := range supportedTypes {
		if t == artifactType {
			return true
		}
	}
	return false
}

func (s *SyftScanner) Scan(ctx context.Context, artifactPath string, artifactType string) (*ScanResult, error) {
	return s.ScanWithMetadata(ctx, artifactPath, artifactType, nil)
}

func (s *SyftScanner) ScanWithMetadata(ctx context.Context, artifactPath string, artifactType string, metadata map[string]interface{}) (*ScanResult, error) {
	startTime := time.Now()

	// An SBOM, such as the one made from a Maven POM, goes to Grype as it is
	if isSBOM, err := sbom.IsFile(artifactPath); err != nil {
		return nil, err
	} else if isSBOM {
		vulnerabilities, err := runGrype(ctx, s.grypePath, artifactPath)
		if err != nil {
			return nil, fmt.Errorf("failed to scan the SBOM with Grype: %w", err)
		}
		return &ScanResult{
			ScannerName:     s.Name(),
			ScannerVersion:  s.getVersion(),
			ArtifactType:    artifactType,
			Vulnerabilities: vulnerabilities,
			Summary:         calculateSummary(vulnerabilities),
			ScanDuration:    time.Since(startTime).Seconds(),
		}, nil
	}

	artifactPath, cleanup, err := stageForSyft(artifactPath, originalFilename(metadata), artifactType)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	// Archives inside the package: Syft opens only the package itself
	source, skipped, cleanupNested, err := unpackNested(ctx, artifactPath, artifactType)
	if err != nil {
		return nil, err
	}
	defer cleanupNested()

	// Generate SBOM using Syft
	options := sbom.SyftOptions(filepath.Base(artifactPath))
	sbomData, err := s.generateSBOM(ctx, source, options...)
	if err != nil {
		return nil, fmt.Errorf("failed to generate SBOM: %w", err)
	}

	// Scan SBOM using Grype
	vulnerabilities, err := s.scanWithGrype(ctx, sbomData)
	if err != nil {
		return nil, fmt.Errorf("failed to scan with Grype: %w", err)
	}
	if len(options) > 0 { // an npm package can be in a lock file and installed as well
		vulnerabilities = mergeFindings(nil, vulnerabilities)
	}

	// The package's own manifest, for the formats Syft lists nothing in
	comps := manifestComponents(ctx, artifactPath)
	if artifactType == "conan" { // Syft lists the library, but not under its other names
		if comps, err = conanComponents(artifactPath); err != nil {
			return nil, fmt.Errorf("read the Conan package: %w", err)
		}
	}
	var declaredSBOM []byte
	if len(comps) > 0 && artifactType != "docker" {
		declaredSBOM = componentSBOM(comps)
		declared, err := s.scanWithGrype(ctx, declaredSBOM)
		if err != nil {
			return nil, fmt.Errorf("failed to scan the package manifest with Grype: %w", err)
		}
		vulnerabilities = mergeFindings(vulnerabilities, declared)
	}

	// Calculate summary
	summary := calculateSummary(vulnerabilities)

	duration := time.Since(startTime).Seconds()

	res := &ScanResult{
		ScannerName:     s.Name(),
		ScannerVersion:  s.getVersion(),
		ArtifactType:    artifactType,
		Vulnerabilities: vulnerabilities,
		Summary:         summary,
		ScanDuration:    duration,
	}
	if skipped > 0 {
		res.Metadata = map[string]interface{}{ScanErrorMetadataKey: "archives inside the package were not scanned, because they " +
			"are nested too deeply or unpack to more than the server scans. Upload them separately to scan them"}
	}
	declareSBOM(res, declaredSBOM)
	return res, nil
}

// unpackNested returns what Syft must scan for the staged file: the file, or a
// folder with its content when there are other archives inside. skipped is the
// number of those a limit left out.
func unpackNested(ctx context.Context, staged, artifactType string) (source string, skipped int, cleanup func(), err error) {
	if artifactType == "docker" || artifactType == "oci" {
		return staged, 0, noCleanup, nil
	}
	dir, err := os.MkdirTemp(filepath.Dir(staged), "nested-")
	if err != nil {
		return "", 0, nil, fmt.Errorf("unpack the package: %w", err)
	}
	cleanup = func() { os.RemoveAll(dir) }
	found, skipped, err := unpack.Nested(ctx, staged, filepath.Base(staged), dir)
	if err != nil {
		cleanup()
		return "", 0, nil, fmt.Errorf("unpack the package: %w", err)
	}
	if !found {
		cleanup()
		return staged, skipped, noCleanup, nil
	}
	return dir, skipped, cleanup, nil
}

func (s *SyftScanner) generateSBOM(ctx context.Context, artifactPath string, options ...string) ([]byte, error) {
	args := append([]string{artifactPath, "-o", "syft-json"}, options...)

	cmd := toolenv.Command(ctx, s.syftPath, args...)
	var stdout, stderr bytes.Buffer // apart: a warning is not part of the SBOM
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("syft command failed: %w, output: %s", err, stderr.String())
	}

	return stdout.Bytes(), nil
}

func (s *SyftScanner) scanWithGrype(ctx context.Context, sbomData []byte) ([]Vulnerability, error) {
	// Write SBOM to a temporary file
	tmpFile, err := os.CreateTemp("", "sbom-*.json")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp SBOM file: %w", err)
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()

	if _, err := tmpFile.Write(sbomData); err != nil {
		return nil, fmt.Errorf("failed to write SBOM data: %w", err)
	}
	tmpFile.Close()

	return runGrype(ctx, s.grypePath, tmpFile.Name())
}

// runGrype matches the SBOM file (any format Grype auto-detects, such as syft-json,
// CycloneDX or SPDX) against the vulnerability database.
func runGrype(ctx context.Context, grypePath, sbomFile string) ([]Vulnerability, error) {
	env, err := grypeDB.ensure(ctx, grypePath)
	if err != nil {
		return nil, err
	}
	cmd := toolenv.Command(ctx, grypePath, "sbom:"+sbomFile, "-o", "json")
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("grype timed out matching the SBOM (%v), stderr: %s", ctx.Err(), stderr.String())
		}
		return nil, fmt.Errorf("grype command failed: %w, stderr: %s", err, stderr.String())
	}
	output := stdout.Bytes()

	// Parse Grype output
	var grypeOutput struct {
		Matches []struct {
			Vulnerability struct {
				ID          string      `json:"id"`
				Severity    string      `json:"severity"`
				Description string      `json:"description"`
				CVSS        []grypeCVSS `json:"cvss"`
			} `json:"vulnerability"`
			Artifact struct {
				ID      string `json:"id"`
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"artifact"`
			RelatedVulnerabilities []grypeRelated `json:"relatedVulnerabilities"`
		} `json:"matches"`
	}

	if err := json.Unmarshal(output, &grypeOutput); err != nil {
		return nil, fmt.Errorf("failed to parse Grype output: %w", err)
	}

	// Convert to our format
	var vulnerabilities []Vulnerability
	for _, match := range grypeOutput.Matches {
		vuln := Vulnerability{
			ID:          match.Vulnerability.ID,
			CVE:         ExtractCVE(match.Vulnerability.ID),
			Severity:    normalizeSeverity(match.Vulnerability.Severity),
			Description: match.Vulnerability.Description,
			Package:     match.Artifact.Name,
			Version:     match.Artifact.Version,
			PackageRef:  match.Artifact.ID,
		}

		// Add references, and the CVE of a finding reported under another ID
		// such as GHSA-…: other scanners report the same one under its CVE.
		cves := map[string]bool{}
		for _, related := range match.RelatedVulnerabilities {
			vuln.References = append(vuln.References, related.DataSource)
			if cve := ExtractCVE(related.ID); cve != "" {
				cves[cve] = true
			}
		}
		if vuln.CVE == "" && len(cves) == 1 {
			for cve := range cves {
				vuln.CVE = cve
			}
		}
		vuln.CVSS = grypeScore(match.Vulnerability.CVSS, vuln.CVE, match.RelatedVulnerabilities)

		vulnerabilities = append(vulnerabilities, vuln)
	}

	return vulnerabilities, nil
}

func (s *SyftScanner) getVersion() string {
	cmd := toolenv.Command(context.Background(), s.grypePath, "version")
	output, err := cmd.Output()
	if err != nil {
		return "unknown"
	}
	return string(output)
}
