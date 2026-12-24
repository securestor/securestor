package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/securestor/securestor/internal/sbom"
	"github.com/securestor/securestor/internal/toolenv"
)

// SyftScanner implements vulnerability scanning using Syft + Grype
type SyftScanner struct {
	syftPath  string
	grypePath string
}

func NewSyftScanner() *SyftScanner {
	return &SyftScanner{
		syftPath:  "syft",  // assumes syft is in PATH
		grypePath: "grype", // assumes grype is in PATH
	}
}

func (s *SyftScanner) Name() string {
	return "Syft/Grype"
}

func (s *SyftScanner) SupportedTypes() []string {
	return []string{"docker", "npm", "maven", "pypi", "generic"}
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

	// Generate SBOM using Syft
	sbomData, err := s.generateSBOM(ctx, artifactPath, artifactType)
	if err != nil {
		return nil, fmt.Errorf("failed to generate SBOM: %w", err)
	}

	// Scan SBOM using Grype
	vulnerabilities, err := s.scanWithGrype(ctx, sbomData)
	if err != nil {
		return nil, fmt.Errorf("failed to scan with Grype: %w", err)
	}

	// The package's own manifest, for the formats Syft lists nothing in
	if comps := manifestComponents(ctx, artifactPath); len(comps) > 0 && artifactType != "docker" {
		declared, err := s.scanWithGrype(ctx, componentSBOM(comps))
		if err != nil {
			return nil, fmt.Errorf("failed to scan the package manifest with Grype: %w", err)
		}
		vulnerabilities = mergeFindings(vulnerabilities, declared)
	}

	// Calculate summary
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

func (s *SyftScanner) generateSBOM(ctx context.Context, artifactPath string, artifactType string) ([]byte, error) {
	args := []string{
		artifactPath,
		"-o", "syft-json",
	}

	cmd := toolenv.Command(ctx, s.syftPath, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("syft command failed: %w, output: %s", err, string(output))
	}

	return output, nil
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
				ID          string `json:"id"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			} `json:"vulnerability"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"artifact"`
			RelatedVulnerabilities []struct {
				ID         string `json:"id"`
				DataSource string `json:"dataSource"`
			} `json:"relatedVulnerabilities"`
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
