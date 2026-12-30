package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/securestor/securestor/internal/licenses"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/sbom"
	"github.com/securestor/securestor/internal/scanner"
)

func TestScanTypesOf(t *testing.T) {
	all := scanTypesOf(&models.SecurityScan{})
	if !all.malware || !all.license || !all.dependency {
		t.Fatalf("a scan that names no type runs them all, got %+v", all)
	}
	only := scanTypesOf(&models.SecurityScan{MalwareScan: true})
	if !only.malware || only.license || only.dependency {
		t.Fatalf("got %+v", only)
	}
}

func TestMalwareNotRequestedOrUnavailable(t *testing.T) {
	s := &ScanService{}
	if r := s.startMalwareScan(context.Background(), false, "/x").wait(); r.Status != models.ScanTypeSkipped {
		t.Fatalf("not requested: %+v", r)
	}
	// No engine configured: reported as unavailable, never as a clean scan.
	r := s.startMalwareScan(context.Background(), true, "/x").wait()
	if r.Status != models.ScanTypeUnavailable || r.TotalScanned != 0 || r.CleanFiles != 0 {
		t.Fatalf("unavailable: %+v", r)
	}
}

func TestBuildMalwareResults(t *testing.T) {
	now := time.Now()
	r := buildMalwareResults(&scanner.MalwareReport{
		EngineVersion: "1.4.1", SignatureVersion: "27490", ScannedFiles: 10, InfectedFiles: 1,
		Detections: []scanner.MalwareDetection{{File: "lib/a.so", Signature: "Unix.Trojan.Mirai-1"}},
	}, nil, now)
	if r.Status != models.ScanTypeCompleted || r.ThreatsFound != 1 || r.CleanFiles != 9 {
		t.Fatalf("results: %+v", r)
	}
	if th := r.Threats[0]; th.Type != "trojan" || th.Severity != "critical" || th.FilePath != "lib/a.so" {
		t.Fatalf("threat: %+v", th)
	}
	if r.ScanEngines[0].Result != "infected" {
		t.Fatalf("engine: %+v", r.ScanEngines[0])
	}

	failed := buildMalwareResults(nil, errors.New("clamscan failed: no virus signature database"), now)
	if failed.Status != models.ScanTypeFailed || !strings.Contains(failed.Message, "signature") {
		t.Fatalf("failed: %+v", failed)
	}
}

func testDoc() *sbom.Document {
	return &sbom.Document{Format: "cyclonedx", SpecVersion: "1.5", Components: []sbom.Component{
		{Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", Licenses: []string{"MIT"}},
		{Name: "left-pad", Version: "1.0.0", PURL: "pkg:npm/left-pad@1.0.0", Licenses: []string{"WTFPL"}},
		{Name: "mongo-thing", Version: "2.0.0", PURL: "pkg:npm/mongo-thing@2.0.0", Licenses: []string{"SSPL-1.0"}},
		{Name: "dual", Version: "1.0.0", PURL: "pkg:pypi/dual@1.0.0", Licenses: []string{"AGPL-3.0-only OR MIT"}},
		{Name: "readline", Version: "8.0", PURL: "pkg:deb/readline@8.0", Licenses: []string{"GPL-3.0-or-later"}},
		{Name: "mystery", Version: "0.1", PURL: "pkg:npm/mystery@0.1"},
		{Name: "/etc/passwd", Type: "file"},
	}}
}

func TestBuildLicenseResults(t *testing.T) {
	r := buildLicenseResults(true, testDoc(), "", licenses.NewDenylist(licenses.DefaultDenylist))
	if r.Status != models.ScanTypeCompleted {
		t.Fatalf("status %q", r.Status)
	}
	if r.TotalComponents != 6 || r.UnlicensedComponents != 1 {
		t.Fatalf("components %d, unlicensed %d", r.TotalComponents, r.UnlicensedComponents)
	}
	// SSPL is denied; "AGPL OR MIT" is not, since MIT can be chosen.
	if r.NonCompliantLicenses != 1 || len(r.PolicyViolations) != 1 || r.PolicyViolations[0].Component != "mongo-thing@2.0.0" {
		t.Fatalf("violations: %+v", r.PolicyViolations)
	}
	if r.RiskLevel != "high" {
		t.Fatalf("risk %q", r.RiskLevel)
	}
	if r.Licenses[0].Compliant {
		t.Fatal("non-compliant licenses are listed first")
	}
	if r.Categories[licenses.Permissive] != 2 || r.Categories[licenses.StrongCopyleft] != 1 || r.Categories["undeclared"] != 1 {
		t.Fatalf("categories %v", r.Categories)
	}

	if r := buildLicenseResults(false, testDoc(), "", nil); r.Status != models.ScanTypeSkipped {
		t.Fatalf("skipped: %+v", r)
	}
	if r := buildLicenseResults(true, nil, "SBOM generation is disabled (SBOM_GENERATION_ENABLED)", nil); r.Status != models.ScanTypeUnavailable {
		t.Fatalf("no sbom: %+v", r)
	}
	if r := buildLicenseResults(true, nil, "SBOM generation timeout: deadline", nil); r.Status != models.ScanTypeFailed {
		t.Fatalf("sbom failed: %+v", r)
	}
}

func TestBuildDependencyResults(t *testing.T) {
	vulns := &models.VulnerabilityResults{Vulnerabilities: []models.VulnerabilityItem{
		{ID: "GHSA-1", CVE: "CVE-2021-23337", Severity: "HIGH", Component: "lodash", Version: "4.17.20", FixedVersion: "4.17.21"},
		{ID: "GHSA-2", CVE: "CVE-2020-28500", Severity: "MEDIUM", Component: "lodash", Version: "4.17.20"},
		{ID: "CVE-2000-1", Severity: "CRITICAL", Component: "lodash", Version: "1.0.0"}, // another version: no match
	}}
	r := buildDependencyResults(true, testDoc(), "", vulns)
	if r.Status != models.ScanTypeCompleted || r.TotalDependencies != 6 || r.VulnerableDependencies != 1 {
		t.Fatalf("results: %+v", r)
	}
	if r.Ecosystems["npm"] != 4 || r.Ecosystems["pypi"] != 1 || r.Ecosystems["deb"] != 1 {
		t.Fatalf("ecosystems %v", r.Ecosystems)
	}
	top := r.Dependencies[0]
	if top.Name != "lodash" || top.Vulnerabilities != 2 || top.MaxSeverity != "high" || top.RiskScore != 75 {
		t.Fatalf("top dependency %+v", top)
	}
	if len(r.SecurityAdvisories) != 2 || r.SecurityAdvisories[0].ID != "CVE-2021-23337" || r.SecurityAdvisories[0].PatchedVersions[0] != "4.17.21" {
		t.Fatalf("advisories %+v", r.SecurityAdvisories)
	}
	if r.OutdatedChecked {
		t.Fatal("no registry lookup is made, so outdated status must not be claimed")
	}
}

func TestAssessResults(t *testing.T) {
	r := &models.ScanResults{
		VulnerabilityResults: &models.VulnerabilityResults{TotalFound: 1, Low: 1},
		MalwareResults:       &models.MalwareResults{ScanCoverage: models.ScanCoverage{Status: models.ScanTypeCompleted}, TotalScanned: 3},
	}
	assessResults(r)
	if r.RiskLevel != "low" || r.OverallScore != 99 {
		t.Fatalf("clean-ish: %s %d", r.RiskLevel, r.OverallScore)
	}

	r.MalwareResults.ThreatsFound, r.MalwareResults.InfectedFiles = 1, 1
	assessResults(r)
	if r.RiskLevel != "critical" || r.OverallScore != 0 || !strings.HasPrefix(r.Recommendations[0], "MALWARE DETECTED") {
		t.Fatalf("malware: %s %d %v", r.RiskLevel, r.OverallScore, r.Recommendations)
	}

	r = &models.ScanResults{
		VulnerabilityResults: &models.VulnerabilityResults{},
		MalwareResults:       &models.MalwareResults{ScanCoverage: models.ScanCoverage{Status: models.ScanTypeUnavailable, Message: "ClamAV is not installed"}},
		LicenseResults:       &models.LicenseResults{ScanCoverage: models.ScanCoverage{Status: models.ScanTypeCompleted}, NonCompliantLicenses: 1, PolicyViolations: []models.PolicyViolation{{}}},
	}
	assessResults(r)
	if r.RiskLevel != "high" || r.OverallScore != 85 || !strings.Contains(r.Summary, "malware scan not completed") {
		t.Fatalf("license + no malware: %s %d %q", r.RiskLevel, r.OverallScore, r.Summary)
	}
}

func TestAssessResultsDoesNotCallFailedScanClean(t *testing.T) {
	v := &models.VulnerabilityResults{}
	vulnerabilityCoverage(v, []*scanner.ScanResult{
		{ScannerName: "TruffleHog Secret Scanner", Metadata: map[string]interface{}{}},
		{ScannerName: "Syft/Grype", Metadata: map[string]interface{}{scanner.ScanErrorMetadataKey: "grype vulnerability database is still downloading"}},
	})
	if len(v.FailedEngines) != 1 || !strings.Contains(v.Message, "still downloading") {
		t.Fatalf("coverage: %+v", v)
	}
	r := &models.ScanResults{VulnerabilityResults: v}
	assessResults(r)
	if !strings.Contains(r.Summary, "results incomplete") || r.RiskLevel != "medium" {
		t.Fatalf("summary %q risk %q", r.Summary, r.RiskLevel)
	}
}

func TestScanTypeDoesNotChangeTheArtifact(t *testing.T) {
	a := &models.Artifact{Name: "llm", Type: "docker"}
	s := &ScanService{}
	if got := s.asScanned(context.Background(), a); got.Type != "docker" {
		t.Errorf("without a provider: %q", got.Type)
	}
	s.SetScanTypeProvider(func(context.Context, *models.Artifact) string { return "model" })
	if got := s.asScanned(context.Background(), a); got.Type != "model" || got.Name != "llm" || a.Type != "docker" {
		t.Errorf("scanned %+v, stored %+v", got, a)
	}
}
