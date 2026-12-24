package service

import (
	"testing"

	"github.com/securestor/securestor/internal/scanner"
)

func TestConvertScannerResultsMergesAcrossScanners(t *testing.T) {
	secret := scanner.Vulnerability{ID: "SECRET-AWS", Package: "secrets", Severity: "HIGH"}
	got := (&ScanService{}).convertScannerResults([]*scanner.ScanResult{
		{ScannerName: "sbom", Vulnerabilities: []scanner.Vulnerability{
			{ID: "GHSA-1", Package: "log4j-core", Version: "2.14.1", Severity: "UNKNOWN"},
			{ID: "GHSA-2", Package: "log4j-core", Version: "2.14.1", Severity: "CRITICAL", FixedIn: "2.17.1"},
		}},
		{ScannerName: "syft", Vulnerabilities: []scanner.Vulnerability{
			{ID: "GHSA-1", Package: "log4j-core", Version: "2.14.1", Severity: "HIGH", FixedIn: "2.15.0"},
			{ID: "GHSA-2", Package: "log4j-core", Version: "2.14.1", Severity: "LOW"},
			{ID: "GHSA-1", Package: "log4j-core", Version: "2.13.0", Severity: "HIGH"},
		}},
		{ScannerName: "secrets", Vulnerabilities: []scanner.Vulnerability{secret, secret}},
	})
	// GHSA-1 and GHSA-2 merged, another version kept, two secrets in one scanner kept
	if got.TotalFound != 5 || got.Critical != 1 || got.High != 4 || got.Low != 0 || got.Info != 0 {
		t.Fatalf("total=%d critical=%d high=%d low=%d info=%d", got.TotalFound, got.Critical, got.High, got.Low, got.Info)
	}
	if v := got.Vulnerabilities[0]; v.Severity != "HIGH" || v.FixedVersion != "2.15.0" {
		t.Errorf("merged finding = %+v", v)
	}
}

// One scanner names a finding by its CVE, another by an advisory ID, a third
// knows only the advisory ID. It counts once, whatever the order.
func TestFindingsWithDifferentIDsCountOnce(t *testing.T) {
	result := func(name, id, cve, severity string) *scanner.ScanResult {
		return &scanner.ScanResult{ScannerName: name, Vulnerabilities: []scanner.Vulnerability{
			{ID: id, CVE: cve, Severity: severity, Package: "lodash", Version: "4.17.4"}}}
	}
	depscan := result("dep-scan", "CVE-2021-23337", "CVE-2021-23337", "MEDIUM")
	grype := result("grype", "GHSA-35jh-r3h4-6jhm", "CVE-2021-23337", "HIGH")
	osv := result("osv", "GHSA-35jh-r3h4-6jhm", "", "HIGH")
	for _, order := range [][]*scanner.ScanResult{{depscan, grype, osv}, {grype, osv, depscan}, {osv, grype, depscan}} {
		got := (&ScanService{}).convertScannerResults(order)
		if got.TotalFound != 1 || got.High != 1 {
			t.Fatalf("%s first: %+v", order[0].ScannerName, got)
		}
		if v := got.Vulnerabilities[0]; v.ID != "GHSA-35jh-r3h4-6jhm" || v.CVE != "CVE-2021-23337" {
			t.Errorf("%s first: %s / %s", order[0].ScannerName, v.ID, v.CVE)
		}
	}
	other := result("grype", "GHSA-other", "", "HIGH")
	if got := (&ScanService{}).convertScannerResults([]*scanner.ScanResult{depscan, other}); got.TotalFound != 2 {
		t.Errorf("different findings were merged: %+v", got.Vulnerabilities)
	}
}
