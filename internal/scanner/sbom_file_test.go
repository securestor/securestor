package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Syft lists nothing in an SBOM, so Grype must get the SBOM itself.
func TestGrypeReadsAnSBOMDirectly(t *testing.T) {
	old := grypeDB
	grypeDB = &grypeDBState{ready: true, managedElsewhere: true}
	defer func() { grypeDB = old }()
	dir := t.TempDir()
	syft, grype, calls := filepath.Join(dir, "syft"), filepath.Join(dir, "grype"), filepath.Join(dir, "calls")
	writeProgram(t, syft, `[ "$1" = --version ] || echo '{"artifacts":[]}'`)
	writeProgram(t, grype, `echo "$@" >> '`+calls+`'
echo '{"matches":[{"vulnerability":{"id":"GHSA-jfh8-c2jp-5v3q","severity":"Critical"},"artifact":{"name":"log4j-core","version":"2.14.1"},"relatedVulnerabilities":[{"id":"CVE-2021-44228"}]}]}'`)
	path := filepath.Join(dir, "artifact-1")
	if err := os.WriteFile(path, []byte(`{"bomFormat":"CycloneDX","components":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &SyftScanner{syftPath: syft, grypePath: grype}
	res, err := s.Scan(context.Background(), path, "maven")
	if err != nil || res.Summary.Critical != 1 || res.Vulnerabilities[0].CVE != "CVE-2021-44228" {
		t.Fatalf("%+v %v", res, err)
	}
	if got, _ := os.ReadFile(calls); !strings.HasPrefix(string(got), "sbom:"+path+" ") {
		t.Errorf("grype was given %s", got)
	}
	writeProgram(t, grype, "echo 'not an SBOM' >&2; exit 1")
	if res, err := s.Scan(context.Background(), path, "maven"); err == nil {
		t.Errorf("an SBOM Grype cannot read counts as clean: %+v", res)
	}
}

// The same finding must have the same package name as from other scanners, or it counts twice.
func TestOSVPackageNames(t *testing.T) {
	out := `{"results":[{"packages":[
{"package":{"name":"org.apache.logging.log4j:log4j-core","version":"2.14.1","ecosystem":"Maven"},"vulnerabilities":[{"id":"GHSA-1"}]},
{"package":{"name":"@babel/traverse","version":"7.0.0","ecosystem":"npm"},"vulnerabilities":[{"id":"GHSA-2"}]}]}]}`
	found, err := NewOSVScanner().parseOSVOutput([]byte(out))
	if err != nil || len(found) != 2 || found[0].Package != "log4j-core" || found[1].Package != "@babel/traverse" {
		t.Errorf("%+v %v", found, err)
	}
}
