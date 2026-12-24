package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Found secrets are tried at their provider only when the operator asks for it.
func TestTruffleHogTriesSecretsOnlyWhenAsked(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	bin := filepath.Join(dir, "trufflehog")
	script := "#!/bin/sh\necho \"$@\" >> '" + calls + "'\n" +
		`echo '{"SourceMetadata":{"Data":{"Filesystem":{"file":"a.txt","line":3}}},"DetectorName":"Github","Verified":false}'` + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &TruffleHogScanner{trufflehogPath: bin}

	for _, tc := range []struct {
		setting string
		verify  bool
	}{{"", false}, {"false", false}, {"nonsense", false}, {"true", true}} {
		_ = os.Remove(calls)
		t.Setenv("SCAN_VERIFY_SECRETS", tc.setting)
		res, err := s.Scan(context.Background(), "/x/a.txt", "generic")
		if err != nil {
			t.Fatal(err)
		}
		args, _ := os.ReadFile(calls)
		first, _, _ := strings.Cut(string(args), "\n") // the scan; later calls ask for the version
		if got := !strings.Contains(first, "--no-verification"); got != tc.verify {
			t.Errorf("SCAN_VERIFY_SECRETS=%q: verification %v, want %v (%s)", tc.setting, got, tc.verify, first)
		}
		if len(res.Vulnerabilities) != 1 {
			t.Fatalf("findings: %+v", res.Vulnerabilities)
		}
		// "Verified: false" would say the secret was tried and no longer works
		if d := res.Vulnerabilities[0].Description; strings.Contains(d, "Verified:") != tc.verify {
			t.Errorf("SCAN_VERIFY_SECRETS=%q: %s", tc.setting, d)
		}
	}
}

// OSV-Scanner prints progress next to its report and exits with 1 when it
// finds something. Neither is a failure.
func TestOSVScannerProgressMessagesAreNotTheReport(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "osv-scanner")
	script := "#!/bin/sh\necho 'Starting filesystem walk for root: /' >&2\n" +
		`echo '{"results":[{"packages":[{"package":{"name":"lodash","version":"4.17.4"},"vulnerabilities":[{"id":"GHSA-x","aliases":["PYSEC-1","CVE-2021-1"]}]}]}]}'` + "\nexit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(lock, []byte(`{"lockfileVersion":3}`), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := (&OSVScanner{osvPath: bin}).Scan(context.Background(), lock, "npm")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Vulnerabilities) != 1 || res.Vulnerabilities[0].CVE != "CVE-2021-1" {
		t.Fatalf("findings: %+v", res.Vulnerabilities)
	}
}
