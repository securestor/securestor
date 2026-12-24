package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBlintScanReports(t *testing.T) {
	tests := []struct {
		name     string
		coverage string
		findings string
		wantErr  bool
		wantID   string
	}{
		{"finding", `{"units":{"attempted":1,"succeeded":1,"failed":0,"skipped":0}}`, `{"findings":[{"id":"CHECK_NX","severity":"high","title":"NX missing"}]}`, false, "CHECK_NX"},
		{"no findings", `{"units":{"attempted":1,"succeeded":1,"failed":0,"skipped":0}}`, "", false, ""},
		{"unsupported", `{"units":{"attempted":0,"succeeded":0,"failed":0,"skipped":0}}`, "", true, ""},
		{"partial", `{"units":{"attempted":2,"succeeded":1,"failed":1,"skipped":0}}`, "", true, ""},
		{"missing coverage", "", "", true, ""},
		{"malformed findings", `{"units":{"attempted":1,"succeeded":1,"failed":0,"skipped":0}}`, `{"wrong":[]}`, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			script := "#!/bin/sh\n[ \"$1\" = -i ] && [ \"$3\" = -o ] && [ \"$5\" = --no-banner ] || exit 1\n"
			if tt.coverage != "" {
				script += "printf '%s' '" + tt.coverage + "' > \"$4/analysis-coverage.json\"\n"
			}
			if tt.findings != "" {
				script += "printf '%s' '" + tt.findings + "' > \"$4/findings.json\"\n"
			}
			path := filepath.Join(dir, "blint")
			if err := os.WriteFile(path, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			result, err := (&BlintScanner{blintPath: path}).Scan(context.Background(), "/tmp/binary", "generic")
			if (err != nil) != tt.wantErr {
				t.Fatalf("got error %v, want error %v", err, tt.wantErr)
			}
			if err == nil && tt.wantID != "" {
				if len(result.Vulnerabilities) != 1 || result.Vulnerabilities[0].ID != tt.wantID || result.Summary.High != 1 {
					t.Fatalf("unexpected findings: %+v", result)
				}
			}
		})
	}
}

func TestBlintRegisteredInBinaryWorkflows(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "blint"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	manager := NewScannerManager()
	for _, kind := range []string{"generic", "firmware", "ota", "sdk", "fpga"} {
		found := false
		for _, scanner := range manager.GetScannersForType(kind) {
			found = found || scanner.Name() == blintScannerName
		}
		if !found {
			t.Errorf("Blint missing from %s workflow", kind)
		}
	}
}

func TestBlintRealBinary(t *testing.T) {
	path := os.Getenv("BLINT_TEST_BINARY")
	if path == "" {
		t.Skip("set BLINT_TEST_BINARY to test an installed Blint")
	}
	binary, err := os.ReadFile("/bin/ls")
	if err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(t.TempDir(), "staged-artifact")
	if err := os.WriteFile(staged, binary, 0600); err != nil {
		t.Fatal(err)
	}
	scanner := &BlintScanner{blintPath: path}
	result, err := scanner.Scan(context.Background(), staged, "generic")
	if err != nil {
		t.Fatal(err)
	}
	if result.Metadata["analyzed_units"] != 1 {
		t.Fatalf("unexpected coverage: %+v", result.Metadata)
	}
	for _, finding := range result.Vulnerabilities {
		if strings.TrimSpace(finding.ID) == "" {
			t.Fatal("finding has no ID")
		}
	}
	if err := os.WriteFile(staged, []byte("not a binary"), 0600); err != nil {
		t.Fatal(err)
	}
	if result, err := scanner.Scan(context.Background(), staged, "generic"); err != nil || result.Metadata["skipped"] != true {
		t.Fatalf("expected a text file to be skipped, got %+v, %v", result, err)
	}
}
