package scanner

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/sbom"
)

const fakeGrypeOutput = `{"matches":[{"vulnerability":{"id":"CVE-2024-0001","severity":"High","description":"bad"},
"artifact":{"name":"openssl","version":"3.0.13"},"relatedVulnerabilities":[]}]}`

// stageSBOM writes a file where the preparation step would, so the scanner accepts it.
func stageSBOM(t *testing.T) string {
	t.Helper()
	f, err := os.CreateTemp("", sbom.StagePrefix+"*.json")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	t.Cleanup(func() { os.Remove(f.Name()) })
	return f.Name()
}

func fakeGrype(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "grype")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func okMeta(path string, missingVersion int) map[string]interface{} {
	return map[string]interface{}{
		sbom.MetaState: sbom.StateOK, sbom.MetaPath: path, sbom.MetaFormat: "cyclonedx",
		sbom.MetaSource: "uploaded", sbom.MetaComponents: 10, sbom.MetaMissingVersion: missingVersion,
	}
}

func ids(r *ScanResult) []string {
	var out []string
	for _, v := range r.Vulnerabilities {
		out = append(out, v.ID)
	}
	return out
}

func TestFirmwareSBOMScannerMissingAndInvalid(t *testing.T) {
	s := NewFirmwareSBOMScanner()
	cases := map[string]struct {
		meta map[string]interface{}
		want string
	}{
		"missing": {map[string]interface{}{sbom.MetaState: sbom.StateMissing}, "SBOM-MISSING"},
		"invalid": {map[string]interface{}{sbom.MetaState: sbom.StateInvalid, sbom.MetaError: "bad.json: invalid sbom"}, "SBOM-INVALID"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := s.ScanWithMetadata(context.Background(), "", "firmware", tc.meta)
			if err != nil {
				t.Fatal(err)
			}
			if got := ids(res); len(got) != 1 || got[0] != tc.want {
				t.Fatalf("findings = %v, want [%s]", got, tc.want)
			}
			if res.Summary.Medium != 1 {
				t.Errorf("summary = %+v", res.Summary)
			}
		})
	}

	res, _ := s.ScanWithMetadata(context.Background(), "", "firmware", map[string]interface{}{sbom.MetaState: sbom.StateInvalid, sbom.MetaError: "bad.json: no components"})
	if !strings.Contains(res.Vulnerabilities[0].Description, "bad.json: no components") {
		t.Error("the validation error must reach the finding so the publisher can fix the SBOM")
	}
}

func TestFirmwareSBOMScannerUnknownStateIsReportedNotHidden(t *testing.T) {
	s := NewFirmwareSBOMScanner()
	for name, meta := range map[string]map[string]interface{}{
		"no metadata":   nil,
		"unknown state": {sbom.MetaState: "weird"},
		"staging error": {sbom.MetaState: sbom.StateError},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := s.ScanWithMetadata(context.Background(), "", "firmware", meta)
			if err != nil {
				t.Fatal(err)
			}
			if res.Metadata[ScanErrorMetadataKey] == nil || len(res.Vulnerabilities) != 0 {
				t.Fatalf("expected a scan error and no findings, got %+v", res)
			}
		})
	}
}

func TestFirmwareSBOMScannerMatchesComponentsWithGrype(t *testing.T) {
	s := &FirmwareSBOMScanner{grypePath: fakeGrype(t, "cat <<'EOF'\n"+fakeGrypeOutput+"\nEOF")}
	res, err := s.ScanWithMetadata(context.Background(), "", "firmware", okMeta(stageSBOM(t), 0))
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(res); len(got) != 1 || got[0] != "CVE-2024-0001" {
		t.Fatalf("findings = %v", got)
	}
	if res.Summary.High != 1 || res.Metadata["matched_vulnerabilities"] != 1 {
		t.Errorf("summary/metadata = %+v / %+v", res.Summary, res.Metadata)
	}
	if res.Vulnerabilities[0].Package != "openssl" {
		t.Errorf("package = %q", res.Vulnerabilities[0].Package)
	}
}

func TestFirmwareSBOMScannerFlagsUnmatchableComponents(t *testing.T) {
	s := &FirmwareSBOMScanner{grypePath: fakeGrype(t, `echo '{"matches":[]}'`)}
	res, err := s.ScanWithMetadata(context.Background(), "", "firmware", okMeta(stageSBOM(t), 4))
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(res); len(got) != 1 || got[0] != "SBOM-INCOMPLETE" || res.Summary.Low != 1 {
		t.Fatalf("findings = %v, summary = %+v", got, res.Summary)
	}
	if !strings.Contains(res.Vulnerabilities[0].Description, "4 of 10") {
		t.Errorf("description = %q", res.Vulnerabilities[0].Description)
	}
}

func TestFirmwareSBOMScannerGrypeFailurePropagates(t *testing.T) {
	s := &FirmwareSBOMScanner{grypePath: fakeGrype(t, "echo db error >&2; exit 2")}
	if _, err := s.ScanWithMetadata(context.Background(), "", "firmware", okMeta(stageSBOM(t), 0)); err == nil {
		t.Fatal("a failing grype run must surface as a scanner failure, not as zero findings")
	}
}

func TestFirmwareSBOMScannerWithoutGrypeReportsScanError(t *testing.T) {
	s := &FirmwareSBOMScanner{grypePath: filepath.Join(t.TempDir(), "no-such-grype")}
	res, err := s.ScanWithMetadata(context.Background(), "", "firmware", okMeta(stageSBOM(t), 0))
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata[ScanErrorMetadataKey] == nil {
		t.Fatal("a missing grype binary must be reported so the scan is not mistaken for a clean result")
	}
}

func TestFirmwareSBOMScannerRejectsUnstagedPaths(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	s := &FirmwareSBOMScanner{grypePath: fakeGrype(t, "touch "+marker+"\necho '{\"matches\":[]}'")}

	outside := filepath.Join(t.TempDir(), sbom.StagePrefix+"x.json")
	if err := os.WriteFile(outside, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{
		"outside temp dir": outside,
		"system file":      "/etc/passwd",
		"wrong prefix":     filepath.Join(os.TempDir(), "other.json"),
		"empty":            "",
	} {
		t.Run(name, func(t *testing.T) {
			res, err := s.ScanWithMetadata(context.Background(), "", "firmware", okMeta(p, 0))
			if err != nil {
				t.Fatal(err)
			}
			if res.Metadata[ScanErrorMetadataKey] == nil {
				t.Error("an unrecognised path must not be scanned silently")
			}
			if _, err := os.Stat(marker); err == nil {
				t.Fatal("grype ran against a path that was not staged by the preparation step")
			}
		})
	}
}

func TestFirmwareSBOMScannerRegisteredInFirmwareWorkflows(t *testing.T) {
	r := NewScannerRegistry()
	for _, typ := range []string{"firmware", "ota"} {
		wf := r.GetWorkflowForType(typ)
		if wf == nil {
			t.Fatalf("no workflow for %s", typ)
		}
		found := false
		for _, name := range wf.Scanners {
			found = found || name == firmwareSBOMScannerName
		}
		if !found {
			t.Errorf("%s workflow does not include %s", typ, firmwareSBOMScannerName)
		}
	}
}

type zipEntry struct {
	name    string
	body    string
	symlink bool
	deflate bool
}

func buildZip(t *testing.T, entries []zipEntry) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Store}
		if e.deflate {
			h.Method = zip.Deflate
		}
		if e.symlink {
			h.SetMode(os.ModeSymlink | 0o777)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return writeTemp(t, buf.Bytes())
}

const pemKey = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA PRIVATE KEY-----\n"

func TestFirmwareAnalysisFindsSecretsInsideZipEntries(t *testing.T) {
	// Repeated text deflates well, so the marker is not visible in the raw archive bytes.
	secret := strings.Repeat("filler line\n", 200) + pemKey
	p := buildZip(t, []zipEntry{
		{name: "rootfs/etc/ssl/private/server.key", body: secret, deflate: true},
		{name: "rootfs/etc/app.conf", body: "password = hunter2hunter2", deflate: true},
		{name: "readme.txt", body: "hello", deflate: true},
	})
	raw, _ := os.ReadFile(p)
	if bytes.Contains(raw, []byte("BEGIN RSA PRIVATE KEY")) {
		t.Fatal("test precondition: the key must not be visible in the compressed bytes")
	}

	res, err := NewFirmwareAnalysisScanner().Scan(context.Background(), p, "firmware")
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Critical != 1 || res.Summary.Medium != 1 {
		t.Fatalf("summary = %+v, findings = %v", res.Summary, ids(res))
	}
	var key Vulnerability
	for _, v := range res.Vulnerabilities {
		if v.ID == "FIRMWARE-PRIVATE-KEY" {
			key = v
		}
	}
	if !strings.Contains(key.Description, "rootfs/etc/ssl/private/server.key") {
		t.Errorf("the finding must name the entry: %q", key.Description)
	}
	if res.Metadata["format"] != "zip" || res.Metadata["entries_scanned"] != 3 {
		t.Errorf("metadata = %+v", res.Metadata)
	}
}

func TestFirmwareAnalysisZipDoesNotDoubleReportStoredEntries(t *testing.T) {
	p := buildZip(t, []zipEntry{{name: "key.pem", body: pemKey}}) // stored: visible in the raw bytes too
	res, err := NewFirmwareAnalysisScanner().Scan(context.Background(), p, "firmware")
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Critical != 1 || res.Summary.Total != 1 {
		t.Fatalf("expected exactly one finding, got %+v (%v)", res.Summary, ids(res))
	}
}

func TestFirmwareAnalysisZipSkipsUnsafeEntries(t *testing.T) {
	p := buildZip(t, []zipEntry{
		{name: "../../etc/key.pem", body: pemKey},
		{name: "/abs/key.pem", body: pemKey},
		{name: `win\key.pem`, body: pemKey},
		{name: "link.pem", body: pemKey, symlink: true},
		{name: "ok.txt", body: "fine"},
	})
	res, err := NewFirmwareAnalysisScanner().Scan(context.Background(), p, "firmware")
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Total != 0 {
		t.Fatalf("unsafe entries must not be analysed: %v", ids(res))
	}
	if res.Metadata["entries_scanned"] != 1 || res.Metadata["entries_skipped"] != 4 {
		t.Errorf("metadata = %+v", res.Metadata)
	}
}

func TestFirmwareAnalysisZipEntryLimit(t *testing.T) {
	entries := make([]zipEntry, 0, maxZipEntries+5)
	for i := 0; i < maxZipEntries+5; i++ {
		entries = append(entries, zipEntry{name: fmt.Sprintf("f/%d.txt", i), body: "x"})
	}
	p := buildZip(t, entries)
	res, err := NewFirmwareAnalysisScanner().Scan(context.Background(), p, "firmware")
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata["archive_truncated"] != true || res.Metadata["entries_scanned"] != maxZipEntries {
		t.Fatalf("metadata = %+v", res.Metadata)
	}
	if got := ids(res); len(got) != 1 || got[0] != "FIRMWARE-ARCHIVE-PARTIAL" {
		t.Fatalf("a partial inspection must be reported, got %v", got)
	}
}

func TestFirmwareAnalysisZipHonoursCancellation(t *testing.T) {
	p := buildZip(t, []zipEntry{{name: "a.txt", body: "x"}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewFirmwareAnalysisScanner().Scan(ctx, p, "firmware"); err == nil {
		t.Fatal("expected the cancelled context to stop the scan")
	}
}

// A generated SBOM (from an earlier scan) still lets components be matched, but the supplier
// SBOM is reported missing on every scan, not only the first, and the generator's unversioned
// components are not blamed on the publisher.
func TestFirmwareSBOMScannerGeneratedSBOMStillReportsMissing(t *testing.T) {
	s := &FirmwareSBOMScanner{grypePath: fakeGrype(t, "cat <<'EOF'\n"+fakeGrypeOutput+"\nEOF")}
	meta := okMeta(stageSBOM(t), 3)
	meta[sbom.MetaSource] = sbom.SourceGenerated
	res, err := s.ScanWithMetadata(context.Background(), "", "firmware", meta)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(res); len(got) != 2 || got[0] != "SBOM-MISSING" || got[1] != "CVE-2024-0001" {
		t.Fatalf("findings = %v, want [SBOM-MISSING CVE-2024-0001]", got)
	}
	if !strings.Contains(res.Vulnerabilities[0].Description, "generated by SecureStor") {
		t.Errorf("description = %q", res.Vulnerabilities[0].Description)
	}
}

// A generic or SDK artifact has an SBOM only when the publisher supplies one: that SBOM is
// matched, and without one the scanner reports nothing (no CRA findings, no scan error).
func TestSBOMScannerMatchesSuppliedSBOMOnOtherTypes(t *testing.T) {
	s := &FirmwareSBOMScanner{grypePath: fakeGrype(t, "cat <<'EOF'\n"+fakeGrypeOutput+"\nEOF")}
	for _, typ := range []string{"generic", "sdk"} {
		t.Run(typ, func(t *testing.T) {
			if !s.Supports(typ) {
				t.Fatalf("%s must be supported", typ)
			}
			res, err := s.ScanWithMetadata(context.Background(), "", typ, okMeta(stageSBOM(t), 4))
			if err != nil {
				t.Fatal(err)
			}
			if got := ids(res); len(got) != 1 || got[0] != "CVE-2024-0001" {
				t.Fatalf("findings = %v; only matched vulnerabilities belong here, no SBOM quality findings", got)
			}
			for name, meta := range map[string]map[string]interface{}{
				"no metadata": nil,
				"missing":     {sbom.MetaState: sbom.StateMissing},
				"invalid":     {sbom.MetaState: sbom.StateInvalid, sbom.MetaError: "bom.json: bad"},
			} {
				res, err := s.ScanWithMetadata(context.Background(), "", typ, meta)
				if err != nil {
					t.Fatal(err)
				}
				if len(res.Vulnerabilities) != 0 || res.Metadata[ScanErrorMetadataKey] != nil || res.Metadata["skipped"] != true {
					t.Errorf("%s: expected a quiet skip, got %+v", name, res)
				}
			}
		})
	}
}

func TestSBOMScannerInGenericAndSDKWorkflows(t *testing.T) {
	r := NewScannerRegistry()
	for _, typ := range []string{"generic", "sdk"} {
		found := false
		for _, name := range r.GetWorkflowForType(typ).Scanners {
			found = found || name == firmwareSBOMScannerName
		}
		if !found {
			t.Errorf("%s workflow does not include %s", typ, firmwareSBOMScannerName)
		}
	}
}

func TestGenericWorkflowMatchesPackages(t *testing.T) {
	for _, name := range NewScannerRegistry().GetWorkflowForType("generic").Scanners {
		if name == NewSyftScanner().Name() {
			return
		}
	}
	t.Error("generic workflow does not include Syft/Grype")
}
