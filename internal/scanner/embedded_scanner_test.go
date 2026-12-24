package scanner

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func writeTemp(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "img.bin")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEmbeddedIntegrityScannerBlankImage(t *testing.T) {
	p := writeTemp(t, bytes.Repeat([]byte{0xFF}, 4096))
	res, err := NewEmbeddedIntegrityScanner().Scan(context.Background(), p, "firmware")
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.High != 1 {
		t.Errorf("expected 1 high finding, got %+v", res.Summary)
	}
}

func TestFirmwareAnalysisScannerFindsPrivateKey(t *testing.T) {
	data := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("\n-----BEGIN RSA PRIVATE KEY-----\nabc\n")...)
	res, err := NewFirmwareAnalysisScanner().Scan(context.Background(), writeTemp(t, data), "firmware")
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Critical != 1 {
		t.Errorf("expected critical finding, got %+v", res.Summary)
	}
	if res.Metadata["format"] != "elf" {
		t.Errorf("format = %v", res.Metadata["format"])
	}
}

func TestEmbeddedWorkflowsRegistered(t *testing.T) {
	r := NewScannerRegistry()
	for _, typ := range []string{"firmware", "sdk", "fpga", "ota"} {
		if wf := r.GetWorkflowForType(typ); wf == nil || wf.Name != typ {
			t.Errorf("no dedicated workflow for %s: %+v", typ, wf)
		}
	}
}
