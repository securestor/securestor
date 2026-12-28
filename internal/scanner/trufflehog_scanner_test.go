package scanner

import (
	"strings"
	"testing"
)

func TestParseTruffleHogOutputNonASCII(t *testing.T) {
	output := []byte(`{"DetectorName":"Café Detector","Redacted":"secret-é","SourceMetadata":{"Data":{"Filesystem":{"file":"café.txt","line":3}}}}`)

	vulns, err := NewTruffleHogScanner().parseTruffleHogOutput(output, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 {
		t.Fatalf("got %d findings, want 1", len(vulns))
	}
	for _, want := range []string{"Café Detector", "café.txt", "secret-é"} {
		if !strings.Contains(vulns[0].Description, want) {
			t.Errorf("Description = %q, want it to contain %q", vulns[0].Description, want)
		}
	}
	if strings.Contains(vulns[0].Description, "Ã©") {
		t.Errorf("Description contains garbled characters: %q", vulns[0].Description)
	}
}

func TestParseTruffleHogOutputReadableNextToBroken(t *testing.T) {
	const secret = "made-up-secret-value"
	output := []byte("not json " + secret + "\n" +
		`{"DetectorName":"Generic","Redacted":"redacted-value"}` + "\n")

	vulns, err := NewTruffleHogScanner().parseTruffleHogOutput(output, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 {
		t.Fatalf("got %d findings, want 1", len(vulns))
	}
	if vulns[0].Title != "Generic Secret Found" {
		t.Errorf("Title = %q, want %q", vulns[0].Title, "Generic Secret Found")
	}
}

func TestParseTruffleHogOutputAllBroken(t *testing.T) {
	const secret = "made-up-secret-value"
	output := []byte("not json " + secret + "\n" + "still not json " + secret)

	vulns, err := NewTruffleHogScanner().parseTruffleHogOutput(output, "", false)
	if err == nil {
		t.Fatal("expected an error when no line can be parsed")
	}
	if len(vulns) != 0 {
		t.Errorf("got %d findings, want 0", len(vulns))
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error contains secret: %q", err.Error())
	}
}

func TestParseTruffleHogOutputEmpty(t *testing.T) {
	vulns, err := NewTruffleHogScanner().parseTruffleHogOutput(nil, "", false)
	if err != nil {
		t.Fatalf("unexpected error for empty output: %v", err)
	}
	if len(vulns) != 0 {
		t.Errorf("got %d findings, want 0", len(vulns))
	}
}
