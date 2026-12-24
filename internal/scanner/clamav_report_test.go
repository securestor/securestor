package scanner

import "testing"

func TestParseClamOutput(t *testing.T) {
	out := `/tmp/scan/artifact-1.zip: Win.Test.EICAR_HDB-1 FOUND
/tmp/scan/artifact-1.zip: Eicar-Signature FOUND

----------- SCAN SUMMARY -----------
Known viruses: 8700000
Engine version: 1.4.1
Scanned directories: 0
Scanned files: 12
Infected files: 1
Data scanned: 0.01 MB
`
	r := ParseClamOutput(out, "/tmp/scan/artifact-1.zip")
	if r.ScannedFiles != 12 || r.InfectedFiles != 1 {
		t.Fatalf("counts = %d scanned, %d infected", r.ScannedFiles, r.InfectedFiles)
	}
	if len(r.Detections) != 2 {
		t.Fatalf("detections = %v", r.Detections)
	}
	if r.Detections[0].Signature != "Win.Test.EICAR_HDB-1" || r.Detections[0].File != "artifact-1.zip" {
		t.Fatalf("detection = %+v", r.Detections[0])
	}
}

func TestParseClamOutputClean(t *testing.T) {
	r := ParseClamOutput("\n----------- SCAN SUMMARY -----------\nScanned files: 3\nInfected files: 0\n", "/x")
	if r.ScannedFiles != 3 || r.InfectedFiles != 0 || len(r.Detections) != 0 {
		t.Fatalf("clean report = %+v", r)
	}
}

func TestParseClamOutputWithoutSummary(t *testing.T) {
	r := ParseClamOutput("/data/dir/a.bin: Unix.Trojan.Mirai-1 FOUND\n", "/data/dir")
	if r.InfectedFiles != 1 || r.ScannedFiles != 1 || r.Detections[0].File != "a.bin" {
		t.Fatalf("report = %+v", r)
	}
}

func TestParseClamVersion(t *testing.T) {
	e, v, d := ParseClamVersion("ClamAV 1.4.1/27490/Sun Dec 15 09:28:12 2024\n")
	if e != "1.4.1" || v != "27490" || d != "Sun Dec 15 09:28:12 2024" {
		t.Fatalf("got %q %q %q", e, v, d)
	}
	if e, v, _ := ParseClamVersion("ClamAV 1.0.0"); e != "1.0.0" || v != "" {
		t.Fatalf("got %q %q", e, v)
	}
}

func TestClamErrorTextMissingDatabase(t *testing.T) {
	msg := clamErrorText("LibClamAV Error: cli_loaddbdir(): No supported database files found in /var/lib/clamav\nERROR: Can't open file or directory\n", nil)
	if msg != "no virus signature database is installed (run freshclam, or set CLAMAV_DATABASE_PATH)" {
		t.Fatalf("msg = %q", msg)
	}
}
