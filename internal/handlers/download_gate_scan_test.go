package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/scanner"
)

func TestRespondToVerdict(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name        string
		verdict     downloadgate.Verdict
		wantHandled bool
		wantStatus  int
		wantHeader  string
	}{
		{"allowed", downloadgate.Verdict{}, false, http.StatusOK, ""},
		{"blocked", downloadgate.Verdict{Blocked: true, Reason: "1 critical vulnerabilities (policy allows 0)"}, true, http.StatusForbidden, "X-Securestor-Policy"},
		{"warning", downloadgate.Verdict{Warning: true, Reason: "1 critical vulnerabilities (policy allows 0)"}, false, http.StatusOK, "X-Securestor-Policy-Warning"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			handled := respondToVerdict(c, tt.verdict)
			if handled != tt.wantHandled {
				t.Fatalf("handled = %v, want %v", handled, tt.wantHandled)
			}
			if w.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", w.Code, tt.wantStatus)
			}
			if tt.wantHeader != "" && w.Header().Get(tt.wantHeader) == "" {
				t.Fatalf("missing header %s", tt.wantHeader)
			}
			if tt.verdict.Blocked && !strings.Contains(w.Body.String(), "policy_violation") {
				t.Fatalf("body = %s, want policy_violation code", w.Body.String())
			}
		})
	}
}

func TestWriteTempArtifactStaysInTempDir(t *testing.T) {
	for _, p := range []string{"lodash/-/lodash-4.17.20.tgz", "../../etc/passwd", "/", ""} {
		file, cleanup, err := writeTempArtifact(p, []byte("data"))
		if err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		dir := filepath.Dir(file)
		if !strings.HasPrefix(filepath.Base(dir), "securestor-scan-") {
			t.Fatalf("%q written outside its temp dir: %s", p, file)
		}
		if got, _ := os.ReadFile(file); string(got) != "data" {
			t.Fatalf("%q: content not written", p)
		}
		cleanup()
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("%q: temp dir not removed", p)
		}
	}
	if file, cleanup, _ := writeTempArtifact("pkg/-/pkg-1.0.0.tgz", nil); filepath.Base(file) != "pkg-1.0.0.tgz" {
		cleanup()
		t.Fatalf("scanners need the real file name, got %s", filepath.Base(file))
	} else {
		cleanup()
	}
}

func TestScanArtifactBytesWithoutScannerManager(t *testing.T) {
	if _, err := scanArtifactBytes(context.Background(), nil, nil, "npm", "a.tgz", []byte("x")); err == nil {
		t.Fatal("expected an error, not a clean result, when nothing can scan")
	}
}

// fakeClamscan puts a clamscan on PATH that reports detection for files whose
// name contains "infected", fails for "broken" and is clean otherwise.
func fakeClamscan(t *testing.T) *scanner.MalwareEngine {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
for a in "$@"; do last="$a"; done
case "$1" in --version) echo "ClamAV 1.4.1/27490/Mon Dec 14 08:00:00 2026"; exit 0;; esac
case "$last" in
  *broken*) echo "LibClamAV Error: cannot open database" >&2; exit 2;;
  *infected*) echo "$last: Eicar-Test-Signature FOUND"; echo "Infected files: 1"; exit 1;;
esac
echo "Infected files: 0"; exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "clamscan"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CLAMAV_USE_CLAMD", "")
	return scanner.NewMalwareEngineFromEnv()
}

func TestScanTempArtifactRunsMalwareCheck(t *testing.T) {
	mw := fakeClamscan(t)
	dir := t.TempDir()
	write := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	vulnsOK := func(context.Context) (downloadgate.Counts, error) { return downloadgate.Counts{High: 2}, nil }
	vulnsFail := func(context.Context) (downloadgate.Counts, error) {
		return downloadgate.Counts{}, errors.New("no scanner produced a result")
	}

	res, err := scanTempArtifact(context.Background(), mw, write("clean.jar"), vulnsOK)
	if err != nil || res.Malware != 0 || res.Counts.High != 2 {
		t.Fatalf("clean file: %+v, %v", res, err)
	}

	res, err = scanTempArtifact(context.Background(), mw, write("infected.jar"), vulnsOK)
	if err != nil || res.Malware != 1 || res.Signature != "Eicar-Test-Signature" {
		t.Fatalf("infected file: %+v, %v", res, err)
	}
	if st := res.state(); st.Malware != 1 || !st.Scanned {
		t.Fatalf("state = %+v", st)
	}
	if !strings.Contains(res.malwareReason(), "Eicar-Test-Signature") {
		t.Fatalf("reason = %q", res.malwareReason())
	}

	// A detection decides the download even when the vulnerability scan failed.
	if res, err = scanTempArtifact(context.Background(), mw, write("infected2.jar"), vulnsFail); err != nil || res.Malware != 1 {
		t.Fatalf("infected file, failed vuln scan: %+v, %v", res, err)
	}
	// A ClamAV error is not "clean".
	if _, err = scanTempArtifact(context.Background(), mw, write("broken.jar"), vulnsOK); err == nil {
		t.Fatal("a failed malware scan must fail the scan")
	}
	// Without ClamAV the vulnerability result stands.
	t.Setenv("PATH", t.TempDir())
	if res, err = scanTempArtifact(context.Background(), scanner.NewMalwareEngineFromEnv(), write("other.jar"), vulnsOK); err != nil || res.Counts.High != 2 {
		t.Fatalf("no ClamAV: %+v, %v", res, err)
	}
}
