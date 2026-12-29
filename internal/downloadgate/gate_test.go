package downloadgate

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/securestor/securestor/internal/models"
)

func TestEvaluate(t *testing.T) {
	block := DefaultPolicy()
	warn := DefaultPolicy()
	warn.Mode = ModeWarn
	off := DefaultPolicy()
	off.Mode = ModeOff
	strict := DefaultPolicy()
	strict.MaxHigh = 2
	strict.BlockUnscanned = true

	clean := ScanState{Scanned: true}
	oneCritical := ScanState{Scanned: true, Counts: Counts{Critical: 1}}
	threeHigh := ScanState{Scanned: true, Counts: Counts{High: 3}}

	tests := []struct {
		name        string
		policy      Policy
		state       ScanState
		wantBlocked bool
		wantWarning bool
	}{
		{"clean artifact is served", block, clean, false, false},
		{"critical CVE is blocked", block, oneCritical, true, false},
		{"critical CVE only warns in warn mode", warn, oneCritical, false, true},
		{"gate off serves everything", off, oneCritical, false, false},
		{"quarantined is blocked even with no CVEs", block, ScanState{Scanned: true, Quarantined: true}, true, false},
		{"unscanned is served by default", block, ScanState{}, false, false},
		{"unscanned is blocked when required", strict, ScanState{}, true, false},
		{"high CVEs ignored by default", block, threeHigh, false, false},
		{"high CVEs over limit are blocked", strict, threeHigh, true, false},
		{"high CVEs within limit are served", strict, ScanState{Scanned: true, Counts: Counts{High: 2}}, false, false},
		{"malware is blocked with no CVEs", block, ScanState{Scanned: true, Malware: 1}, true, false},
		{"malware is blocked even if critical CVEs are allowed", func() Policy { p := DefaultPolicy(); p.MaxCritical = -1; return p }(), ScanState{Scanned: true, Malware: 2}, true, false},
		{"failed malware scan is blocked", block, ScanState{Scanned: true, MalwareScanFailed: true}, true, false},
		{"failed malware scan only warns in warn mode", warn, ScanState{Scanned: true, MalwareScanFailed: true}, false, true},
		{"gate off serves a failed malware scan", off, ScanState{Scanned: true, MalwareScanFailed: true}, false, false},
		{"malware only warns in warn mode", warn, ScanState{Scanned: true, Malware: 1}, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := tt.policy.Evaluate(tt.state)
			if v.Blocked != tt.wantBlocked || v.Warning != tt.wantWarning {
				t.Fatalf("Evaluate() = %+v, want blocked=%v warning=%v", v, tt.wantBlocked, tt.wantWarning)
			}
			if (v.Blocked || v.Warning) && v.Reason == "" {
				t.Fatal("violation has no reason")
			}
		})
	}
}

func TestPolicyFromEnv(t *testing.T) {
	env := map[string]string{
		"DOWNLOAD_GATE_MODE":                 "WARN",
		"DOWNLOAD_GATE_MAX_CRITICAL":         "2",
		"DOWNLOAD_GATE_MAX_HIGH":             "10",
		"DOWNLOAD_GATE_BLOCK_UNSCANNED":      "true",
		"DOWNLOAD_GATE_SCAN_TIMEOUT":         "30s",
		"DOWNLOAD_GATE_REQUIRE_MALWARE_SCAN": "true",
		"DOWNLOAD_GATE_BLOCK_MALICIOUS":      "false",
		"DOWNLOAD_GATE_MIN_AGE_DAYS":         "3",
		"DOWNLOAD_GATE_EXCEPTIONS":           "@acme/*, left-pad@1.3.0,",
	}
	lookup := func(k, fallback string) string {
		if v, ok := env[k]; ok {
			return v
		}
		return fallback
	}
	got := PolicyFromEnv(lookup)
	want := Policy{Mode: ModeWarn, MaxCritical: 2, MaxHigh: 10, BlockUnscanned: true, BlockFailed: true, RequireMalwareScan: true, ScanTimeout: 30 * time.Second,
		MinAge: 72 * time.Hour, Exceptions: []string{"@acme/*", "left-pad@1.3.0"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PolicyFromEnv() = %+v, want %+v", got, want)
	}

	defaults := PolicyFromEnv(func(_, fallback string) string { return fallback })
	if !reflect.DeepEqual(defaults, DefaultPolicy()) {
		t.Fatalf("defaults = %+v, want %+v", defaults, DefaultPolicy())
	}

	invalid := PolicyFromEnv(func(k, fallback string) string {
		if k == "DOWNLOAD_GATE_MODE" {
			return "sometimes"
		}
		return fallback
	})
	if invalid.Mode != ModeBlock {
		t.Fatalf("invalid mode should fall back to block, got %q", invalid.Mode)
	}
}

func TestCountSeverities(t *testing.T) {
	got := CountSeverities([]string{"CRITICAL", "critical", "High", "MODERATE", "low", "info", ""})
	want := Counts{Critical: 2, High: 1, Medium: 1, Low: 1}
	if got != want {
		t.Fatalf("CountSeverities() = %+v, want %+v", got, want)
	}
}

func TestChainStopsAtFirstError(t *testing.T) {
	blocked := &BlockedError{Reason: "1 critical vulnerabilities"}
	calls := 0
	chain := Chain(
		nil,
		func(context.Context, *models.Artifact) error { calls++; return nil },
		func(context.Context, *models.Artifact) error { calls++; return blocked },
		func(context.Context, *models.Artifact) error { calls++; return nil },
	)
	err := chain(context.Background(), &models.Artifact{})
	if !errors.Is(err, blocked) || !IsBlocked(err) {
		t.Fatalf("chain error = %v, want the blocked error", err)
	}
	if calls != 2 {
		t.Fatalf("checks run = %d, want 2", calls)
	}
}

func TestCheckArtifactDisabledSkipsDatabase(t *testing.T) {
	off := DefaultPolicy()
	off.Mode = ModeOff
	// A nil DB would panic if queried, proving the gate short-circuits.
	if err := New(nil, off).CheckArtifact(context.Background(), &models.Artifact{}); err != nil {
		t.Fatalf("disabled gate returned %v", err)
	}
}

func TestFailedScanIsNotClean(t *testing.T) {
	p := DefaultPolicy()
	if v := p.Evaluate(ScanState{ScanFailed: true}); !v.Blocked {
		t.Fatal("a failed scan must block by default")
	}
	p.BlockFailed = false
	if v := p.Evaluate(ScanState{ScanFailed: true}); v.Blocked {
		t.Fatal("DOWNLOAD_GATE_BLOCK_FAILED=false must let it through")
	}
	env := map[string]string{"DOWNLOAD_GATE_BLOCK_FAILED": "false"}
	if PolicyFromEnv(func(k, d string) string {
		if v, ok := env[k]; ok {
			return v
		}
		return d
	}).BlockFailed {
		t.Fatal("DOWNLOAD_GATE_BLOCK_FAILED=false not applied")
	}
}

func TestWaivedFindingsDoNotCount(t *testing.T) {
	findings := []Finding{
		{CVE: "CVE-2024-1", Severity: "CRITICAL"},
		{CVE: "CVE-2024-2", Severity: "critical"},
		{ID: "GHSA-x", Severity: "high"},
	}
	waived := func(cve, id string) bool { return cve == "CVE-2024-1" || id == "GHSA-x" }

	w := WaivedCounts(findings, waived)
	if w != (Counts{Critical: 1, High: 1}) {
		t.Fatalf("waived counts = %+v", w)
	}
	if WaivedCounts(findings, nil) != (Counts{}) {
		t.Error("no waivers, nothing waived")
	}

	stored := Counts{Critical: 2, High: 1, Low: 4}
	left := stored.Minus(w)
	if left != (Counts{Critical: 1, Low: 4}) {
		t.Fatalf("remaining = %+v", left)
	}
	if (Counts{High: 1}).Minus(Counts{High: 3}).High != 0 {
		t.Error("Minus must not go negative")
	}

	// One critical left: still blocked. Waive it too and the artifact is served.
	if v := DefaultPolicy().Evaluate(ScanState{Scanned: true, Counts: left}); !v.Blocked {
		t.Error("unwaived critical must still block")
	}
	all := func(string, string) bool { return true }
	if v := DefaultPolicy().Evaluate(ScanState{Scanned: true, Counts: stored.Minus(WaivedCounts(findings, all))}); v.Blocked {
		t.Errorf("fully waived artifact blocked: %s", v.Reason)
	}
}

func TestExceptions(t *testing.T) {
	p := Policy{Exceptions: []string{"@acme/*", "npm:react", "left-pad@1.3.0", "@s/one@2.0.0", "org.acme:*", "bad*@1.0.0"}}
	for _, tc := range []struct {
		format, name, version string
		age, malicious        bool
	}{
		{"npm", "@acme/ui", "1.0.0", true, false},
		{"npm", "@acme-evil/ui", "1.0.0", false, false},
		{"npm", "react", "1.0.0", true, false},
		{"pypi", "react", "1.0.0", false, false},
		{"npm", "left-pad", "1.3.0", true, true},
		{"npm", "left-pad", "1.3.1", false, false},
		{"npm", "@s/one", "2.0.0", true, true},
		{"npm", "@s/one", "2.0.1", false, false},
		{"maven", "org.acme:core", "1", true, false},
		{"npm", "badger", "1.0.0", true, false}, // a pattern never lets malware through
	} {
		if got := p.ExemptFromAge(tc.format, tc.name, tc.version); got != tc.age {
			t.Errorf("age %+v: %v", tc, got)
		}
		if got := p.ExemptFromMalicious(tc.format, tc.name, tc.version); got != tc.malicious {
			t.Errorf("malicious %+v: %v", tc, got)
		}
	}
}

func TestKnownMaliciousIsRefused(t *testing.T) {
	p := DefaultPolicy()
	s := ScanState{Scanned: true, KnownMalicious: "evil 1.0.0 (MAL-1)"}
	if v := p.Evaluate(s); !v.Blocked || v.Reason != "known malicious package: evil 1.0.0 (MAL-1)" {
		t.Errorf("%+v", v)
	}
	p.Mode = ModeWarn
	if v := p.Evaluate(s); v.Blocked || !v.Warning {
		t.Errorf("warn: %+v", v)
	}
	p.BlockMalicious = false
	if v := p.Evaluate(s); v != (Verdict{}) {
		t.Errorf("switched off: %+v", v)
	}
}
