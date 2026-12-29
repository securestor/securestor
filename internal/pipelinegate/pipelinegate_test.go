package pipelinegate

import (
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/downloadgate"
)

func status(r Result, name string) string {
	for _, c := range r.Checks {
		if c.Name == name {
			return c.Status
		}
	}
	return "missing"
}

func TestDecide(t *testing.T) {
	policy := downloadgate.DefaultPolicy()
	clean := downloadgate.ScanState{Scanned: true}
	critical := downloadgate.ScanState{Scanned: true, Counts: downloadgate.Counts{Critical: 1}}
	base := func(state downloadgate.ScanState) Input {
		return Input{Policy: policy, State: state, Verdict: policy.Evaluate(state), SignsInStore: true, SigStatus: "unsigned"}
	}

	if r := Decide(base(clean)); r.Decision != DecisionPass || !r.Allowed {
		t.Errorf("clean artifact: %+v", r)
	}
	if r := Decide(base(critical)); r.Decision != DecisionFail || r.Allowed || status(r, "vulnerabilities") != StatusFail {
		t.Errorf("critical finding: %+v", r)
	}

	running := base(clean)
	running.ScanRunning = true
	if r := Decide(running); r.Decision != DecisionPending || r.Allowed {
		t.Errorf("running scan: %+v", r)
	}
	if r := Decide(base(downloadgate.ScanState{})); r.Decision != DecisionPending {
		t.Errorf("never scanned: %+v", r)
	}
	failed := base(downloadgate.ScanState{ScanFailed: true})
	if r := Decide(failed); r.Decision != DecisionFail {
		t.Errorf("failed scan with BlockFailed: %+v", r)
	}

	noMalwareScan := downloadgate.ScanState{Scanned: true, MalwareScanFailed: true}
	if r := Decide(base(noMalwareScan)); r.Decision != DecisionFail || status(r, "scan") != StatusFail {
		t.Errorf("failed malware scan: %+v", r)
	}
	lenient := policy
	lenient.BlockFailed = false
	if r := Decide(Input{Policy: lenient, State: noMalwareScan, Verdict: lenient.Evaluate(noMalwareScan), SignsInStore: true}); !r.Allowed || status(r, "scan") != StatusWarn {
		t.Errorf("failed malware scan, allowed: %+v", r)
	}
	// The decision agrees with the download gate, also when the latest scan failed
	for _, state := range []downloadgate.ScanState{{ScanFailed: true, Malware: 1, MalwareScanned: true}, {ScanFailed: true}, {Scanned: true}} {
		p := lenient
		p.RequireMalwareScan = true
		if r := Decide(Input{Policy: p, State: state, Verdict: p.Evaluate(state), SignsInStore: true}); r.Allowed {
			t.Errorf("%+v is refused for download but passes: %+v", state, r)
		}
	}

	warn := policy
	warn.Mode = downloadgate.ModeWarn
	w := Input{Policy: warn, State: critical, Verdict: warn.Evaluate(critical), SignsInStore: true}
	if r := Decide(w); r.Decision != DecisionWarn || !r.Allowed {
		t.Errorf("warn mode: %+v", r)
	}

	// Signature: required by the repository or the pipeline
	sig := base(clean)
	sig.RequireSig = true
	if r := Decide(sig); r.Decision != DecisionFail || status(r, "signature") != StatusFail {
		t.Errorf("unsigned with required signature: %+v", r)
	}
	sig.SigStatus = "verified"
	if r := Decide(sig); r.Decision != DecisionPass {
		t.Errorf("verified signature: %+v", r)
	}
	image := base(clean)
	image.SignsInStore = false
	image.Require.Signature = true
	if r := Decide(image); r.Decision != DecisionWarn || status(r, "signature") != StatusWarn {
		t.Errorf("image signature cannot be checked here: %+v", r)
	}

	// SBOM: a generated one satisfies the pipeline, not the repository policy
	sb := base(clean)
	sb.Require.SBOM, sb.HasGenSBOM = true, true
	if r := Decide(sb); r.Decision != DecisionPass {
		t.Errorf("generated SBOM for pipeline requirement: %+v", r)
	}
	sb.RequireSBOM = true
	if r := Decide(sb); r.Decision != DecisionFail {
		t.Errorf("repository requires an uploaded SBOM: %+v", r)
	}

	// Provenance
	prov := base(clean)
	prov.Require.Provenance = true
	if r := Decide(prov); r.Decision != DecisionFail {
		t.Errorf("missing provenance: %+v", r)
	}
	prov.Provenance = 1
	if r := Decide(prov); r.Decision != DecisionWarn {
		t.Errorf("provenance present, signatures not checked: %+v", r)
	}
	prov.ProvenanceTrust = true
	prov.ProvenanceFailed = 1
	if r := Decide(prov); r.Decision != DecisionFail || !strings.Contains(r.Checks[4].Detail, "1 failed") {
		t.Errorf("provenance present, not verified: %+v", r)
	}
	prov.ProvenanceVerified = 1
	if r := Decide(prov); r.Decision != DecisionPass {
		t.Errorf("verified provenance: %+v", r)
	}

	// Not required: unverified provenance under a trust policy is worth a look
	opt := base(clean)
	opt.Provenance, opt.ProvenanceTrust = 1, true
	if r := Decide(opt); r.Decision != DecisionWarn {
		t.Errorf("unverified, not required: %+v", r)
	}
	opt.ProvenanceTrust = false
	if r := Decide(opt); r.Decision != DecisionPass {
		t.Errorf("unsigned, not required: %+v", r)
	}
}

func TestParseRequirements(t *testing.T) {
	r, err := ParseRequirements(" signature, SBOM ,provenance")
	if err != nil || !r.Signature || !r.SBOM || !r.Provenance {
		t.Errorf("%+v %v", r, err)
	}
	if _, err := ParseRequirements("signature,magic"); err == nil {
		t.Error("unknown requirement accepted")
	}
	if r, err := ParseRequirements(""); err != nil || r != (Requirements{}) {
		t.Errorf("empty: %+v %v", r, err)
	}
}

func TestCICheck(t *testing.T) {
	passed := &BuildEvidence{Name: "fw", Number: "42", Status: "passed", Verified: true}
	for _, tc := range []struct {
		name    string
		require bool
		build   *BuildEvidence
		want    string
	}{
		{"not required, no build", false, nil, StatusSkip},
		{"not required, failed build", false, &BuildEvidence{Name: "fw", Number: "1", Status: "failed"}, StatusSkip},
		{"required, no build", true, nil, StatusFail},
		{"required, running", true, &BuildEvidence{Name: "fw", Number: "1", Status: "running", Verified: true}, StatusPending},
		{"required, failed", true, &BuildEvidence{Name: "fw", Number: "1", Status: "failed", Verified: true}, StatusFail},
		{"required, unverified pass", true, &BuildEvidence{Name: "fw", Number: "1", Status: "passed"}, StatusFail},
		{"required, verified pass", true, passed, StatusPass},
	} {
		c := ciCheck(Input{Require: Requirements{CI: tc.require}, Build: tc.build})
		if c.Status != tc.want || c.Name != "ci" || c.Detail == "" {
			t.Errorf("%s: %+v", tc.name, c)
		}
	}
	r, err := ParseRequirements("sbom, ci")
	if err != nil || !r.CI || !r.SBOM {
		t.Fatalf("ParseRequirements: %+v %v", r, err)
	}
	if _, err := ParseRequirements("tests"); err == nil || !strings.Contains(err.Error(), "ci") {
		t.Fatalf("unknown requirement: %v", err)
	}
}
