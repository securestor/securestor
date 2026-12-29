// Package pipelinegate answers the question a CI/CD pipeline asks before it
// promotes or deploys an artifact: does it meet the security policy? It joins
// the download gate (vulnerabilities, scan state, quarantine), the repository
// trust policy (signature, SBOM) and build provenance into one decision with a
// reason per check, so a pipeline can fail with a useful message.
package pipelinegate

import (
	"fmt"
	"strings"

	"github.com/securestor/securestor/internal/downloadgate"
)

// Decisions, from best to worst for a pipeline.
const (
	DecisionPass    = "pass"    // deploy
	DecisionWarn    = "warn"    // deploy; something needs attention
	DecisionPending = "pending" // wait: a scan is running or has not started
	DecisionFail    = "fail"    // do not deploy
)

// Check statuses.
const (
	StatusPass    = "pass"
	StatusWarn    = "warn"
	StatusPending = "pending"
	StatusFail    = "fail"
	StatusSkip    = "skip" // not required
)

// Check is one part of the decision.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Requirements are extra demands of the pipeline on top of the repository policy.
type Requirements struct {
	Signature  bool
	SBOM       bool
	Provenance bool
	// CI: a verified CI build that passed must have produced the artifact.
	CI bool
}

// ParseRequirements reads a comma-separated list such as "signature,sbom,provenance,ci".
func ParseRequirements(s string) (Requirements, error) {
	var r Requirements
	for _, part := range strings.Split(s, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "":
		case "signature":
			r.Signature = true
		case "sbom":
			r.SBOM = true
		case "provenance":
			r.Provenance = true
		case "ci", "build":
			r.CI = true
		default:
			return r, fmt.Errorf("unknown requirement %q (use signature, sbom, provenance or ci)", part)
		}
	}
	return r, nil
}

// Input is everything known about the artifact.
type Input struct {
	Policy       downloadgate.Policy
	State        downloadgate.ScanState
	Verdict      downloadgate.Verdict
	ScanRunning  bool
	Require      Requirements
	RequireSig   bool   // repository policy
	SigStatus    string // unsigned, verified, invalid, error
	SignsInStore bool   // the type carries blob signatures (not container images)
	RequireSBOM  bool   // repository policy
	HasSBOM      bool   // uploaded or extracted
	HasGenSBOM   bool   // generated during a scan
	Provenance   int    // attestations whose subject matches the artifact
	// ProvenanceTrust: the repository names who may sign provenance, so only
	// attestations whose signature verified count.
	ProvenanceTrust    bool
	ProvenanceVerified int
	ProvenanceFailed   int
	// Workflow is the promotion gate of the scan workflow covering the
	// artifact, when it has one.
	Workflow *Check
	// Build is the best CI build that produced the artifact, if any.
	Build *BuildEvidence
}

// BuildEvidence is the CI build behind an artifact.
type BuildEvidence struct {
	Name     string
	Number   string
	Status   string // running, passed, failed, cancelled
	Verified bool   // reported with a CI identity token
}

// Result is the decision with its checks.
type Result struct {
	Decision string  `json:"decision"`
	Allowed  bool    `json:"allowed"`
	Checks   []Check `json:"checks"`
}

// Decide combines the checks: any fail fails, then pending, then warn.
func Decide(in Input) Result {
	checks := []Check{scanCheck(in), vulnCheck(in), signatureCheck(in), sbomCheck(in), provenanceCheck(in), ciCheck(in)}
	if in.Workflow != nil {
		checks = append(checks, *in.Workflow)
	}
	decision := DecisionPass
	rank := map[string]int{StatusPass: 0, StatusSkip: 0, StatusWarn: 1, StatusPending: 2, StatusFail: 3}
	worst := 0
	for _, c := range checks {
		if rank[c.Status] > worst {
			worst = rank[c.Status]
		}
	}
	switch worst {
	case 1:
		decision = DecisionWarn
	case 2:
		decision = DecisionPending
	case 3:
		decision = DecisionFail
	}
	return Result{Decision: decision, Allowed: decision == DecisionPass || decision == DecisionWarn, Checks: checks}
}

func scanCheck(in Input) Check {
	c := Check{Name: "scan"}
	switch {
	case in.ScanRunning:
		c.Status, c.Detail = StatusPending, "a security scan is running"
	case in.State.ScanFailed:
		c.Status, c.Detail = StatusWarn, "the latest security scan failed"
		if in.Policy.BlockFailed || in.Policy.MalwareScanProblem(in.State) != "" {
			c.Status = StatusFail
		}
	case !in.State.Scanned:
		// Uploads are scanned right away, so an artifact without a finished
		// scan is usually about to get one.
		c.Status, c.Detail = StatusPending, "the artifact has not been scanned yet"
	case in.Policy.MalwareScanProblem(in.State) != "":
		c.Status, c.Detail = StatusWarn, in.Policy.MalwareScanProblem(in.State)
		if in.Verdict.Blocked {
			c.Status = StatusFail
		}
	case in.State.MalwareScanFailed:
		c.Status, c.Detail = StatusWarn, "the latest malware scan failed"
	default:
		c.Status, c.Detail = StatusPass, "the latest security scan completed"
	}
	return c
}

func vulnCheck(in Input) Check {
	c := Check{Name: "vulnerabilities"}
	if !in.State.Scanned && !in.State.Quarantined && in.State.Malware == 0 {
		c.Status, c.Detail = StatusSkip, "no completed scan to evaluate"
		return c
	}
	counts := fmt.Sprintf("%d critical, %d high, %d medium, %d low", in.State.Counts.Critical, in.State.Counts.High,
		in.State.Counts.Medium, in.State.Counts.Low)
	if w := in.State.Waived; w != (downloadgate.Counts{}) {
		counts += fmt.Sprintf(" (%d critical and %d high waived)", w.Critical, w.High)
	}
	switch {
	case in.Verdict.Blocked:
		c.Status, c.Detail = StatusFail, in.Verdict.Reason
	case in.Verdict.Warning:
		c.Status, c.Detail = StatusWarn, in.Verdict.Reason+" (policy mode is warn)"
	case !in.Policy.Enabled():
		c.Status, c.Detail = StatusSkip, "vulnerability policy is off; findings: "+counts
	default:
		c.Status, c.Detail = StatusPass, "within policy: "+counts
	}
	return c
}

func signatureCheck(in Input) Check {
	c := Check{Name: "signature"}
	required := in.RequireSig || in.Require.Signature
	if !in.SignsInStore {
		c.Status, c.Detail = StatusSkip, "container images are signed in the registry; verify them with cosign verify"
		if in.Require.Signature {
			c.Status = StatusWarn
		}
		return c
	}
	status := in.SigStatus
	if status == "" {
		status = "unsigned"
	}
	switch {
	case status == "verified":
		c.Status, c.Detail = StatusPass, "signature verified"
	case required:
		c.Status, c.Detail = StatusFail, fmt.Sprintf("a verified signature is required; signature status is %q", status)
	case status == "invalid":
		c.Status, c.Detail = StatusWarn, "the signature does not verify"
	default:
		c.Status, c.Detail = StatusSkip, fmt.Sprintf("not required (signature status %q)", status)
	}
	return c
}

func sbomCheck(in Input) Check {
	c := Check{Name: "sbom"}
	switch {
	case in.HasSBOM:
		c.Status, c.Detail = StatusPass, "an SBOM is attached"
	case in.RequireSBOM:
		c.Status, c.Detail = StatusFail, "the repository requires an uploaded SBOM; none is attached"
	case in.Require.SBOM && in.HasGenSBOM:
		c.Status, c.Detail = StatusPass, "an SBOM generated by SecureStor is attached"
	case in.Require.SBOM && !in.State.Scanned:
		c.Status, c.Detail = StatusPending, "the SBOM is generated during the scan"
	case in.Require.SBOM:
		c.Status, c.Detail = StatusFail, "an SBOM is required; none is attached"
	case in.HasGenSBOM:
		c.Status, c.Detail = StatusSkip, "not required (an SBOM generated by SecureStor is attached)"
	default:
		c.Status, c.Detail = StatusSkip, "not required"
	}
	return c
}

func provenanceCheck(in Input) Check {
	c := Check{Name: "provenance"}
	req := in.Require.Provenance
	switch {
	case in.ProvenanceTrust && in.ProvenanceVerified > 0:
		c.Status, c.Detail = StatusPass, fmt.Sprintf("%d provenance attestation(s) verified against the repository's trust policy", in.ProvenanceVerified)
	case in.ProvenanceTrust && in.Provenance > 0:
		c.Status = StatusWarn
		if req {
			c.Status = StatusFail
		}
		c.Detail = fmt.Sprintf("%d provenance attestation(s), none signed by the signer the repository's trust policy names", in.Provenance)
		if in.ProvenanceFailed > 0 {
			c.Detail += fmt.Sprintf(" (%d failed verification)", in.ProvenanceFailed)
		}
	case in.Provenance > 0 && req:
		c.Status, c.Detail = StatusWarn, fmt.Sprintf("%d provenance attestation(s) match the artifact digest, but their signatures are not checked: set a provenance key or signer identity in the repository's trust policy", in.Provenance)
	case in.Provenance > 0:
		c.Status, c.Detail = StatusPass, fmt.Sprintf("%d provenance attestation(s) match the artifact digest (signatures not checked)", in.Provenance)
	case req:
		c.Status, c.Detail = StatusFail, "build provenance is required; no attestation matches the artifact digest"
	default:
		c.Status, c.Detail = StatusSkip, "not required"
	}
	return c
}

// ciCheck: with require=ci, a verified CI build that passed must have
// produced the artifact. Builds reported without a CI identity token are
// shown but never count: anyone with an API key could report them.
func ciCheck(in Input) Check {
	c := Check{Name: "ci"}
	b := in.Build
	if b == nil {
		c.Status, c.Detail = StatusSkip, "not required; no CI build produced this artifact"
		if in.Require.CI {
			c.Status, c.Detail = StatusFail, "a passing CI build is required; no build produced this artifact"
		}
		return c
	}
	which := fmt.Sprintf("build %s #%s", b.Name, b.Number)
	if !in.Require.CI {
		verified := "verified"
		if !b.Verified {
			verified = "not verified"
		}
		c.Status, c.Detail = StatusSkip, fmt.Sprintf("not required; %s %s (%s)", which, b.Status, verified)
		return c
	}
	switch {
	case b.Status == "running":
		c.Status, c.Detail = StatusPending, which+" is still running"
	case b.Status != "passed":
		c.Status, c.Detail = StatusFail, which+" "+b.Status
	case !b.Verified:
		c.Status, c.Detail = StatusFail, which+" passed, but was reported without a CI identity token; only verified builds count"
	default:
		c.Status, c.Detail = StatusPass, which+" passed (verified CI identity)"
	}
	return c
}
