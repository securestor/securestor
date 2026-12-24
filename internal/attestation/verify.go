package attestation

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
)

// Trust says whose signatures a repository accepts on provenance: a public
// key, or a keyless (Fulcio) signer identity with its OIDC issuer.
type Trust struct {
	PublicKey  string // PEM public key
	Identity   string // certificate identity, e.g. https://github.com/org/repo/.github/workflows/release.yml@refs/tags/v1.0.0
	OIDCIssuer string // e.g. https://token.actions.githubusercontent.com
	IgnoreTlog bool   // skip the Rekor transparency log check (air-gapped sites)

	// PQPublicKey, when set, is an ML-DSA-65 key whose co-signature is
	// required in addition to the classical signature (see dsse.go).
	PQPublicKey string
}

// Configured reports whether signatures can be checked at all.
func (t Trust) Configured() bool {
	return strings.TrimSpace(t.PublicKey) != "" || (t.Identity != "" && t.OIDCIssuer != "")
}

// Validate checks the trust settings are usable.
func (t Trust) Validate() error {
	if (t.Identity == "") != (t.OIDCIssuer == "") {
		return fmt.Errorf("provenance identity and OIDC issuer must be set together")
	}
	if pq := strings.TrimSpace(t.PQPublicKey); pq != "" {
		if !t.Configured() {
			return fmt.Errorf("the ML-DSA-65 provenance key adds to a classical signer: set a provenance public key or a signer identity and issuer too")
		}
		if _, err := ParsePQPublicKey(pq); err != nil {
			return fmt.Errorf("provenance ML-DSA-65 key: %v", err)
		}
	}
	if k := strings.TrimSpace(t.PublicKey); k != "" {
		block, _ := pem.Decode([]byte(k))
		if block == nil {
			return fmt.Errorf("provenance public key is not PEM")
		}
		if _, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
			return fmt.Errorf("provenance public key is not a PKIX public key: %v", err)
		}
	}
	return nil
}

// Verification statuses.
const (
	StatusVerified   = "verified"   // the signature checks out against the repository's trust settings
	StatusFailed     = "failed"     // signed, but the signature, signer or digest does not check out
	StatusUnverified = "unverified" // signed, but the repository has no provenance trust settings
	StatusUnsigned   = "unsigned"   // a bare statement
	StatusError      = "error"      // verification could not run (cosign missing, timeout)
)

// Verification is the outcome of checking an attestation's signature.
type Verification struct {
	Status   string
	Method   string // cosign-key or cosign-keyless, with "+ml-dsa-65" when a post-quantum co-signature was also checked
	SignedBy string
	Error    string
}

// Verifier checks a signed attestation document.
type Verifier interface {
	Verify(ctx context.Context, doc []byte, p *Parsed, digest string, trust Trust) Verification
}

// Check decides the status of a parsed attestation, running v only when
// there is a signature and something to check it against.
func Check(ctx context.Context, v Verifier, doc []byte, p *Parsed, digest string, trust Trust) Verification {
	switch {
	case !p.Signed:
		return Verification{Status: StatusUnsigned}
	case !trust.Configured():
		return Verification{Status: StatusUnverified}
	case v == nil:
		return Verification{Status: StatusError, Error: "no signature verifier is configured"}
	}
	res := v.Verify(ctx, doc, p, digest, trust)
	if res.Status != StatusVerified || strings.TrimSpace(trust.PQPublicKey) == "" {
		return res
	}
	// Hybrid: the classical signature verified; the ML-DSA-65 one must too.
	d, err := readDocument(doc, p.Format)
	if err == nil {
		err = verifyPQ(&d.env, trust.PQPublicKey)
	}
	if err != nil {
		return Verification{Status: StatusFailed, Method: res.Method + "+ml-dsa-65", SignedBy: res.SignedBy, Error: err.Error()}
	}
	res.Method += "+ml-dsa-65"
	return res
}

// CosignVerifier runs `cosign verify-blob-attestation` against the artifact
// digest, so the artifact itself is not needed. It checks the signature, the
// signer (key or certificate identity and issuer), the predicate type and that
// a subject has the digest.
type CosignVerifier struct {
	Binary  string
	Timeout time.Duration
	probe   cosignProbe
}

// NewCosignVerifier uses cosign from PATH.
func NewCosignVerifier() *CosignVerifier {
	return &CosignVerifier{Binary: "cosign", Timeout: 2 * time.Minute}
}

// Available reports whether cosign is installed.
func (v *CosignVerifier) Available() bool {
	_, err := exec.LookPath(v.Binary)
	return err == nil
}

// Verify implements Verifier.
func (v *CosignVerifier) Verify(ctx context.Context, doc []byte, p *Parsed, digest string, trust Trust) Verification {
	keyed := strings.TrimSpace(trust.PublicKey) != ""
	res := Verification{Method: "cosign-keyless"}
	if keyed {
		res.Method = "cosign-key"
	}
	failed := func(status, format string, a ...interface{}) Verification {
		res.Status, res.Error = status, fmt.Sprintf(format, a...)
		return res
	}
	if !v.Available() {
		return failed(StatusError, "cosign is not installed on the server")
	}
	digest = NormalizeDigest(digest)
	if !hexDigest.MatchString(digest) {
		return failed(StatusFailed, "the artifact has no SHA-256 digest")
	}
	if info := v.Info(ctx); !info.Supported {
		return failed(StatusError, "%s", info.Problem)
	}
	d, err := readDocument(doc, p.Format)
	if err != nil {
		return failed(StatusFailed, "%v", err)
	}
	classical, _ := d.env.Split()
	if len(classical) == 0 {
		return failed(StatusFailed, "the envelope has no classical signature; an ML-DSA-65 co-signature alone is not accepted")
	}
	if !keyed && p.Format != FormatBundle {
		if classical[0].Cert != "" {
			return failed(StatusFailed, "this envelope carries a signing certificate but no transparency-log proof (the slsa-github-generator .intoto.jsonl layout); "+
				"short-lived keyless certificates can only be checked with the log proof in a Sigstore bundle: upload the bundle instead "+
				"(actions/attest-build-provenance and `gh attestation download`, or `cosign attest-blob --bundle`)")
		}
		return failed(StatusFailed, "keyless verification needs a Sigstore bundle (with the signing certificate and log proof); upload the .sigstore.json bundle instead of the bare DSSE envelope")
	}

	dir, err := os.MkdirTemp("", "attestation-verify-*")
	if err != nil {
		return failed(StatusError, "work directory: %v", err)
	}
	defer os.RemoveAll(dir)
	docPath := filepath.Join(dir, "attestation.sigstore.json")

	// --flag=value so that no value can be read as another flag. cosign v3
	// reads only bundles (--signature is deprecated), so a bare envelope is
	// wrapped in one; the transparency-log check then needs ignore_tlog.
	args := []string{"verify-blob-attestation",
		"--bundle=" + docPath,
		"--type=" + p.Statement.PredicateType,
		"--digest=" + digest, "--digestAlg=sha256"}
	if keyed {
		keyPath := filepath.Join(dir, "key.pub")
		if err := os.WriteFile(keyPath, []byte(trust.PublicKey), 0o600); err != nil {
			return failed(StatusError, "write key: %v", err)
		}
		args = append(args, "--key="+keyPath)
		res.SignedBy = "trusted public key"
	} else {
		args = append(args, "--certificate-identity="+trust.Identity, "--certificate-oidc-issuer="+trust.OIDCIssuer)
		res.SignedBy = trust.Identity
	}
	if trust.IgnoreTlog {
		args = append(args, "--insecure-ignore-tlog=true")
	}

	timeout := v.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// A bundle holds one signature: try each classical signature in turn,
	// and accept the envelope when any of them verifies.
	var lastErr string
	for _, sig := range classical {
		bundle, err := d.bundleWith(sig)
		if err != nil {
			return failed(StatusError, "build bundle: %v", err)
		}
		if err := os.WriteFile(docPath, bundle, 0o600); err != nil {
			return failed(StatusError, "write attestation: %v", err)
		}
		var stderr bytes.Buffer
		cmd := toolenv.Command(cctx, v.Binary, args...)
		cmd.Stderr = &stderr
		cmd.Env = append(cmd.Env, "COSIGN_YES=true")
		err = cmd.Run()
		if err == nil {
			res.Status = StatusVerified
			return res
		}
		if cctx.Err() != nil {
			return failed(StatusError, "cosign timed out after %s", timeout)
		}
		if _, ok := err.(*exec.ExitError); !ok {
			return failed(StatusError, "cosign could not run: %v", err)
		}
		lastErr = cosignMessage(stderr.String())
	}
	return failed(StatusFailed, "%s", lastErr)
}

// cosignMessage keeps the useful line of cosign's error output.
func cosignMessage(out string) string {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "WARNING") {
			continue
		}
		l = strings.TrimPrefix(l, "Error: ")
		l = strings.TrimPrefix(l, "error during command execution: ")
		lines = append(lines, l)
	}
	msg := "signature verification failed"
	if len(lines) > 0 {
		msg = lines[len(lines)-1]
	}
	return clip(msg, 500)
}
