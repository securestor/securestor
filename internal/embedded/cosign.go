package embedded

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
)

// SignatureMaterial is what a publisher uploads alongside an artifact.
// Provide either Bundle (Sigstore bundle JSON, preferred) or Signature (base64) + optional Certificate (PEM).
type SignatureMaterial struct {
	Bundle      json.RawMessage `json:"bundle,omitempty"`
	Signature   string          `json:"signature,omitempty"`
	Certificate string          `json:"certificate,omitempty"`
}

// Validate checks the material is usable and bounded in size.
func (m *SignatureMaterial) Validate() error {
	if len(m.Bundle) == 0 && m.Signature == "" {
		return errors.New("either bundle or signature is required")
	}
	if len(m.Bundle) > 0 && !json.Valid(m.Bundle) {
		return errors.New("bundle is not valid JSON")
	}
	if len(m.Bundle)+len(m.Signature)+len(m.Certificate) > 1<<20 {
		return errors.New("signature material exceeds 1 MiB")
	}
	return nil
}

// VerifyPolicy is the trust configuration used to verify a signature.
type VerifyPolicy struct {
	PublicKey      string // PEM public key (key-based signing)
	Identity       string // certificate identity (keyless signing)
	OIDCIssuer     string // certificate OIDC issuer (keyless signing)
	IgnoreTlog     bool   // skip the Rekor transparency-log check (air-gapped sites)
	ExpectedSigner string
}

// VerifyResult is the outcome of a verification.
type VerifyResult struct {
	Verified bool
	Method   string
	SignedBy string
	Error    string
}

// SignatureVerifier verifies a blob signature. Implementations are swappable, for example to
// add GPG or a KMS-backed verifier without touching callers.
type SignatureVerifier interface {
	Available() bool
	Verify(ctx context.Context, blobPath string, material *SignatureMaterial, policy *VerifyPolicy) *VerifyResult
}

// CosignVerifier verifies blobs by running `cosign verify-blob`.
type CosignVerifier struct {
	binary  string
	timeout time.Duration
}

// NewCosignVerifier returns a verifier using the cosign binary found on PATH.
func NewCosignVerifier() *CosignVerifier {
	return &CosignVerifier{binary: "cosign", timeout: 2 * time.Minute}
}

// Available reports whether the cosign binary is installed.
func (v *CosignVerifier) Available() bool {
	_, err := exec.LookPath(v.binary)
	return err == nil
}

// Verify checks the signature over blobPath against the policy.
func (v *CosignVerifier) Verify(ctx context.Context, blobPath string, material *SignatureMaterial, policy *VerifyPolicy) *VerifyResult {
	fail := func(format string, a ...interface{}) *VerifyResult {
		return &VerifyResult{Method: "cosign", Error: fmt.Sprintf(format, a...)}
	}

	if !v.Available() {
		return fail("cosign binary not found on the server")
	}
	if err := material.Validate(); err != nil {
		return fail("%v", err)
	}
	keyed := strings.TrimSpace(policy.PublicKey) != ""
	keyless := policy.Identity != "" && policy.OIDCIssuer != ""
	if !keyed && !keyless {
		return fail("trust policy has neither a public key nor a certificate identity and issuer")
	}

	dir, err := os.MkdirTemp("", "cosign-verify-*")
	if err != nil {
		return fail("failed to create work dir: %v", err)
	}
	defer os.RemoveAll(dir)

	// Arguments use the --flag=value form so a value can never be parsed as another flag.
	args := []string{"verify-blob"}
	method := "cosign-keyless"

	if keyed {
		method = "cosign-key"
		keyPath := filepath.Join(dir, "cosign.pub")
		if err := os.WriteFile(keyPath, []byte(policy.PublicKey), 0600); err != nil {
			return fail("failed to write public key: %v", err)
		}
		args = append(args, "--key="+keyPath)
	} else {
		args = append(args,
			"--certificate-identity="+policy.Identity,
			"--certificate-oidc-issuer="+policy.OIDCIssuer)
	}

	if len(material.Bundle) > 0 {
		bundlePath := filepath.Join(dir, "bundle.json")
		if err := os.WriteFile(bundlePath, material.Bundle, 0600); err != nil {
			return fail("failed to write bundle: %v", err)
		}
		args = append(args, "--bundle="+bundlePath)
	} else {
		sigPath := filepath.Join(dir, "artifact.sig")
		if err := os.WriteFile(sigPath, []byte(material.Signature), 0600); err != nil {
			return fail("failed to write signature: %v", err)
		}
		args = append(args, "--signature="+sigPath)
		if material.Certificate != "" {
			certPath := filepath.Join(dir, "cert.pem")
			if err := os.WriteFile(certPath, []byte(material.Certificate), 0600); err != nil {
				return fail("failed to write certificate: %v", err)
			}
			args = append(args, "--certificate="+certPath)
		}
	}
	if policy.IgnoreTlog {
		args = append(args, "--insecure-ignore-tlog=true")
	}
	args = append(args, "--", blobPath)

	cctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()

	var stderr bytes.Buffer
	cmd := toolenv.Command(cctx, v.binary, args...)
	cmd.Stderr = &stderr
	cmd.Env = append(cmd.Env, "COSIGN_YES=true")
	if err := cmd.Run(); err != nil {
		if cctx.Err() != nil {
			return fail("cosign timed out after %s", v.timeout)
		}
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 500 {
			msg = msg[:500]
		}
		return fail("signature verification failed: %s", msg)
	}

	signer := policy.ExpectedSigner
	if signer == "" {
		signer = policy.Identity
	}
	if signer == "" {
		signer = "trusted public key"
	}
	return &VerifyResult{Verified: true, Method: method, SignedBy: signer}
}
