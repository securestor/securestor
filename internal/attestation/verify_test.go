package attestation

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
)

const testDigest = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"

func statementJSON(digest string) []byte {
	return []byte(fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"app.tar.gz","digest":{"sha256":%q}}],`+
		`"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{"buildType":"https://example.com/build"},`+
		`"runDetails":{"builder":{"id":"https://github.com/actions/runner"}}}}`, digest))
}

func newKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// pae is the DSSE pre-authentication encoding that is signed.
func pae(payloadType string, body []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(body), body))
}

func signedEnvelope(t *testing.T, k *ecdsa.PrivateKey, statement []byte) map[string]interface{} {
	t.Helper()
	sum := sha256.Sum256(pae(inTotoPayloadType, statement))
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return map[string]interface{}{
		"payloadType": inTotoPayloadType,
		"payload":     base64.StdEncoding.EncodeToString(statement),
		"signatures":  []map[string]string{{"keyid": "", "sig": base64.StdEncoding.EncodeToString(sig)}},
	}
}

func mustJSON(v interface{}) []byte {
	b, _ := json.Marshal(v)
	return b
}

func bundleOf(env map[string]interface{}) []byte {
	return mustJSON(map[string]interface{}{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]interface{}{"publicKey": map[string]string{"hint": "test"}},
		"dsseEnvelope":         env,
	})
}

func TestParseFormats(t *testing.T) {
	k, _ := newKey(t)
	st := statementJSON(testDigest)
	env := signedEnvelope(t, k, st)
	for name, tc := range map[string]struct {
		doc    []byte
		format string
		signed bool
	}{
		"statement": {st, FormatStatement, false},
		"dsse":      {mustJSON(env), FormatDSSE, true},
		"bundle":    {bundleOf(env), FormatBundle, true},
	} {
		p, err := Parse(tc.doc)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if p.Format != tc.format || p.Signed != tc.signed || !p.Matches(testDigest) {
			t.Errorf("%s: %+v", name, p)
		}
	}
	notBundle := mustJSON(map[string]interface{}{"mediaType": "application/json", "dsseEnvelope": env})
	if _, err := Parse(notBundle); err == nil {
		t.Error("dsseEnvelope outside a Sigstore bundle was accepted")
	}
}

type fakeVerifier struct{ called bool }

func (f *fakeVerifier) Verify(context.Context, []byte, *Parsed, string, Trust) Verification {
	f.called = true
	return Verification{Status: StatusVerified}
}

func TestCheckStatuses(t *testing.T) {
	ctx := context.Background()
	_, pub := newKey(t)
	signed := &Parsed{Signed: true, Format: FormatDSSE}
	trust := Trust{PublicKey: pub}

	f := &fakeVerifier{}
	if v := Check(ctx, f, nil, &Parsed{Format: FormatStatement}, testDigest, trust); v.Status != StatusUnsigned || f.called {
		t.Errorf("unsigned: %+v", v)
	}
	if v := Check(ctx, f, nil, signed, testDigest, Trust{}); v.Status != StatusUnverified || f.called {
		t.Errorf("no trust settings: %+v", v)
	}
	if v := Check(ctx, nil, nil, signed, testDigest, trust); v.Status != StatusError {
		t.Errorf("no verifier: %+v", v)
	}
	if v := Check(ctx, f, nil, signed, testDigest, trust); v.Status != StatusVerified || !f.called {
		t.Errorf("verified: %+v", v)
	}
}

func TestTrustValidate(t *testing.T) {
	_, pub := newKey(t)
	for name, tc := range map[string]struct {
		trust Trust
		ok    bool
	}{
		"empty":          {Trust{}, true},
		"key":            {Trust{PublicKey: pub}, true},
		"keyless":        {Trust{Identity: "https://github.com/o/r/.github/workflows/release.yml@refs/heads/main", OIDCIssuer: "https://token.actions.githubusercontent.com"}, true},
		"identity alone": {Trust{Identity: "x"}, false},
		"not PEM":        {Trust{PublicKey: "ssh-ed25519 AAAA"}, false},
	} {
		if err := tc.trust.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	if (Trust{}).Configured() || !(Trust{PublicKey: pub}).Configured() || (Trust{Identity: "x"}).Configured() {
		t.Error("Configured")
	}
}

func TestCosignMessage(t *testing.T) {
	out := "WARNING: Skipping tlog verification is an insecure practice\n" +
		"Error: failed to verify signature: provided artifact digest does not match any digest in statement\n" +
		"error during command execution: failed to verify signature: provided artifact digest does not match any digest in statement\n"
	if got := cosignMessage(out); got != "failed to verify signature: provided artifact digest does not match any digest in statement" {
		t.Errorf("got %q", got)
	}
}

// TestCosignVerifier runs the real cosign binary with locally made keys and
// envelopes, without network access (the transparency log check is skipped).
func TestCosignVerifier(t *testing.T) {
	v := NewCosignVerifier()
	if !v.Available() {
		t.Skip("cosign is not installed")
	}
	ctx := context.Background()
	k, pub := newKey(t)
	_, otherPub := newKey(t)
	st := statementJSON(testDigest)
	env := signedEnvelope(t, k, st)
	trust := Trust{PublicKey: pub, IgnoreTlog: true}

	run := func(doc []byte, digest string, tr Trust) Verification {
		p, err := Parse(doc)
		if err != nil {
			t.Fatal(err)
		}
		return Check(ctx, v, doc, p, digest, tr)
	}

	if r := run(mustJSON(env), testDigest, trust); r.Status != StatusVerified || r.Method != "cosign-key" {
		t.Errorf("DSSE envelope: %+v", r)
	}
	if r := run(bundleOf(env), testDigest, trust); r.Status != StatusVerified {
		t.Errorf("Sigstore bundle: %+v", r)
	}
	if r := run(mustJSON(env), testDigest, Trust{PublicKey: otherPub, IgnoreTlog: true}); r.Status != StatusFailed {
		t.Errorf("other key accepted: %+v", r)
	}
	other := strings.Repeat("a", 64)
	if r := run(mustJSON(env), other, trust); r.Status != StatusFailed || !strings.Contains(r.Error, "digest") {
		t.Errorf("wrong digest accepted: %+v", r)
	}

	// Tampered payload: the signature no longer covers it
	tampered := signedEnvelope(t, k, st)
	tampered["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(st), "actions/runner", "evil/runner", 1)))
	if r := run(mustJSON(tampered), testDigest, trust); r.Status != StatusFailed {
		t.Errorf("tampered payload accepted: %+v", r)
	}

	keyless := Trust{Identity: "https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1", OIDCIssuer: "https://token.actions.githubusercontent.com"}
	if r := run(mustJSON(env), testDigest, keyless); r.Status != StatusFailed || !strings.Contains(r.Error, "Sigstore bundle") {
		t.Errorf("keyless without a bundle: %+v", r)
	}
}
