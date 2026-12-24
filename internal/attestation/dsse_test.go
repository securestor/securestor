package attestation

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
)

func pqKeys(t *testing.T) (priv []byte, pub string) {
	t.Helper()
	privPEM, pubPEM, err := GeneratePQKey()
	if err != nil {
		t.Fatal(err)
	}
	return privPEM, string(pubPEM)
}

func coSign(t *testing.T, doc, privPEM []byte) []byte {
	t.Helper()
	sk, err := ParsePQPrivateKey(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	out, err := SignPQ(doc, sk)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestParsePQPublicKey(t *testing.T) {
	_, pub := pqKeys(t)
	pk, err := ParsePQPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := pk.MarshalBinary()
	if _, err := ParsePQPublicKey(base64.StdEncoding.EncodeToString(raw)); err != nil {
		t.Errorf("base64: %v", err)
	}
	_, ecPub := newKey(t)
	if _, err := ParsePQPublicKey(ecPub); err == nil || !strings.Contains(err.Error(), "classical") {
		t.Errorf("classical key accepted: %v", err)
	}
	if _, err := ParsePQPublicKey("bm90IGEga2V5"); err == nil {
		t.Error("short key accepted")
	}
	// PKIX SubjectPublicKeyInfo with id-ml-dsa-65
	spki := mustSPKI(t, raw)
	if _, err := ParsePQPublicKey(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))); err != nil {
		t.Errorf("PKIX: %v", err)
	}
}

func mustSPKI(t *testing.T, raw []byte) []byte {
	t.Helper()
	// SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.18 }, BIT STRING raw }
	oid := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12}
	alg := append([]byte{0x30, byte(len(oid))}, oid...)
	bits := append([]byte{0x03}, derLen(len(raw)+1)...)
	bits = append(append(bits, 0x00), raw...)
	body := append(alg, bits...)
	out := append([]byte{0x30}, derLen(len(body))...)
	out = append(out, body...)
	if _, err := x509.ParsePKIXPublicKey(out); err == nil {
		t.Log("stdlib parses ML-DSA PKIX keys too")
	}
	return out
}

func derLen(n int) []byte {
	if n < 128 {
		return []byte{byte(n)}
	}
	return []byte{0x82, byte(n >> 8), byte(n)}
}

func TestTrustValidatePQ(t *testing.T) {
	_, pqPub := pqKeys(t)
	_, pub := newKey(t)
	if err := (Trust{PQPublicKey: pqPub}).Validate(); err == nil {
		t.Error("ML-DSA key without a classical signer accepted")
	}
	if err := (Trust{PublicKey: pub, PQPublicKey: pqPub}).Validate(); err != nil {
		t.Errorf("hybrid: %v", err)
	}
	if err := (Trust{PublicKey: pub, PQPublicKey: pub}).Validate(); err == nil {
		t.Error("classical key as ML-DSA key accepted")
	}
}

func TestSignPQ(t *testing.T) {
	k, _ := newKey(t)
	priv, pub := pqKeys(t)
	env := mustJSON(signedEnvelope(t, k, statementJSON(testDigest)))

	once := coSign(t, env, priv)
	twice := coSign(t, once, priv) // re-signing replaces, not appends
	for _, doc := range [][]byte{once, twice} {
		d, err := readDocument(doc, FormatDSSE)
		if err != nil {
			t.Fatal(err)
		}
		classical, pq := d.env.Split()
		if len(classical) != 1 || len(pq) != 1 {
			t.Fatalf("signatures: %d classical, %d pq", len(classical), len(pq))
		}
		if err := verifyPQ(&d.env, pub); err != nil {
			t.Errorf("verifyPQ: %v", err)
		}
	}
	if _, err := SignPQ(statementJSON(testDigest), nil); err == nil {
		t.Error("co-signed a bare statement")
	}
}

func TestVersionAtLeast(t *testing.T) {
	for _, tc := range []struct {
		have string
		ok   bool
	}{{"v3.1.6", true}, {"v3.0.4", true}, {"3.0.4-rc.1", true}, {"v3.0.3", false}, {"v2.6.2", false}, {"v10.0.0", true}, {"devel", false}} {
		if VersionAtLeast(tc.have, MinCosignVersion) != tc.ok {
			t.Errorf("%s: want %v", tc.have, tc.ok)
		}
	}
}

// TestHybridVerification runs real cosign for the classical half and checks
// the ML-DSA-65 half in-process.
func TestHybridVerification(t *testing.T) {
	v := NewCosignVerifier()
	if !v.Available() {
		t.Skip("cosign is not installed")
	}
	ctx := context.Background()
	if info := v.Info(ctx); !info.Supported {
		t.Skipf("cosign: %s", info.Problem)
	}
	k, pub := newKey(t)
	priv, pqPub := pqKeys(t)
	_, otherPQ := pqKeys(t)
	env := signedEnvelope(t, k, statementJSON(testDigest))
	bare := mustJSON(env)
	hybrid := Trust{PublicKey: pub, PQPublicKey: pqPub, IgnoreTlog: true}

	run := func(doc []byte, tr Trust) Verification {
		p, err := Parse(doc)
		if err != nil {
			t.Fatal(err)
		}
		return Check(ctx, v, doc, p, testDigest, tr)
	}

	if r := run(coSign(t, bare, priv), hybrid); r.Status != StatusVerified || r.Method != "cosign-key+ml-dsa-65" {
		t.Errorf("hybrid envelope: %+v", r)
	}
	if r := run(coSign(t, bundleOf(env), priv), hybrid); r.Status != StatusVerified {
		t.Errorf("hybrid bundle: %+v", r)
	}
	if r := run(bare, hybrid); r.Status != StatusFailed || !strings.Contains(r.Error, "ML-DSA-65") {
		t.Errorf("missing co-signature accepted: %+v", r)
	}
	if r := run(coSign(t, bare, priv), Trust{PublicKey: pub, PQPublicKey: otherPQ, IgnoreTlog: true}); r.Status != StatusFailed {
		t.Errorf("other ML-DSA key accepted: %+v", r)
	}
	// Without a PQ key in the policy, a co-signed envelope still verifies classically.
	if r := run(coSign(t, bare, priv), Trust{PublicKey: pub, IgnoreTlog: true}); r.Status != StatusVerified || r.Method != "cosign-key" {
		t.Errorf("co-signed envelope, classical policy: %+v", r)
	}

	// ML-DSA alone: the classical signature is stripped
	d, _ := readDocument(coSign(t, bare, priv), FormatDSSE)
	_, pqOnly := d.env.Split()
	d.env.Signatures = pqOnly
	if r := run(mustJSON(d.env), hybrid); r.Status != StatusFailed || !strings.Contains(r.Error, "no classical signature") {
		t.Errorf("ML-DSA only accepted: %+v", r)
	}

	// Several classical signatures: any one that verifies is enough
	k2, _ := newKey(t)
	other := signedEnvelope(t, k2, statementJSON(testDigest))
	multi := signedEnvelope(t, k, statementJSON(testDigest))
	multi["signatures"] = append(other["signatures"].([]map[string]string), multi["signatures"].([]map[string]string)...)
	if r := run(mustJSON(multi), Trust{PublicKey: pub, IgnoreTlog: true}); r.Status != StatusVerified {
		t.Errorf("second signature not tried: %+v", r)
	}

	// slsa-github-generator style: certificate in the envelope, no bundle
	withCert := signedEnvelope(t, k, statementJSON(testDigest))
	withCert["signatures"] = []map[string]string{{"keyid": "", "sig": withCert["signatures"].([]map[string]string)[0]["sig"], "cert": "-----BEGIN CERTIFICATE-----"}}
	keyless := Trust{Identity: "https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1", OIDCIssuer: "https://token.actions.githubusercontent.com"}
	if r := run(mustJSON(withCert), keyless); r.Status != StatusFailed || !strings.Contains(r.Error, "gh attestation download") {
		t.Errorf("envelope with certificate: %+v", r)
	}
}

func TestCosignInfo(t *testing.T) {
	missing := &CosignVerifier{Binary: "cosign-not-installed-here"}
	if info := missing.Info(context.Background()); info.Available || info.Supported || info.Problem == "" {
		t.Errorf("missing cosign: %+v", info)
	}
	v := NewCosignVerifier()
	if !v.Available() {
		t.Skip("cosign is not installed")
	}
	info := v.Info(context.Background())
	if info.Version == "" || info.PostQuantum != PQAlgorithm {
		t.Errorf("info: %+v", info)
	}
}
