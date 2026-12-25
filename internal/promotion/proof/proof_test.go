package proof

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/attestation"
	"github.com/securestor/securestor/internal/auditchain"
)

func signer(t *testing.T) *auditchain.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return auditchain.NewSigner(priv)
}

func sample() (Promotion, []Subject) {
	return Promotion{ID: uuid.New(), TenantID: uuid.New(), Build: Build{Name: "org/fw <1>", Number: "42"}, Lifecycle: "standard",
			Stage: "release", Kind: "promote", Checks: []Check{{"build", "pass"}, {"approvals", "pass"}}, Approvals: 1},
		[]Subject{{Name: "fw.bin@1.0", Digest: map[string]string{"sha256": strings.Repeat("ab", 32)}}}
}

func TestSignAndVerify(t *testing.T) {
	s := signer(t)
	p, subjects := sample()
	doc, err := Sign(s, p, Gate{Upstream: []string{"qa"}, UpstreamMode: "all", Approvals: 1}, subjects, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(doc, []ed25519.PublicKey{signer(t).PublicKey(), s.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != p.ID || got.TenantID != p.TenantID || got.Stage != "release" || got.Level != LevelPassed || got.KeyID != s.KeyID() || got.Build != p.Build {
		t.Fatalf("%+v", got)
	}
	if !got.Covers("sha256:"+strings.Repeat("AB", 32)) || got.Covers(strings.Repeat("cd", 32)) || got.Covers("") {
		t.Fatal("covers")
	}
	if parsed, err := attestation.Parse(doc); err != nil || !parsed.Signed {
		t.Fatalf("other in-toto tools read it: %v", err)
	}
	if _, err := Verify(doc, []ed25519.PublicKey{signer(t).PublicKey()}); err == nil {
		t.Fatal("another key")
	}
	if _, err := Verify(doc, nil); err == nil {
		t.Fatal("no key")
	}
	var env attestation.Envelope
	_ = json.Unmarshal(doc, &env)
	body, _ := base64.StdEncoding.DecodeString(env.Payload)
	env.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(body), `"stage":"release"`, `"stage":"xelease"`, 1)))
	changed, _ := json.Marshal(env)
	if _, err := Verify(changed, []ed25519.PublicKey{s.PublicKey()}); err == nil {
		t.Fatal("a changed proof")
	}
	// A signature of the same key over something else is no proof.
	other := []byte(`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject":[]}`)
	env = attestation.Envelope{PayloadType: payloadType, Payload: base64.StdEncoding.EncodeToString(other),
		Signatures: []attestation.DSSESignature{{Sig: base64.StdEncoding.EncodeToString(s.Sign(attestation.PAE(payloadType, other)))}}}
	doc, _ = json.Marshal(env)
	if _, err := Verify(doc, []ed25519.PublicKey{s.PublicKey()}); err == nil {
		t.Fatal("another statement")
	}
	if _, err := Sign(s, p, Gate{}, nil, time.Now()); err == nil {
		t.Fatal("no artifacts")
	}
}

func TestLevel(t *testing.T) {
	for want, p := range map[string]Promotion{
		LevelPassed:     {Kind: "override", Checks: []Check{{"build", "pass"}}}, // nothing had to be overridden
		LevelOverridden: {Kind: "override", Checks: []Check{{"build", "overridden"}}},
		LevelRollback:   {Kind: "rollback"},
	} {
		if got := level(p); got != want {
			t.Errorf("%+v: %s", p, got)
		}
	}
}

func TestKeyFile(t *testing.T) {
	a, b, tenant := signer(t).PublicKey(), signer(t).PublicKey(), uuid.New()
	data, err := KeyFile(tenant, []ed25519.PublicKey{a, b})
	if err != nil {
		t.Fatal(err)
	}
	got, keys, err := ReadKeyFile(data)
	if err != nil || got != tenant || len(keys) != 2 || !keys[0].Equal(a) || !keys[1].Equal(b) {
		t.Fatalf("%v %v %v", got, keys, err)
	}
	only, _ := PEM(a)
	if got, keys, err := ReadKeyFile(only); err != nil || got != uuid.Nil || len(keys) != 1 {
		t.Fatalf("a bare key: %v %v %v", got, keys, err)
	}
	for _, bad := range []string{"", "Tenant: x\n" + string(only), "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"} {
		if _, _, err := ReadKeyFile([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
