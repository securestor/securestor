package embedded

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/attestation"
)

func TestPolicyProvenanceTrust(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	pub := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	base := func() *TrustPolicy { return DefaultPolicy(uuid.New()) }

	p := base()
	p.ProvenanceIdentity = " https://github.com/o/r/.github/workflows/release.yml@refs/heads/main "
	if err := p.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("identity without issuer: %v", err)
	}
	p.ProvenanceOIDCIssuer = "https://token.actions.githubusercontent.com"
	p.IgnoreTlog = true
	if err := p.validate(); err != nil {
		t.Fatalf("keyless: %v", err)
	}
	tr := p.ProvenanceTrust()
	if !tr.Configured() || tr.Identity != "https://github.com/o/r/.github/workflows/release.yml@refs/heads/main" || !tr.IgnoreTlog {
		t.Errorf("trust: %+v", tr)
	}

	p = base()
	p.ProvenancePublicKey = "not a key"
	if err := p.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("bad key accepted: %v", err)
	}
	p.ProvenancePublicKey = pub
	if err := p.validate(); err != nil {
		t.Errorf("key: %v", err)
	}

	// Post-quantum co-signature key: only alongside a classical signer
	_, pqPub, err := attestation.GeneratePQKey()
	if err != nil {
		t.Fatal(err)
	}
	p = base()
	p.ProvenancePQPublicKey = string(pqPub)
	if err := p.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("ML-DSA key alone accepted: %v", err)
	}
	p.ProvenancePublicKey = pub
	if err := p.validate(); err != nil || p.ProvenanceTrust().PQPublicKey == "" {
		t.Errorf("hybrid: %v", err)
	}
	if base().ProvenanceTrust().Configured() {
		t.Error("default policy has provenance trust")
	}
}
