// Package proof makes and checks promotion proofs: signed statements that a
// build's artifacts entered a stage of a lifecycle. A deployment, an update server
// or a customer checks one without calling SecureStor.
//
// A proof is a SLSA verification summary (https://slsa.dev/verification_summary/v1)
// in a DSSE envelope, signed with the installation's Ed25519 key, so cosign can
// check it too. What the summary has no field for is under Extension.
//
// Proofs leave the installation. They name no people and leave out what the checks
// found; the evidence download has both.
package proof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/attestation"
	"github.com/securestor/securestor/internal/auditchain"
)

const (
	statementType = "https://in-toto.io/Statement/v1"
	// PredicateType is SLSA's verification summary.
	PredicateType = "https://slsa.dev/verification_summary/v1"
	payloadType   = "application/vnd.in-toto+json"
	// Extension is the predicate field with SecureStor's own part.
	Extension = "https://github.com/securestor/securestor/promotion/v1"

	// MaxBytes bounds a proof that is read.
	MaxBytes = 4 << 20
)

// How the build entered the stage, as verifiedLevels says it.
const (
	LevelPassed     = "SECURESTOR_GATE_PASSED"
	LevelOverridden = "SECURESTOR_GATE_OVERRIDDEN" // an administrator overrode checks that failed
	LevelRollback   = "SECURESTOR_ROLLBACK"        // made current again; the gate did not run again
)

// Signer signs proofs. *auditchain.Signer is one: a DSSE signature covers a text
// that starts with "DSSEv1", so it cannot pass for an audit checkpoint.
type Signer interface {
	Sign(msg []byte) []byte
	KeyID() string
	PublicKey() ed25519.PublicKey
}

// Subject is an artifact the proof covers.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Build names the promoted build.
type Build struct {
	Name    string `json:"name"`
	Number  string `json:"number"`
	Version string `json:"version,omitempty"`
}

// Gate is the stage's rules when the build entered it.
type Gate struct {
	Upstream       []string `json:"upstream"`
	UpstreamMode   string   `json:"upstream_mode"`
	Requirements   []string `json:"requirements"`
	MinSoakSeconds int      `json:"min_soak_seconds"`
	Approvals      int      `json:"approvals"`
	SeparateDuties bool     `json:"separate_duties"`
}

// Check is a check of the gate and its outcome.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// Promotion is SecureStor's part of the predicate.
type Promotion struct {
	ID        uuid.UUID       `json:"id"`
	TenantID  uuid.UUID       `json:"tenant_id"`
	Build     Build           `json:"build"`
	Lifecycle string          `json:"lifecycle"`
	Stage     string          `json:"stage"`
	Kind      string          `json:"kind"` // promote, auto, override, rollback
	Gate      json.RawMessage `json:"gate"` // policy.digest is the SHA-256 of these bytes
	Checks    []Check         `json:"checks"`
	Approvals int             `json:"approvals"` // how many people approved
	// Previous is the SHA-256 of the build's proof before this one.
	Previous string `json:"previous_proof,omitempty"`
}

type resource struct {
	URI    string            `json:"uri"`
	Digest map[string]string `json:"digest,omitempty"`
}

type predicate struct {
	Verifier struct {
		ID string `json:"id"`
	} `json:"verifier"`
	TimeVerified       time.Time `json:"timeVerified"`
	ResourceURI        string    `json:"resourceUri"`
	Policy             resource  `json:"policy"`
	VerificationResult string    `json:"verificationResult"`
	VerifiedLevels     []string  `json:"verifiedLevels"`
	Promotion          Promotion `json:"https://github.com/securestor/securestor/promotion/v1"`
}

type statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     predicate `json:"predicate"`
}

func verifierID(tenant uuid.UUID) string { return "urn:securestor:tenant:" + tenant.String() }

func level(p Promotion) string {
	if p.Kind == "rollback" {
		return LevelRollback
	}
	for _, c := range p.Checks {
		if c.Status == "overridden" {
			return LevelOverridden
		}
	}
	return LevelPassed
}

func hexSum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Digest is the SHA-256 of a proof, which the build's next proof names.
func Digest(doc []byte) string { return hexSum(doc) }

// Sign makes the proof.
func Sign(s Signer, p Promotion, gate Gate, subjects []Subject, at time.Time) ([]byte, error) {
	if len(subjects) == 0 {
		return nil, errors.New("a proof needs at least one artifact")
	}
	raw, err := json.Marshal(gate)
	if err != nil {
		return nil, err
	}
	p.Gate = raw
	st := statement{Type: statementType, PredicateType: PredicateType, Subject: subjects}
	st.Predicate = predicate{
		TimeVerified: at.UTC(),
		ResourceURI:  verifierID(p.TenantID) + ":project:" + p.Build.Name,
		Policy: resource{URI: verifierID(p.TenantID) + ":lifecycle:" + p.Lifecycle + ":stage:" + p.Stage,
			Digest: map[string]string{"sha256": hexSum(raw)}},
		VerificationResult: "PASSED",
		VerifiedLevels:     []string{level(p)},
		Promotion:          p,
	}
	st.Predicate.Verifier.ID = verifierID(p.TenantID)
	return Seal(s, st)
}

// Seal signs an in-toto statement as a DSSE envelope.
func Seal(s Signer, statement any) ([]byte, error) {
	body, err := json.Marshal(statement)
	if err != nil {
		return nil, err
	}
	return json.Marshal(attestation.Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(body),
		Signatures: []attestation.DSSESignature{{KeyID: s.KeyID(),
			Sig: base64.StdEncoding.EncodeToString(s.Sign(attestation.PAE(payloadType, body)))}},
	})
}

// Open checks the signature of an envelope made by Seal and returns the
// statement and the ID of the key. what names the document in errors.
func Open(doc []byte, keys []ed25519.PublicKey, what string) (body []byte, keyID string, err error) {
	return OpenUpTo(MaxBytes, doc, keys, what)
}

// OpenUpTo is Open for documents that can be larger than a proof.
func OpenUpTo(limit int, doc []byte, keys []ed25519.PublicKey, what string) (body []byte, keyID string, err error) {
	if len(doc) > limit {
		return nil, "", fmt.Errorf("not a %s: too large", what)
	}
	var env attestation.Envelope
	if err := json.Unmarshal(doc, &env); err != nil || env.PayloadType != payloadType {
		return nil, "", fmt.Errorf("not a %s: no signed in-toto statement", what)
	}
	body, err = base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, "", fmt.Errorf("not a %s: the payload is not base64", what)
	}
	msg := attestation.PAE(env.PayloadType, body)
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		for _, k := range keys {
			if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, sig) {
				return body, auditchain.KeyID(k), nil
			}
		}
	}
	return nil, "", errors.New("the signature does not verify with the given key")
}

// Proof is a proof whose signature was checked.
type Proof struct {
	Promotion
	Subjects []Subject
	At       time.Time
	Level    string
	KeyID    string
}

// Covers reports whether the proof is about content with this SHA-256.
func (p *Proof) Covers(sha256hex string) bool {
	want := attestation.NormalizeDigest(sha256hex)
	for _, s := range p.Subjects {
		if want != "" && s.Digest["sha256"] == want {
			return true
		}
	}
	return false
}

// Verify checks a proof's signature against trusted keys and reads it. The caller
// still has to compare the tenant, the stage and the artifact's digest.
func Verify(doc []byte, keys []ed25519.PublicKey) (*Proof, error) {
	body, signer, err := Open(doc, keys, "promotion proof")
	if err != nil {
		return nil, err
	}
	var st statement
	if err := json.Unmarshal(body, &st); err != nil {
		return nil, errors.New("the signed statement cannot be read")
	}
	p := st.Predicate.Promotion
	switch {
	case st.Type != statementType || st.PredicateType != PredicateType || p.ID == uuid.Nil:
		return nil, errors.New("the signed statement is not a promotion proof")
	case st.Predicate.VerificationResult != "PASSED" || len(st.Predicate.VerifiedLevels) != 1:
		return nil, errors.New("the proof does not say that the build entered the stage")
	case st.Predicate.Policy.Digest["sha256"] != hexSum(p.Gate):
		return nil, errors.New("the proof's gate does not match its digest")
	}
	return &Proof{Promotion: p, Subjects: st.Subject, At: st.Predicate.TimeVerified,
		Level: st.Predicate.VerifiedLevels[0], KeyID: signer}, nil
}

// tenantLine precedes the keys of a key file. One installation signs for all its
// tenants, so whoever checks a proof must also know which tenant to expect.
const tenantLine = "Tenant: "

// KeyFile writes public keys as PEM, after a line that names the tenant.
// cosign and openssl skip that line.
func KeyFile(tenant uuid.UUID, keys []ed25519.PublicKey) ([]byte, error) {
	var out bytes.Buffer
	fmt.Fprintf(&out, "SecureStor promotion proofs\n%s%s\n", tenantLine, tenant)
	for _, k := range keys {
		block, err := PEM(k)
		if err != nil {
			return nil, err
		}
		out.Write(block)
	}
	return out.Bytes(), nil
}

// PEM encodes one public key.
func PEM(k ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// ReadKeyFile reads a key file. tenant is uuid.Nil when the file names none.
func ReadKeyFile(data []byte) (tenant uuid.UUID, keys []ed25519.PublicKey, err error) {
	head, _, _ := strings.Cut(string(data), "-----BEGIN")
	for _, line := range strings.Split(head, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), strings.TrimSpace(tenantLine)); ok {
			if tenant, err = uuid.Parse(strings.TrimSpace(v)); err != nil {
				return uuid.Nil, nil, errors.New("the key file names an invalid tenant")
			}
		}
	}
	for rest := data; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return uuid.Nil, nil, errors.New("the key file holds something that is not a public key")
		}
		ed, ok := k.(ed25519.PublicKey)
		if !ok {
			return uuid.Nil, nil, errors.New("promotion proofs are signed with Ed25519; the key file holds another kind of key")
		}
		keys = append(keys, ed)
	}
	if len(keys) == 0 {
		return uuid.Nil, nil, errors.New("the key file holds no public key")
	}
	return tenant, keys, nil
}
