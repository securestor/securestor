package attestation

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Post-quantum co-signatures
//
// A DSSE envelope may carry several signatures over the same pre-authentication
// encoding (PAE). SecureStor reads one with a key ID starting "mldsa65:" as an
// ML-DSA-65 (FIPS 204) signature over the PAE, made with an empty context.
// When a repository's trust policy names an ML-DSA-65 key, provenance counts
// as verified only if the classical signature (checked by cosign) AND the
// ML-DSA-65 signature both verify, so stripping either one cannot downgrade
// the result. Sigstore does not issue ML-DSA certificates or accept ML-DSA
// bundles yet, which is why the post-quantum half is checked here, and why it
// adds to a classical signer instead of replacing it.

const (
	// PQKeyIDPrefix marks an ML-DSA-65 signature in a DSSE envelope.
	PQKeyIDPrefix = "mldsa65:"
	// PQAlgorithm names the post-quantum signature scheme.
	PQAlgorithm = "ML-DSA-65"
	// PQPublicKeyPEMType is the PEM block type for a raw ML-DSA-65 public key.
	PQPublicKeyPEMType = "ML-DSA-65 PUBLIC KEY"
	// PQPrivateKeyPEMType is the PEM block type for an ML-DSA-65 key seed.
	PQPrivateKeyPEMType = "ML-DSA-65 PRIVATE KEY"

	bundleMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	maxSignatures   = 8
)

// DSSESignature is one signature in a DSSE envelope. Cert is set by tools
// such as slsa-github-generator that put the Fulcio certificate in the
// envelope instead of a Sigstore bundle.
type DSSESignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
	Cert  string `json:"cert,omitempty"`
}

// IsPQ reports whether the signature is an ML-DSA-65 co-signature.
func (s DSSESignature) IsPQ() bool { return strings.HasPrefix(s.KeyID, PQKeyIDPrefix) }

// Envelope is a DSSE envelope.
type Envelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

// PAE is the DSSE pre-authentication encoding of the envelope: the bytes
// every signature is made over.
func (e *Envelope) PAE() ([]byte, error) {
	body, err := decodeB64(e.Payload)
	if err != nil {
		return nil, err
	}
	return PAE(e.PayloadType, body), nil
}

// PAE is the DSSE pre-authentication encoding.
func PAE(payloadType string, body []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(body), body))
}

// Split separates classical signatures from ML-DSA-65 co-signatures.
func (e *Envelope) Split() (classical, pq []DSSESignature) {
	for _, s := range e.Signatures {
		if s.IsPQ() {
			pq = append(pq, s)
		} else {
			classical = append(classical, s)
		}
	}
	return classical, pq
}

func decodeB64(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("not base64")
	}
	return b, nil
}

// document is an attestation document split into its envelope and, for a
// Sigstore bundle, the rest of the bundle.
type document struct {
	format string
	env    Envelope
	bundle map[string]json.RawMessage // nil unless format is FormatBundle
}

func readDocument(doc []byte, format string) (*document, error) {
	d := &document{format: format}
	envData := doc
	if format == FormatBundle {
		if err := json.Unmarshal(doc, &d.bundle); err != nil {
			return nil, err
		}
		envData = d.bundle["dsseEnvelope"]
	}
	if err := json.Unmarshal(envData, &d.env); err != nil {
		return nil, err
	}
	if len(d.env.Signatures) > maxSignatures {
		return nil, fmt.Errorf("the envelope has %d signatures; at most %d are read", len(d.env.Signatures), maxSignatures)
	}
	return d, nil
}

// bundleWith returns a Sigstore bundle carrying only sig, which is what cosign
// v3 verifies (a bundle holds exactly one DSSE signature, and the bare
// envelope flags are deprecated). A bare envelope is wrapped in a bundle with
// a public-key hint and no transparency-log entries.
func (d *document) bundleWith(sig DSSESignature) ([]byte, error) {
	env := d.env
	env.Signatures = []DSSESignature{{KeyID: sig.KeyID, Sig: sig.Sig}}
	envJSON, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	if d.bundle != nil {
		b := make(map[string]json.RawMessage, len(d.bundle))
		for k, v := range d.bundle {
			b[k] = v
		}
		b["dsseEnvelope"] = envJSON
		return json.Marshal(b)
	}
	return json.Marshal(map[string]interface{}{
		"mediaType":            bundleMediaType,
		"verificationMaterial": map[string]interface{}{"publicKey": map[string]string{"hint": sig.KeyID}},
		"dsseEnvelope":         json.RawMessage(envJSON),
	})
}

// ParsePQPublicKey reads an ML-DSA-65 public key: PEM ("ML-DSA-65 PUBLIC
// KEY", raw key bytes), a PKIX "PUBLIC KEY" PEM holding ML-DSA-65, or base64
// of the raw key.
func ParsePQPublicKey(s string) (*mldsa65.PublicKey, error) {
	s = strings.TrimSpace(s)
	raw, err := []byte(nil), error(nil)
	if block, _ := pem.Decode([]byte(s)); block != nil {
		switch block.Type {
		case PQPublicKeyPEMType:
			raw = block.Bytes
		case "PUBLIC KEY":
			raw, err = pkixMLDSA65(block.Bytes)
			if err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("PEM block %q is not an ML-DSA-65 public key", block.Type)
		}
	} else if raw, err = decodeB64(s); err != nil {
		return nil, errors.New("ML-DSA-65 public key must be PEM or base64")
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("not an ML-DSA-65 public key (%d bytes, want %d)", len(raw), mldsa65.PublicKeySize)
	}
	return &pk, nil
}

// oidMLDSA65 is id-ml-dsa-65 (RFC 9881).
var oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

// pkixMLDSA65 extracts the raw key from a SubjectPublicKeyInfo whose
// algorithm is ML-DSA-65.
func pkixMLDSA65(der []byte) ([]byte, error) {
	var spki struct {
		Algorithm struct {
			Algorithm asn1.ObjectIdentifier
		}
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil, fmt.Errorf("PKIX public key: %v", err)
	}
	if !spki.Algorithm.Algorithm.Equal(oidMLDSA65) {
		// a classical key pasted in the wrong field
		if _, err := x509.ParsePKIXPublicKey(der); err == nil {
			return nil, errors.New("this is a classical public key; the post-quantum key must be ML-DSA-65")
		}
		return nil, errors.New("PKIX public key is not ML-DSA-65")
	}
	return spki.PublicKey.Bytes, nil
}

// PQFingerprint is the key ID SecureStor expects on co-signatures made with
// pk: "mldsa65:" followed by the hex SHA-256 of the raw public key.
func PQFingerprint(pk *mldsa65.PublicKey) string {
	raw, _ := pk.MarshalBinary()
	sum := sha256.Sum256(raw)
	return PQKeyIDPrefix + hex.EncodeToString(sum[:])
}

// verifyPQ checks that one of the envelope's ML-DSA-65 co-signatures verifies
// under the trusted key.
func verifyPQ(env *Envelope, trustedKey string) error {
	pk, err := ParsePQPublicKey(trustedKey)
	if err != nil {
		return fmt.Errorf("trust policy: %v", err)
	}
	_, pqSigs := env.Split()
	if len(pqSigs) == 0 {
		return errors.New("the trust policy requires an ML-DSA-65 co-signature, and the envelope has none (sign with `securestor attest --pq-key`)")
	}
	msg, err := env.PAE()
	if err != nil {
		return fmt.Errorf("DSSE payload: %v", err)
	}
	want := PQFingerprint(pk)
	for _, s := range pqSigs {
		sig, err := decodeB64(s.Sig)
		if err != nil || len(sig) != mldsa65.SignatureSize {
			continue
		}
		if mldsa65.Verify(pk, msg, nil, sig) {
			return nil
		}
	}
	return fmt.Errorf("no ML-DSA-65 co-signature verifies under the trusted key %s", want[:len(PQKeyIDPrefix)+16])
}

// SignPQ adds an ML-DSA-65 co-signature to a DSSE envelope or to the
// envelope inside a Sigstore bundle, replacing an earlier co-signature by the
// same key. It returns the updated document.
func SignPQ(doc []byte, sk *mldsa65.PrivateKey) ([]byte, error) {
	p, err := Parse(doc)
	if err != nil {
		return nil, err
	}
	if p.Format == FormatStatement {
		return nil, errors.New("a bare in-toto statement has no DSSE envelope to co-sign; sign it with cosign first")
	}
	d, err := readDocument(doc, p.Format)
	if err != nil {
		return nil, err
	}
	msg, err := d.env.PAE()
	if err != nil {
		return nil, err
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, msg, nil, true, sig); err != nil {
		return nil, err
	}
	keyID := PQFingerprint(sk.Public().(*mldsa65.PublicKey))
	sigs := []DSSESignature{}
	for _, s := range d.env.Signatures {
		if s.KeyID != keyID {
			sigs = append(sigs, s)
		}
	}
	d.env.Signatures = append(sigs, DSSESignature{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)})
	envJSON, err := json.Marshal(d.env)
	if err != nil {
		return nil, err
	}
	if d.bundle == nil {
		return envJSON, nil
	}
	d.bundle["dsseEnvelope"] = envJSON
	return json.Marshal(d.bundle)
}

// GeneratePQKey makes an ML-DSA-65 key pair and returns it PEM-encoded: the
// private key as its 32-byte seed, the public key as raw key bytes.
func GeneratePQKey() (privPEM, pubPEM []byte, err error) {
	var seed [mldsa65.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, nil, err
	}
	pk, _ := mldsa65.NewKeyFromSeed(&seed)
	raw, _ := pk.MarshalBinary()
	privPEM = pem.EncodeToMemory(&pem.Block{Type: PQPrivateKeyPEMType, Bytes: seed[:]})
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: PQPublicKeyPEMType, Bytes: raw})
	return privPEM, pubPEM, nil
}

// ParsePQPrivateKey reads a key written by GeneratePQKey.
func ParsePQPrivateKey(data []byte) (*mldsa65.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != PQPrivateKeyPEMType {
		return nil, fmt.Errorf("not a %q PEM file", PQPrivateKeyPEMType)
	}
	if len(block.Bytes) != mldsa65.SeedSize {
		return nil, fmt.Errorf("ML-DSA-65 seed must be %d bytes", mldsa65.SeedSize)
	}
	var seed [mldsa65.SeedSize]byte
	copy(seed[:], block.Bytes)
	_, sk := mldsa65.NewKeyFromSeed(&seed)
	return sk, nil
}
