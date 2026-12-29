// Package leaked recognises secrets that were published by mistake in the first
// commit of the public repository (GHSA-96pv-88cr-rmrp). Everyone can read them
// there, so whoever still uses one is not protected by it. Only hashes are kept.
package leaked

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"strings"
)

// Help says where the way out is described.
const Help = "see https://github.com/securestor/securestor/blob/main/docs/production-hardening.md#replace-a-published-secret"

// secrets holds SHA-256 hashes of the published values.
var secrets = map[string]bool{
	"c3f90d4ce66c5f682ff1600f9f80a0e94f2b66719c43cc2a014dcba9ebf02992": true, // JWT_SECRET
	"f1663dd8e661309371b757db9da7b86c7390d1ed990760a120ccfda000ec35fe": true, // ENCRYPTION_KEY
	"8a0abf6e0ccf0ce6deae92adef0812be2603dbea8b972b29be74cf661daa2fcc": true, // MFA_SECRET_KEY made from that JWT_SECRET
}

// publicKeys holds SHA-256 hashes of the public keys (SubjectPublicKeyInfo)
// whose private keys were published. A new certificate for such a key is no better.
var publicKeys = map[string]bool{
	"d39f9569afef77d4a63c188e14e851984ffae34d34676902722036c712cdb606": true, // SecureStor-CA
	"8fb1fe79b1bf38ce50c5b27af4190f9a138912bc8dcca25a76bd5d557ae6c16c": true, // securestor.local
	"86af93d10a9032a25b94cdb17b594af0da6897e8b51d7c44631d172689e8a03a": true, // securestor-client
}

func hash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Secret reports whether value is one of the published secrets.
func Secret(value string) bool { return secrets[hash([]byte(strings.TrimSpace(value)))] }

// ErrCertificate is returned for a certificate whose private key was published.
var ErrCertificate = errors.New("the private key of this certificate was published (GHSA-96pv-88cr-rmrp), so anyone can use it; create new certificates, " + Help)

// Certificates returns ErrCertificate if PEM data holds a certificate whose
// private key was published. Data it cannot read is left to the caller.
func Certificates(data []byte) error {
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			return nil
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil && publicKeys[hash(cert.RawSubjectPublicKeyInfo)] {
			return ErrCertificate
		}
	}
}

// CertificateFile is Certificates for a file. A file it cannot read is left to
// the caller as well.
func CertificateFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return Certificates(data)
}
