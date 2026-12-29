package leaked

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/securestor/securestor/internal/leaked/leakedtest"
)

func TestSecret(t *testing.T) {
	const value = "a published value"
	secrets[hash([]byte(value))] = true
	defer delete(secrets, hash([]byte(value)))
	if !Secret(value) || !Secret(" "+value+"\r\n") {
		t.Error("a published value was not recognised")
	}
	if Secret("") || Secret("another value") {
		t.Error("another value was taken for a published one")
	}
}

func TestCertificates(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1)}, &x509.Certificate{}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	own := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	for name, tc := range map[string]struct {
		data string
		want error
	}{
		"own": {own, nil}, "published": {leakedtest.CA, ErrCertificate}, "published in a chain": {own + leakedtest.CA, ErrCertificate},
		"empty": {"", nil}, "no PEM": {"nonsense", nil},
	} {
		if err := Certificates([]byte(tc.data)); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	file := filepath.Join(t.TempDir(), "ca.crt")
	if CertificateFile(file) != nil {
		t.Error("a missing file is for the caller to report")
	}
	if err := os.WriteFile(file, []byte(leakedtest.CA), 0o600); err != nil {
		t.Fatal(err)
	}
	if CertificateFile(file) == nil {
		t.Error("published certificate not found in a file")
	}
}
