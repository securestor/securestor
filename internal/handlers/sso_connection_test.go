package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/securestor/securestor/internal/models"
)

// selfSignedPEM returns a PEM certificate valid between notBefore and notAfter.
func selfSignedPEM(t *testing.T, notBefore, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "idp.example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestSSOConnectionCheckWithoutSignIn covers the SAML and LDAP connection tests,
// which never contact the provider: SAML checks its address and certificate,
// and LDAP reports that it cannot be tested yet.
func TestSSOConnectionCheckWithoutSignIn(t *testing.T) {
	now := time.Now()
	valid := selfSignedPEM(t, now.Add(-time.Hour), now.Add(24*time.Hour))
	expired := selfSignedPEM(t, now.Add(-48*time.Hour), now.Add(-time.Hour))
	notYetValid := selfSignedPEM(t, now.Add(time.Hour), now.Add(24*time.Hour))

	saml := func(url, cert string) *models.SSOProviderConfig {
		return &models.SSOProviderConfig{
			ProviderType:        "saml",
			SAMLSSOServiceURL:   url,
			SAMLX509Certificate: cert,
		}
	}

	cases := []struct {
		name       string
		provider   *models.SSOProviderConfig
		wantStatus string
		wantErr    string
	}{
		{"valid certificate", saml("https://idp.example.com/sso", valid), "checked", ""},
		{"expired certificate", saml("https://idp.example.com/sso", expired), "failed", "expired"},
		{"not yet valid certificate", saml("https://idp.example.com/sso", notYetValid), "failed", "not valid until"},
		{"http address, as sign-in accepts", saml("http://localhost:8080/sso", valid), "checked", ""},
		{"address is not http or https", saml("ftp://idp.example.com/sso", valid), "failed", "https://"},
		{"address is missing", saml("", valid), "failed", "https://"},
		{"LDAP is not testable", &models.SSOProviderConfig{ProviderType: "ldap"}, "not_testable", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, _, err := checkSSOProviderWithoutSignIn(tc.provider, now)
			if status != tc.wantStatus {
				t.Fatalf("status = %q, want %q (err %v)", status, tc.wantStatus, err)
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}
