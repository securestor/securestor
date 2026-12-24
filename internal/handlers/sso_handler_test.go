package handlers

import (
	"testing"

	"github.com/securestor/securestor/internal/auth"
	"github.com/securestor/securestor/internal/models"
)

func TestMaskSSOProviderSecrets(t *testing.T) {
	provider := &models.SSOProviderConfig{
		OIDCClientSecret: "oidc-test-secret",
		LDAPBindPassword: "ldap-test-password",
		SAMLPrivateKey:   "saml-test-private-key",
	}

	maskSSOProviderSecrets(provider)

	if provider.OIDCClientSecret != auth.RedactedSecret {
		t.Fatal("OIDC client secret was not redacted")
	}
	if provider.LDAPBindPassword != auth.RedactedSecret {
		t.Fatal("LDAP bind password was not redacted")
	}
	if provider.SAMLPrivateKey != "" {
		t.Fatal("SAML private key was not removed")
	}
}
