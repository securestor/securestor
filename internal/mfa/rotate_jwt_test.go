package mfa

import (
	"testing"

	"github.com/google/uuid"
)

// docs/production-hardening.md tells how to replace JWT_SECRET without locking out users of
// two-step verification. The key is the output of the command there for this old secret.
func TestReplaceJWTSecretAndKeepEnrollments(t *testing.T) {
	const oldJWT, kept = "old-jwt-secret-of-this-test", "lz27X0/L01T0XKZATrTIT/t/j+W0R8HWVyFB8dVSTZc="
	keys := func(configured, jwt string) *Keys {
		t.Helper()
		root, _, err := RootKey(configured, jwt)
		if err != nil {
			t.Fatal(err)
		}
		k, err := NewKeys(root)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	user := uuid.New()
	before := keys("", oldJWT)
	sealed, err := before.seal("TOTPSECRET", user)
	if err != nil {
		t.Fatal(err)
	}
	after := keys(kept, "a-new-jwt-secret-of-this-test")
	if got, err := after.open(sealed, user); err != nil || got != "TOTPSECRET" {
		t.Errorf("authenticator: %q %v", got, err)
	}
	if after.hashRecovery(user, "abcde-fghij") != before.hashRecovery(user, "abcde-fghij") {
		t.Error("recovery codes changed")
	}
	if _, err := keys("", "a-new-jwt-secret-of-this-test").open(sealed, user); err == nil {
		t.Error("without the step nothing would break, so the documentation is wrong")
	}
}
