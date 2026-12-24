package replicate

import (
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/encrypt"
)

func TestSecretKeys(t *testing.T) {
	t.Cleanup(func() { SetSecretKeys(nil, "") })
	kms, err := encrypt.NewLocalKMSClient([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	SetSecretKeys(kms, "")
	sealed, err := SealSecret("TOPSECRET")
	if err != nil || !strings.HasPrefix(sealed, sealedPrefix) || strings.Contains(sealed, "TOPSECRET") {
		t.Fatalf("%q %v", sealed, err)
	}
	for i := 0; i < 2; i++ { // from the KMS, then from memory
		if got, err := openSecret(sealed); err != nil || got != "TOPSECRET" {
			t.Errorf("open: %q %v", got, err)
		}
	}
	if got, err := openSecret("from an earlier version"); err != nil || got != "from an earlier version" {
		t.Errorf("plain: %q %v", got, err)
	}
	if got, err := SealSecret(""); err != nil || got != "" {
		t.Errorf("empty must stay empty (it means: keep the stored one): %q %v", got, err)
	}
	other, _ := encrypt.NewLocalKMSClient([]byte("another-key-another-key-another!"))
	SetSecretKeys(other, "")
	if got, err := openSecret(sealed); err == nil || got != "" {
		t.Errorf("wrong key: %q", got)
	}
}
