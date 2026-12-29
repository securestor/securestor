package agent

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/securestor/securestor/internal/leaked"
	"github.com/securestor/securestor/internal/leaked/leakedtest"
)

func TestPublishedCAIsRefused(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, []byte(leakedtest.CA), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newClient(&Config{CAFile: ca}); !errors.Is(err, leaked.ErrCertificate) {
		t.Fatalf("got %v", err)
	}
}
