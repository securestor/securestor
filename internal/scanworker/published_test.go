package scanworker

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/securestor/securestor/internal/leaked"
	"github.com/securestor/securestor/internal/leaked/leakedtest"
)

func TestPublishedCertificateIsRefused(t *testing.T) {
	cert := filepath.Join(t.TempDir(), "tls.crt")
	if err := os.WriteFile(cert, []byte(leakedtest.CA), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{Board: NewBoard(nil, time.Second), addr: "127.0.0.1:0", cert: cert, key: cert}
	if err := s.Start(); !errors.Is(err, leaked.ErrCertificate) {
		t.Fatalf("got %v", err)
	}
}
