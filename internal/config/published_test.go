package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/leaked/leakedtest"
)

func TestPublishedSecrets(t *testing.T) {
	const published = "stand-in for a published secret, long enough"
	old := isPublished
	isPublished = func(v string) bool { return v == published }
	t.Cleanup(func() { isPublished = old })

	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, []byte(leakedtest.CA), 0o600); err != nil {
		t.Fatal(err)
	}
	database := "postgresql://db/securestor?sslmode=verify-full&sslrootcert=" + ca
	for _, env := range []string{"development", "test", "staging", "production"} {
		for want, cfg := range map[string]Config{
			"JWT_SECRET was published":            {JWTSecret: published},
			"sslrootcert of DATABASE_URL":         {JWTSecret: "x", DatabaseURL: database},
			"sslrootcert of DATABASE_REPLICA_URL": {JWTSecret: "x", DatabaseReplicaURL: database},
		} {
			cfg.Environment = env
			err := cfg.ValidateProduction()
			if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "#replace-a-published-secret") {
				t.Errorf("%s: got %v, want %q with a link", env, err, want)
			}
			if err != nil && strings.Contains(err.Error(), published) {
				t.Error("the error shows the secret")
			}
		}
	}
	t.Setenv("DATABASE_MIGRATION_URL", database)
	if err := (&Config{Environment: "development"}).ValidateProduction(); err == nil || !strings.Contains(err.Error(), "DATABASE_MIGRATION_URL") {
		t.Errorf("migration URL: %v", err)
	}
	t.Setenv("DATABASE_MIGRATION_URL", "")

	// Keys for stored data only warn
	t.Setenv("ENCRYPTION_KEY", published)
	t.Setenv("SECURESTOR_MASTER_KEY", published)
	cfg := Config{Environment: "development", MFASecretKey: published, SMTPEncryptionKey: published, EncryptionMasterKey: published, AuditChainSigningKey: published}
	if err := cfg.ValidateProduction(); err != nil {
		t.Fatal(err)
	}
	warnings := strings.Join(cfg.Warnings(), "\n")
	for _, name := range []string{"MFA_SECRET_KEY was", "SMTP_ENCRYPTION_KEY was", "ENCRYPTION_MASTER_KEY was", "AUDIT_CHAIN_SIGNING_KEY was", "SECURESTOR_MASTER_KEY was", "ENCRYPTION_KEY was"} {
		if !strings.Contains(warnings, name) {
			t.Errorf("no warning that %s published", name)
		}
	}
	if strings.Contains(warnings, published) {
		t.Error("a warning shows the secret")
	}
}
