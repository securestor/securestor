package config

import (
	"strings"
	"testing"
)

func TestValidateProduction(t *testing.T) {
	strong := strings.Repeat("a1B2", 10)
	verifiedDatabaseURL := "postgresql://db.internal:5432/securestor?sslmode=verify-full&sslrootcert=/etc/ssl/postgres/ca.crt"
	tests := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{"development allows defaults", Config{Environment: "development", JWTSecret: "your-secret-key", EncryptionMode: "mock"}, ""},
		{"ha allows the mock kms", Config{Environment: "ha", JWTSecret: "a-real-random-secret-value", EncryptionMode: "mock"}, ""},
		{"non-development refuses the sample of .env.example", Config{Environment: "staging", JWTSecret: "change_me_for_local_dev_only"}, "placeholder"},
		{"non-development refuses a sample JWT secret", Config{Environment: "staging", JWTSecret: "your-secret-key", EncryptionMode: "mock"}, "placeholder"},
		{"production requires an SMTP key", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL, SMTPEncryptionKey: ""}, "SMTP_ENCRYPTION_KEY"},
		{"production refuses the sample SMTP key", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL, SMTPEncryptionKey: "your-32-byte-encryption-key-change-this!"}, "SMTP_ENCRYPTION_KEY"},
		{"production accepts strong secret, real kms, and verified database TLS", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL, SMTPEncryptionKey: strong, AuditChainSigningKey: "injected"}, ""},
		{"production requires an injected audit key", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL, SMTPEncryptionKey: strong, StoragePath: "/data"}, "AUDIT_CHAIN_SIGNING_KEY"},
		{"production refuses an audit key file on the storage volume", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL, SMTPEncryptionKey: strong, StoragePath: "/data", AuditChainKeyFile: "/data/keys/audit-chain-ed25519.key"}, "AUDIT_CHAIN_SIGNING_KEY"},
		{"production accepts an audit key file from a mounted secret", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL, SMTPEncryptionKey: strong, StoragePath: "/data", AuditChainKeyFile: "/run/secrets/audit-chain-key"}, ""},
		{"a sibling directory is not the storage volume", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL, SMTPEncryptionKey: strong, StoragePath: "/data", AuditChainKeyFile: "/data-keys/audit.key"}, ""},
		{"production is case-insensitive", Config{Environment: " Production ", JWTSecret: "short", EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL}, "JWT_SECRET must be at least"},
		{"production rejects short secret", Config{Environment: "production", JWTSecret: "short", EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL}, "JWT_SECRET must be at least"},
		{"production rejects placeholder", Config{Environment: "production", JWTSecret: "your-secret-key-change-in-production-0000", EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL}, "placeholder"},
		{"production rejects mock kms", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "mock", DatabaseURL: verifiedDatabaseURL}, "ENCRYPTION_MODE=mock"},
		{"production rejects unverified database TLS", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: "postgresql://db.internal/securestor?sslmode=require&sslrootcert=/etc/ssl/postgres/ca.crt"}, "sslmode=verify-full"},
		{"production rejects missing database CA", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: "postgresql://db.internal/securestor?sslmode=verify-full"}, "sslrootcert"},
		{"production rejects relative database CA", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: "postgresql://db.internal/securestor?sslmode=verify-full&sslrootcert=ca.crt"}, "absolute sslrootcert"},
		{"production rejects malformed database URL", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: "not-a-database-url"}, "PostgreSQL URL"},
		{"production rejects host override to unix socket", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL + "&host=%2Ftmp"}, "host"},
		{"production rejects malformed query", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL + "&bad=%zz"}, "valid URL"},
		{"production rejects unsupported TLS mode casing", Config{Environment: "production", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: "postgresql://db.internal/securestor?sslmode=VERIFY-FULL&sslrootcert=/etc/ssl/postgres/ca.crt"}, "sslmode=verify-full"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.ValidateProduction()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("got %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestValidateProductionRejectsUnverifiedReplicaDatabaseURL(t *testing.T) {
	cfg := Config{
		Environment:        "production",
		JWTSecret:          strings.Repeat("a1B2", 10),
		EncryptionMode:     "aws",
		DatabaseURL:        "postgresql://db.internal/securestor?sslmode=verify-full&sslrootcert=/etc/ssl/postgres/ca.crt",
		DatabaseReplicaURL: "postgresql://replica.internal/securestor?sslmode=disable",
	}

	err := cfg.ValidateProduction()
	if err == nil || !strings.Contains(err.Error(), "DATABASE_REPLICA_URL") {
		t.Fatalf("expected replica TLS validation error, got %v", err)
	}
}

func TestValidateProductionReportsEveryProblem(t *testing.T) {
	err := (&Config{Environment: "production", JWTSecret: "x", EncryptionMode: "mock"}).ValidateProduction()
	if err == nil || !strings.Contains(err.Error(), "JWT_SECRET") || !strings.Contains(err.Error(), "ENCRYPTION_MODE") {
		t.Fatalf("expected both problems, got %v", err)
	}
}

func TestErasureSettingsMustBeNumbers(t *testing.T) {
	t.Setenv("ERASURE_DATA_SHARDS", "eight")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "ERASURE_DATA_SHARDS") {
		t.Fatalf("got %v", err)
	}
	t.Setenv("ERASURE_DATA_SHARDS", "8")
	t.Setenv("ERASURE_PARITY_SHARDS", "4")
	t.Setenv("ERASURE_SHARD_PATHS", " /mnt/d1, /mnt/d2 ,,")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ErasureDataShards != 8 || cfg.ErasureParityShards != 4 || strings.Join(cfg.ErasureShardPaths, "|") != "/mnt/d1|/mnt/d2" {
		t.Fatalf("parsed %d+%d %v", cfg.ErasureDataShards, cfg.ErasureParityShards, cfg.ErasureShardPaths)
	}
}

func TestAuditAnchorWarnings(t *testing.T) {
	has := func(ws []string, frag string) bool {
		for _, w := range ws {
			if strings.Contains(w, frag) {
				return true
			}
		}
		return false
	}
	onVolume := Config{Environment: "production", StoragePath: "/data", AuditChainAnchorFile: "/data/audit/checkpoints.jsonl"}
	if !has(onVolume.Warnings(), "AUDIT_CHAIN_ANCHOR_FILE is on the storage volume") {
		t.Errorf("anchor on the storage volume: warnings = %v", onVolume.Warnings())
	}
	off := Config{Environment: "staging", StoragePath: "/data", AuditChainAnchorFile: "off"}
	if !has(off.Warnings(), "AUDIT_CHAIN_ANCHOR_FILE=off") {
		t.Errorf("anchor off: warnings = %v", off.Warnings())
	}
	separate := Config{Environment: "production", StoragePath: "/data", AuditChainAnchorFile: "/audit-anchor/checkpoints.jsonl"}
	if has(separate.Warnings(), "AUDIT_CHAIN_ANCHOR") {
		t.Errorf("anchor on separate storage: warnings = %v", separate.Warnings())
	}
	dev := Config{Environment: "development", StoragePath: "/data", AuditChainAnchorFile: "/data/audit/checkpoints.jsonl"}
	if has(dev.Warnings(), "AUDIT_CHAIN_ANCHOR") {
		t.Errorf("development: warnings = %v", dev.Warnings())
	}
}
