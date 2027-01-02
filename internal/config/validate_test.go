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
		{"any name for development allows defaults", Config{Environment: " Test ", JWTSecret: "your-secret-key", EncryptionMode: "mock"}, ""},
		{"prod refuses the mock kms", Config{Environment: "prod", JWTSecret: strong, EncryptionMode: "mock", DatabaseURL: verifiedDatabaseURL}, "ENCRYPTION_MODE=mock"},
		{"ha refuses the mock kms", Config{Environment: "ha", JWTSecret: strong, EncryptionMode: "mock", DatabaseURL: verifiedDatabaseURL}, "ENCRYPTION_MODE=mock"},
		{"staging refuses unverified database TLS", Config{Environment: "staging", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: "postgresql://db.internal/securestor?sslmode=disable"}, "sslmode=verify-full"},
		{"a typing error does not turn the checks off", Config{Environment: "producton", JWTSecret: "short", EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL}, "ENVIRONMENT=producton has the same rules as production"},
		{"staging accepts secure settings", Config{Environment: "staging", JWTSecret: strong, EncryptionMode: "aws", DatabaseURL: verifiedDatabaseURL, SMTPEncryptionKey: strong, AuditChainSigningKey: "injected"}, ""},
		{"non-development refuses the sample of .env.example", Config{Environment: "staging", JWTSecret: "change_me_for_local_dev_only"}, "JWT_SECRET must be at least"},
		{"non-development refuses a sample JWT secret", Config{Environment: "staging", JWTSecret: "your-secret-key-change-in-production-0000", EncryptionMode: "mock"}, "placeholder"},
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

func TestValidateProductionRedis(t *testing.T) {
	strong := strings.Repeat("a1B2", 10)
	const password = "redis-test-secret-password"
	base := Config{
		Environment:          "production",
		JWTSecret:            strong,
		EncryptionMode:       "aws",
		DatabaseURL:          "postgresql://db.internal:5432/securestor?sslmode=verify-full&sslrootcert=/etc/ssl/postgres/ca.crt",
		SMTPEncryptionKey:    strong,
		AuditChainSigningKey: "injected",
	}
	tests := []struct {
		name          string
		environment   string
		redisURL      string
		sentinelAddrs string
		sentinelPass  string
		wantErrParts  []string
		wantWarnParts []string
		denyWarnParts []string
	}{
		{
			name:          "password with TLS",
			environment:   "production",
			redisURL:      "rediss://:" + password + "@redis.internal:6379/0",
			denyWarnParts: []string{"REDIS_URL", "REDIS_SENTINEL_PASSWORD"},
		},
		{
			name:          "password without TLS warns but starts",
			environment:   "production",
			redisURL:      "redis://:" + password + "@redis.internal:6379/0",
			wantWarnParts: []string{"REDIS_URL", "TLS"},
		},
		{
			name:          "password with ACL username and TLS",
			environment:   "production",
			redisURL:      "rediss://default:" + password + "@redis.internal:6379/0",
			denyWarnParts: []string{"REDIS_URL"},
		},
		{
			name:         "no password refused",
			environment:  "production",
			redisURL:     "redis://redis.internal:6379/0",
			wantErrParts: []string{"REDIS_URL", "password"},
		},
		{
			name:         "no password with TLS still refused",
			environment:  "production",
			redisURL:     "rediss://redis.internal:6379/0",
			wantErrParts: []string{"REDIS_URL", "password"},
		},
		{
			name:         "username without password refused",
			environment:  "production",
			redisURL:     "rediss://default@redis.internal:6379/0",
			wantErrParts: []string{"REDIS_URL", "password"},
		},
		{
			name:         "empty password refused",
			environment:  "production",
			redisURL:     "redis://:@redis.internal:6379/0",
			wantErrParts: []string{"REDIS_URL", "password"},
		},
		{
			name:         "default localhost address without password refused",
			environment:  "production",
			redisURL:     "redis://localhost:6379/0",
			wantErrParts: []string{"REDIS_URL", "password"},
		},
		{
			name:         "wrong scheme refused without leaking credentials",
			environment:  "production",
			redisURL:     "http://:" + password + "@redis.internal:6379",
			wantErrParts: []string{"REDIS_URL"},
		},
		{
			name:         "malformed URL refused without leaking password",
			environment:  "production",
			redisURL:     "redis://:" + password + "@%zz",
			wantErrParts: []string{"REDIS_URL"},
		},
		{
			name:          "non-production development does not require password",
			environment:   "development",
			redisURL:      "redis://localhost:6379/0",
			denyWarnParts: []string{"REDIS_URL", "TLS"},
		},
		{
			name:        "development does not require password",
			environment: "development",
			redisURL:    "redis://redis.internal:6379/0",
		},
		{
			name:         "staging requires password",
			environment:  "staging",
			redisURL:     "redis://redis.internal:6379/0",
			wantErrParts: []string{"REDIS_URL must include a password"},
		},
		{
			name:          "empty Redis URL leaves cache disabled",
			environment:   "production",
			redisURL:      "",
			denyWarnParts: []string{"REDIS_URL"},
		},
		{
			name:          "Sentinel with TLS and both passwords",
			environment:   "production",
			redisURL:      "rediss://:" + password + "@redis.internal:6379/0",
			sentinelAddrs: "s0:26379,s1:26379",
			sentinelPass:  "sentinel-test-secret",
			denyWarnParts: []string{"REDIS_URL", "REDIS_SENTINEL_PASSWORD"},
		},
		{
			name:          "Sentinel without TLS warns about TLS only",
			environment:   "production",
			redisURL:      "redis://:" + password + "@redis.internal:6379/0",
			sentinelAddrs: "s0:26379,s1:26379",
			sentinelPass:  "sentinel-test-secret",
			wantWarnParts: []string{"REDIS_URL", "TLS"},
			denyWarnParts: []string{"REDIS_SENTINEL_PASSWORD"},
		},
		{
			name:          "Sentinel without its own password warns but starts",
			environment:   "production",
			redisURL:      "rediss://:" + password + "@redis.internal:6379/0",
			sentinelAddrs: "s0:26379,s1:26379",
			sentinelPass:  "",
			wantWarnParts: []string{"REDIS_SENTINEL_PASSWORD"},
			denyWarnParts: []string{"REDIS_URL"},
		},
		{
			name:          "Sentinel password does not stand in for Redis password",
			environment:   "production",
			redisURL:      "redis://redis.internal:6379/0",
			sentinelAddrs: "s0:26379,s1:26379",
			sentinelPass:  "sentinel-test-secret",
			wantErrParts:  []string{"REDIS_URL", "password"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base
			cfg.Environment = tt.environment
			cfg.RedisURL = tt.redisURL
			cfg.RedisSentinelAddrs = tt.sentinelAddrs
			cfg.RedisSentinelPassword = tt.sentinelPass

			err := cfg.ValidateProduction()
			if len(tt.wantErrParts) == 0 {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			} else {
				if err == nil {
					t.Fatalf("expected error containing %v, got nil", tt.wantErrParts)
				}
				for _, part := range tt.wantErrParts {
					if !strings.Contains(err.Error(), part) {
						t.Errorf("error %q does not contain %q", err, part)
					}
				}
			}

			warnings := strings.Join(cfg.Warnings(), "\n")
			for _, part := range tt.wantWarnParts {
				if !strings.Contains(warnings, part) {
					t.Errorf("warnings %q do not contain %q", warnings, part)
				}
			}
			for _, part := range tt.denyWarnParts {
				if strings.Contains(warnings, part) {
					t.Errorf("warnings %q must not contain %q", warnings, part)
				}
			}
			for _, secret := range []string{password, tt.sentinelPass, "sentinel-test-secret"} {
				if secret == "" {
					continue
				}
				if err != nil && strings.Contains(err.Error(), secret) {
					t.Errorf("error leaks secret: %v", err)
				}
				if strings.Contains(warnings, secret) {
					t.Errorf("warning leaks secret: %q", warnings)
				}
			}
		})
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

func TestWarningsAboutBackupsAndScanners(t *testing.T) {
	has := func(c Config, part string) bool { return strings.Contains(strings.Join(c.Warnings(), "\n"), part) }
	inside := Config{Environment: "production", StoragePath: "/data", BackupDir: "/data/backups", BackupEnabled: true}
	outside, off := inside, inside
	outside.BackupDir, off.BackupEnabled = "/backups", false

	if has(inside, "BACKUP_DIR") {
		t.Error("warned about backups on lasting storage")
	}
	t.Setenv("STORAGE_TEMPORARY", "true")
	if !has(inside, "BACKUP_DIR is on temporary storage") || has(outside, "BACKUP_DIR") || has(off, "BACKUP_DIR") {
		t.Error("backups on temporary storage: wrong warnings")
	}

	dev := Config{Environment: "development"}
	if !has(inside, "scanners run in the API server") || has(dev, "scanners run") {
		t.Error("scanners in the API: wrong warnings")
	}
	t.Setenv("SCAN_EXECUTION", "worker")
	if has(inside, "scanners run") {
		t.Error("warned although scan workers are used")
	}
}
