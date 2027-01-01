package config

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	Port               string
	DatabaseURL        string
	DatabaseReplicaURL string
	RedisURL           string
	// Redis Sentinel (optional): comma-separated host:port list, master name and password
	RedisSentinelAddrs    string
	RedisSentinelMaster   string
	RedisSentinelPassword string
	JWTSecret             string
	Environment           string
	StoragePath           string
	MaxFileSize           int64

	// Erasure Coding Configuration
	ErasureDataShards   int
	ErasureParityShards int
	// ErasureShardPaths spreads shards across these directories, one per
	// disk or volume (ERASURE_SHARD_PATHS, comma-separated). Empty: StoragePath.
	ErasureShardPaths []string
	// ZoneFolders may be used for storage zones (STORAGE_ZONE_DIRS).
	ZoneFolders []Folder

	// Redis Configuration
	RedisCacheTTL   int
	RedisSessionTTL int

	// Encryption Configuration
	EncryptionMode       string // local (master key file), aws (AWS KMS), mock (development only)
	LocalKMSKeyFile      string // ENCRYPTION_MODE=local: path of the 32-byte master key
	EncryptionEnabled    bool
	EncryptionEnforced   bool
	EncryptionMasterKey  string // Base64-encoded key for mock mode
	AWSKMSKeyID          string // ARN for AWS KMS
	AWSRegion            string
	AzureKeyVaultURL     string
	AzureKeyVaultKeyName string
	AzureTenantID        string
	VaultAddr            string
	VaultToken           string
	VaultKeyPath         string
	KeyCacheTTLMinutes   int
	KeyRotationDays      int

	// Coordinated vulnerability disclosure, published as /.well-known/security.txt (RFC 9116)
	SecurityContact       string // comma-separated mailto:, https: or tel: URIs
	SecurityPolicyURL     string
	SecurityEncryptionURL string
	SecurityCanonicalURL  string
	SecurityLanguages     string // e.g. "en, da"

	// Browser origins allowed for CORS and WebSockets, in addition to localhost outside production
	CORSAllowedOrigins     string // comma-separated scheme://host[:port]
	CORSAllowedBaseDomains string // comma-separated; each domain and its subdomains are allowed

	// TrustedProxies are the proxies (CIDRs or IPs) whose X-Forwarded-For is
	// believed when resolving the client IP for rate limits, lockout and audit
	// (TRUSTED_PROXIES, comma-separated; "none" trusts none). The default
	// trusts loopback and private networks, where ingress controllers and load
	// balancers usually run. Set it to your proxies' addresses when clients can
	// also reach the API directly from a private network.
	TrustedProxies []string

	// Request rate limits per minute (RATE_LIMIT_*_PER_MINUTE; 0 turns one
	// off). RATE_LIMIT_ENABLED=false turns them all off.
	RateLimitEnabled           bool
	RateLimitAuthPerMinute     int
	RateLimitIPPerMinute       int
	RateLimitRegistryPerMinute int
	RateLimitPublicPerMinute   int
	RateLimitUserPerMinute     int

	// Two-step verification. MFASecretKey (MFA_SECRET_KEY, base64, 32+ bytes)
	// encrypts TOTP secrets and signs sign-in challenges; without it a key is
	// derived from JWT_SECRET. MFAMinimumPolicy (MFA_MINIMUM_POLICY: off,
	// admins or all) is the platform floor tenants cannot go below; it
	// defaults to admins in production and off elsewhere. MFAIssuer is the
	// name shown in authenticator apps.
	MFASecretKey     string
	MFAMinimumPolicy string
	MFAIssuer        string

	// Backups (internal/backup). BACKUP_ENABLED turns the scheduled backup
	// on (default: on, except with ENCRYPTION_MODE=mock, whose key is public).
	// BACKUP_DATABASE_URL is the schema owner or a BYPASSRLS role; it defaults
	// to DATABASE_MIGRATION_URL, then DATABASE_URL. BACKUP_KEK_ID is the KMS key
	// that wraps the backups' keys (AWS: AWS_KMS_KEY_ID when unset). BACKUP_DIR defaults to <STORAGE_PATH>/backups; put it on
	// another volume or sync it off the host.
	// SMTPEncryptionKey encrypts tenant SMTP passwords (SMTP_ENCRYPTION_KEY).
	// Required in production; development falls back to a built-in key.
	SMTPEncryptionKey string

	// Audit checkpoint signing key and anchor (internal/auditchain). In
	// production the key must be injected (AUDIT_CHAIN_SIGNING_KEY) or read
	// from a file outside STORAGE_PATH (AUDIT_CHAIN_KEY_FILE): the default
	// key file sits on the storage volume, next to the data it protects (R11).
	// AUDIT_CHAIN_ANCHOR_FILE defaults to <STORAGE_PATH>/audit/checkpoints.jsonl.
	AuditChainSigningKey string
	AuditChainKeyFile    string
	AuditChainAnchorFile string

	BackupEnabled       bool
	BackupDir           string
	BackupIntervalHours int
	BackupRetentionDays int
	BackupDatabaseURL   string
	BackupKEKID         string
	BackupIncludeBlobs  bool
}

// DefaultTrustedProxies are loopback and private networks.
var DefaultTrustedProxies = []string{
	"127.0.0.0/8", "::1/128",
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
}

func trustedProxies(value string) []string {
	value = strings.TrimSpace(value)
	switch strings.ToLower(value) {
	case "":
		return DefaultTrustedProxies
	case "none":
		return []string{}
	}
	var out []string
	for _, p := range strings.Split(value, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func envInt(key string, fallback int) (int, error) {
	v := strings.TrimSpace(GetEnvWithFallback(key, ""))
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a whole number of 0 or more", key)
	}
	return n, nil
}

// redisURL reads REDIS_URL. In production an unset or empty one means that the
// server runs without Redis; elsewhere it defaults to a Redis on this machine.
func redisURL(environment string) string {
	if raw := strings.TrimSpace(GetEnvWithFallback("REDIS_URL", "")); raw != "" {
		return raw
	}
	if isProduction(environment) {
		return ""
	}
	return "redis://localhost:6379/0"
}

func Load() (*Config, error) {
	// Use the centralized environment loader
	LoadEnvOnce()

	maxFileSize, _ := strconv.ParseInt(GetEnvWithFallback("MAX_FILE_SIZE", "524288000"), 10, 64) // 500MB default
	dataShards, err := strconv.Atoi(strings.TrimSpace(GetEnvWithFallback("ERASURE_DATA_SHARDS", "6")))
	if err != nil {
		return nil, fmt.Errorf("ERASURE_DATA_SHARDS must be a whole number: %w", err)
	}
	parityShards, err := strconv.Atoi(strings.TrimSpace(GetEnvWithFallback("ERASURE_PARITY_SHARDS", "3")))
	if err != nil {
		return nil, fmt.Errorf("ERASURE_PARITY_SHARDS must be a whole number: %w", err)
	}
	var shardPaths []string
	for _, p := range strings.Split(GetEnvWithFallback("ERASURE_SHARD_PATHS", ""), ",") {
		if p = strings.TrimSpace(p); p != "" {
			shardPaths = append(shardPaths, p)
		}
	}
	zoneFolders, err := parseFolders(GetEnvWithFallback("STORAGE_ZONE_DIRS", ""), takenFolders(shardPaths))
	if err != nil {
		return nil, err
	}
	redisCacheTTL, _ := strconv.Atoi(GetEnvWithFallback("REDIS_CACHE_TTL", "3600"))
	redisSessionTTL, _ := strconv.Atoi(GetEnvWithFallback("REDIS_SESSION_TTL", "86400"))
	keyCacheTTL, _ := strconv.Atoi(GetEnvWithFallback("KEY_CACHE_TTL_MINUTES", "5"))
	keyRotationDays, _ := strconv.Atoi(GetEnvWithFallback("KEY_ROTATION_DAYS", "90"))
	encryptionEnabled, _ := strconv.ParseBool(GetEnvWithFallback("ENCRYPTION_ENABLED", "false"))
	encryptionEnforced, _ := strconv.ParseBool(GetEnvWithFallback("ENCRYPTION_ENFORCED", "false"))
	rateLimitEnabled, err := strconv.ParseBool(GetEnvWithFallback("RATE_LIMIT_ENABLED", "true"))
	if err != nil {
		return nil, fmt.Errorf("RATE_LIMIT_ENABLED must be true or false: %w", err)
	}
	authPM, err := envInt("RATE_LIMIT_AUTH_PER_MINUTE", 20)
	if err != nil {
		return nil, err
	}
	ipPM, err := envInt("RATE_LIMIT_IP_PER_MINUTE", 3000)
	if err != nil {
		return nil, err
	}
	registryPM, err := envInt("RATE_LIMIT_REGISTRY_PER_MINUTE", 12000)
	if err != nil {
		return nil, err
	}
	publicPM, err := envInt("RATE_LIMIT_PUBLIC_PER_MINUTE", 600)
	if err != nil {
		return nil, err
	}
	userPM, err := envInt("RATE_LIMIT_USER_PER_MINUTE", 1200)
	if err != nil {
		return nil, err
	}
	environment := GetEnvWithFallback("ENVIRONMENT", "development")
	mfaFloor := "off"
	if environment == "production" {
		mfaFloor = "admins"
	}
	mfaFloor = strings.ToLower(strings.TrimSpace(GetEnvWithFallback("MFA_MINIMUM_POLICY", mfaFloor)))
	switch mfaFloor {
	case "off", "admins", "all":
	default:
		return nil, fmt.Errorf("MFA_MINIMUM_POLICY must be off, admins or all, not %q", mfaFloor)
	}

	storagePath := GetEnvWithFallback("STORAGE_PATH", "./data")
	encryptionMode := GetEnvWithFallback("ENCRYPTION_MODE", "mock")
	backupEnabled := !strings.EqualFold(encryptionMode, "mock")
	if v := strings.TrimSpace(GetEnvWithFallback("BACKUP_ENABLED", "")); v != "" {
		backupEnabled = strings.EqualFold(v, "true")
	}
	backupHours, err := envInt("BACKUP_INTERVAL_HOURS", 24)
	if err != nil {
		return nil, err
	}
	if backupHours == 0 {
		backupHours = 24
	}
	backupDays, err := envInt("BACKUP_RETENTION_DAYS", 30)
	if err != nil {
		return nil, err
	}
	backupDB := GetEnvWithFallback("BACKUP_DATABASE_URL", "")
	if backupDB == "" {
		backupDB = GetEnvWithFallback("DATABASE_MIGRATION_URL", "")
	}

	// AWS KMS needs a key that exists; the local KMS takes any name
	defaultKEK := "backup-kek-v1"
	if key := GetEnvWithFallback("AWS_KMS_KEY_ID", ""); strings.EqualFold(GetEnvWithFallback("ENCRYPTION_MODE", ""), "aws") && key != "" {
		defaultKEK = key
	}

	return &Config{
		Port:                  GetEnvWithFallback("PORT", "8080"),
		DatabaseURL:           GetEnvWithFallback("DATABASE_URL", "postgresql://localhost:5432/securestor?sslmode=disable"),
		DatabaseReplicaURL:    GetEnvWithFallback("DATABASE_REPLICA_URL", ""),
		RedisURL:              redisURL(environment),
		RedisSentinelAddrs:    GetEnvWithFallback("REDIS_SENTINEL_URL", ""),
		RedisSentinelMaster:   GetEnvWithFallback("REDIS_SENTINEL_MASTER", "mymaster"),
		RedisSentinelPassword: GetEnvWithFallback("REDIS_SENTINEL_PASSWORD", ""),
		JWTSecret:             GetEnvWithFallback("JWT_SECRET", "your-secret-key"),
		Environment:           environment,
		StoragePath:           storagePath,
		MaxFileSize:           maxFileSize,
		ErasureDataShards:     dataShards,
		ErasureParityShards:   parityShards,
		ErasureShardPaths:     shardPaths,
		ZoneFolders:           zoneFolders,
		RedisCacheTTL:         redisCacheTTL,
		RedisSessionTTL:       redisSessionTTL,

		// Encryption Configuration
		EncryptionMode:       encryptionMode,
		LocalKMSKeyFile:      GetEnvWithFallback("LOCAL_KMS_KEY_FILE", ""),
		EncryptionEnabled:    encryptionEnabled,
		EncryptionEnforced:   encryptionEnforced,
		EncryptionMasterKey:  GetEnvWithFallback("ENCRYPTION_MASTER_KEY", ""),
		AWSKMSKeyID:          GetEnvWithFallback("AWS_KMS_KEY_ID", ""),
		AWSRegion:            GetEnvWithFallback("AWS_REGION", "us-east-1"),
		AzureKeyVaultURL:     GetEnvWithFallback("AZURE_KEYVAULT_URL", ""),
		AzureKeyVaultKeyName: GetEnvWithFallback("AZURE_KEYVAULT_KEY_NAME", ""),
		AzureTenantID:        GetEnvWithFallback("AZURE_TENANT_ID", ""),
		VaultAddr:            GetEnvWithFallback("VAULT_ADDR", ""),
		VaultToken:           GetEnvWithFallback("VAULT_TOKEN", ""),
		VaultKeyPath:         GetEnvWithFallback("VAULT_KEY_PATH", ""),
		KeyCacheTTLMinutes:   keyCacheTTL,
		KeyRotationDays:      keyRotationDays,

		SecurityContact:       GetEnvWithFallback("SECURITY_CONTACT", ""),
		SecurityPolicyURL:     GetEnvWithFallback("SECURITY_POLICY_URL", ""),
		SecurityEncryptionURL: GetEnvWithFallback("SECURITY_ENCRYPTION_URL", ""),
		SecurityCanonicalURL:  GetEnvWithFallback("SECURITY_CANONICAL_URL", ""),
		SecurityLanguages:     GetEnvWithFallback("SECURITY_PREFERRED_LANGUAGES", "en"),

		CORSAllowedOrigins:     GetEnvWithFallback("CORS_ALLOWED_ORIGINS", ""),
		CORSAllowedBaseDomains: GetEnvWithFallback("CORS_ALLOWED_BASE_DOMAINS", "securestor.io"),

		TrustedProxies:             trustedProxies(GetEnvWithFallback("TRUSTED_PROXIES", "")),
		RateLimitEnabled:           rateLimitEnabled,
		RateLimitAuthPerMinute:     authPM,
		RateLimitIPPerMinute:       ipPM,
		RateLimitRegistryPerMinute: registryPM,
		RateLimitPublicPerMinute:   publicPM,
		RateLimitUserPerMinute:     userPM,

		MFASecretKey:     GetEnvWithFallback("MFA_SECRET_KEY", ""),
		MFAMinimumPolicy: mfaFloor,
		MFAIssuer:        GetEnvWithFallback("MFA_ISSUER", "SecureStor"),

		SMTPEncryptionKey: GetEnvWithFallback("SMTP_ENCRYPTION_KEY", ""),

		AuditChainSigningKey: strings.TrimSpace(GetEnvWithFallback("AUDIT_CHAIN_SIGNING_KEY", "")),
		AuditChainKeyFile:    strings.TrimSpace(GetEnvWithFallback("AUDIT_CHAIN_KEY_FILE", "")),
		AuditChainAnchorFile: strings.TrimSpace(GetEnvWithFallback("AUDIT_CHAIN_ANCHOR_FILE", filepath.Join(storagePath, "audit", "checkpoints.jsonl"))),

		BackupEnabled:       backupEnabled,
		BackupDir:           GetEnvWithFallback("BACKUP_DIR", filepath.Join(storagePath, "backups")),
		BackupIntervalHours: backupHours,
		BackupRetentionDays: backupDays,
		BackupDatabaseURL:   backupDB,
		BackupKEKID:         GetEnvWithFallback("BACKUP_KEK_ID", defaultKEK),
		BackupIncludeBlobs:  !strings.EqualFold(strings.TrimSpace(GetEnvWithFallback("BACKUP_INCLUDE_BLOBS", "true")), "false"),
	}, nil
}
