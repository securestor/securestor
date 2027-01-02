package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/securestor/securestor/internal/leaked"
)

const minProductionJWTSecretLen = 32

// Placeholder fragments that ship in sample configuration and must never sign real tokens.
var knownPlaceholderSecrets = []string{"your-secret-key", "change-in-production", "changeme", "securestor123",
	"change_me", "change-this-in-production", "your-secure-secret-key"}

// relaxedEnvironments may run with sample secrets and the mock KMS.
var relaxedEnvironments = map[string]bool{"development": true, "dev": true, "local": true, "test": true}

// placeholderSMTPKey is the old built-in SMTP_ENCRYPTION_KEY fallback.
const placeholderSMTPKey = "your-32-byte-encryption-key-change-this!"

// IsProduction reports whether the production rules apply to an ENVIRONMENT.
// They apply to every name that is not a development one, so that "prod",
// "staging" or a typing error does not turn the checks off. Without a name,
// the server runs as development.
func IsProduction(environment string) bool {
	name := strings.ToLower(strings.TrimSpace(environment))
	return name != "" && !relaxedEnvironments[name]
}

// IsProduction reports whether the production rules apply.
func (c *Config) IsProduction() bool { return IsProduction(c.Environment) }

// IsRelaxed reports whether the environment is a development one.
func (c *Config) IsRelaxed() bool { return !c.IsProduction() }

// Warnings lists insecure settings that are allowed in this environment but
// should not reach users. The server logs them at start.
func (c *Config) Warnings() []string {
	w := c.publishedKeyWarnings()
	if strings.EqualFold(strings.TrimSpace(c.EncryptionMode), "mock") {
		w = append(w, "ENCRYPTION_MODE=mock: keys are not protected and encrypted data does not survive a restart")
	}
	if strings.TrimSpace(c.SMTPEncryptionKey) == "" {
		w = append(w, "SMTP_ENCRYPTION_KEY is not set: tenant SMTP passwords use a built-in key")
	}
	if c.BackupEnabled && strings.EqualFold(strings.TrimSpace(os.Getenv("STORAGE_TEMPORARY")), "true") && pathWithin(c.StoragePath, c.BackupDir) {
		w = append(w, "BACKUP_DIR is on temporary storage (STORAGE_TEMPORARY=true): backups are lost with the server; put it on a volume of its own, or set BACKUP_ENABLED=false and back up in another way")
	}
	if !c.IsRelaxed() {
		if !strings.EqualFold(strings.TrimSpace(os.Getenv("SCAN_EXECUTION")), "worker") {
			w = append(w, "scanners run in the API server, next to its keys, database and storage: a file that exploits a scanner could reach them; use separate scan workers with SCAN_EXECUTION=worker (docs/SCAN_WORKERS.md)")
		}
		switch anchor := strings.TrimSpace(c.AuditChainAnchorFile); {
		case strings.EqualFold(anchor, "off"):
			w = append(w, "AUDIT_CHAIN_ANCHOR_FILE=off: deleting the newest audit entries together with their checkpoints is not detectable")
		case anchor != "" && pathWithin(c.StoragePath, anchor):
			w = append(w, "AUDIT_CHAIN_ANCHOR_FILE is on the storage volume: whoever can rewrite the data can rewrite the audit anchor too; put it on separate, ideally write-once storage")
		}
		if raw := strings.TrimSpace(c.RedisURL); raw != "" {
			if parsed, err := url.Parse(raw); err == nil && parsed.Scheme == "redis" {
				warning := "REDIS_URL uses redis:// without TLS: Redis connections are unencrypted; use rediss:// for TLS"
				if strings.TrimSpace(c.RedisSentinelAddrs) != "" {
					// The client uses the TLS settings of REDIS_URL for Sentinel too.
					warning += ". With REDIS_SENTINEL_URL, rediss:// needs TLS on the Sentinels as well, and certificates valid for the host in REDIS_URL"
				}
				w = append(w, warning)
			}
		}
		if strings.TrimSpace(c.RedisSentinelAddrs) != "" && strings.TrimSpace(c.RedisSentinelPassword) == "" {
			w = append(w, "REDIS_SENTINEL_URL is set without REDIS_SENTINEL_PASSWORD: connections to Redis Sentinel are not authenticated")
		}
	}
	return w
}

// validateAuditChainKey requires, in production, an audit checkpoint key that
// does not live on the storage volume (R11).
func (c *Config) validateAuditChainKey() error {
	if c.AuditChainSigningKey != "" {
		return nil
	}
	keyFile := strings.TrimSpace(c.AuditChainKeyFile)
	if keyFile == "" || pathWithin(c.StoragePath, keyFile) {
		return errors.New("AUDIT_CHAIN_SIGNING_KEY (or AUDIT_CHAIN_KEY_FILE on a mounted secret outside STORAGE_PATH) must be set when ENVIRONMENT=production: " +
			"the default audit checkpoint key is created on the storage volume, next to the data it protects. " +
			"To keep an existing key, put the contents of <STORAGE_PATH>/keys/audit-chain-ed25519.key in your secret store and inject it as AUDIT_CHAIN_SIGNING_KEY")
	}
	return nil
}

// pathWithin reports whether path is base or lies under it.
func pathWithin(base, path string) bool {
	if strings.TrimSpace(base) == "" {
		return false
	}
	b, err1 := filepath.Abs(base)
	p, err2 := filepath.Abs(path)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(b, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// isPublished is replaceable in tests, which cannot contain the values.
var isPublished = leaked.Secret

// refusePublished refuses a JWT secret and database certificates that are public
// knowledge, in every environment: the published settings were development ones.
func (c *Config) refusePublished() error {
	var errs []error
	if isPublished(c.JWTSecret) {
		errs = append(errs, errors.New("JWT_SECRET was published (GHSA-96pv-88cr-rmrp), so anyone can sign in as any user. "+
			"Replace it, but read how first: without MFA_SECRET_KEY, users of two-step verification could no longer sign in; "+leaked.Help))
	}
	for _, db := range []struct{ name, url string }{
		{"DATABASE_URL", c.DatabaseURL}, {"DATABASE_REPLICA_URL", c.DatabaseReplicaURL}, {"DATABASE_MIGRATION_URL", os.Getenv("DATABASE_MIGRATION_URL")},
	} {
		parsed, err := url.Parse(db.url)
		if err != nil {
			continue
		}
		if ca := parsed.Query().Get("sslrootcert"); ca != "" {
			if err := leaked.CertificateFile(ca); err != nil {
				errs = append(errs, fmt.Errorf("sslrootcert of %s: %w", db.name, err))
			}
		}
	}
	return errors.Join(errs...)
}

// publishedKeyWarnings names keys for stored data that are public knowledge. The
// server starts with them: without the key, the data could not be read any more.
func (c *Config) publishedKeyWarnings() []string {
	var w []string
	for _, key := range []struct{ name, value string }{
		{"MFA_SECRET_KEY", c.MFASecretKey}, {"SMTP_ENCRYPTION_KEY", c.SMTPEncryptionKey}, {"ENCRYPTION_MASTER_KEY", c.EncryptionMasterKey},
		{"AUDIT_CHAIN_SIGNING_KEY", c.AuditChainSigningKey}, {"SECURESTOR_MASTER_KEY", os.Getenv("SECURESTOR_MASTER_KEY")},
	} {
		if isPublished(key.value) {
			w = append(w, key.name+" was published (GHSA-96pv-88cr-rmrp): what it protects can be read or forged by anyone who gets the data; "+leaked.Help)
		}
	}
	if isPublished(os.Getenv("ENCRYPTION_KEY")) {
		w = append(w, "ENCRYPTION_KEY was published (GHSA-96pv-88cr-rmrp). SecureStor does not use this setting any more: remove it, and replace the value wherever else you use it")
	}
	return w
}

// ValidateProduction rejects insecure defaults. A secret that was published by
// mistake is refused in every environment. The other checks apply outside
// development (development, dev, local, test), whatever the name is.
func (c *Config) ValidateProduction() error {
	if err := c.refusePublished(); err != nil {
		return err
	}
	if !c.IsProduction() {
		return nil
	}

	var errs []error
	switch key := strings.TrimSpace(c.SMTPEncryptionKey); {
	case key == "":
		errs = append(errs, errors.New("SMTP_ENCRYPTION_KEY must be set when ENVIRONMENT=production (it encrypts tenant SMTP passwords; generate with: openssl rand -base64 32)"))
	case key == placeholderSMTPKey || len(key) < 32:
		errs = append(errs, errors.New("SMTP_ENCRYPTION_KEY must be a random value of at least 32 characters"))
	}
	secret := strings.TrimSpace(c.JWTSecret)
	lower := strings.ToLower(secret)
	switch {
	case len(secret) < minProductionJWTSecretLen:
		errs = append(errs, fmt.Errorf("JWT_SECRET must be at least %d characters when ENVIRONMENT=production", minProductionJWTSecretLen))
	case containsAny(lower, knownPlaceholderSecrets):
		errs = append(errs, errors.New("JWT_SECRET is a sample placeholder value; generate a random secret"))
	}
	switch strings.ToLower(strings.TrimSpace(c.EncryptionMode)) {
	case "mock":
		errs = append(errs, errors.New("ENCRYPTION_MODE=mock is not allowed when ENVIRONMENT=production; use ENCRYPTION_MODE=local with LOCAL_KMS_KEY_FILE, or aws"))
	case "local":
		if strings.TrimSpace(c.LocalKMSKeyFile) == "" {
			errs = append(errs, errors.New("ENCRYPTION_MODE=local needs LOCAL_KMS_KEY_FILE (generate with: openssl rand -hex 32 > master.key; chmod 600 master.key)"))
		}
	}
	if err := c.validateAuditChainKey(); err != nil {
		errs = append(errs, err)
	}
	if err := validateProductionDatabaseURL("DATABASE_URL", c.DatabaseURL); err != nil {
		errs = append(errs, err)
	}
	if c.DatabaseReplicaURL != "" {
		if err := validateProductionDatabaseURL("DATABASE_REPLICA_URL", c.DatabaseReplicaURL); err != nil {
			errs = append(errs, err)
		}
	}
	if err := c.validateProductionRedis(); err != nil {
		errs = append(errs, err)
	}
	if name := strings.TrimSpace(c.Environment); len(errs) > 0 && !strings.EqualFold(name, "production") {
		errs = append(errs, fmt.Errorf("ENVIRONMENT=%s has the same rules as production; only development, dev, local and test do not", name))
	}
	return errors.Join(errs...)
}

func validateProductionDatabaseURL(name, rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || parsed.Hostname() == "" {
		return fmt.Errorf("%s must be a PostgreSQL URL with verified TLS when ENVIRONMENT=production", name)
	}

	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return fmt.Errorf("%s must have valid URL query parameters when ENVIRONMENT=production", name)
	}
	if query.Has("host") {
		return fmt.Errorf("%s must specify the database host in the URL authority, not the query string", name)
	}
	if query.Get("sslmode") != "verify-full" {
		return fmt.Errorf("%s must set sslmode=verify-full when ENVIRONMENT=production", name)
	}
	if !filepath.IsAbs(strings.TrimSpace(query.Get("sslrootcert"))) {
		return fmt.Errorf("%s must set an absolute sslrootcert path when ENVIRONMENT=production", name)
	}
	return nil
}

func (c *Config) validateProductionRedis() error {
	rawURL := strings.TrimSpace(c.RedisURL)
	if rawURL == "" {
		if strings.TrimSpace(c.RedisSentinelAddrs) != "" {
			return errors.New("REDIS_URL must be set with REDIS_SENTINEL_URL when ENVIRONMENT=production: the Redis password comes from it")
		}
		// An empty REDIS_URL disables the Redis cache.
		return nil
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "redis" && parsed.Scheme != "rediss") || parsed.Hostname() == "" {
		// url.Parse's error echoes the raw URL, which holds the password.
		return errors.New("REDIS_URL must be a redis:// or rediss:// URL with a host when ENVIRONMENT=production")
	}
	password, hasPassword := "", false
	if parsed.User != nil {
		password, hasPassword = parsed.User.Password()
	}
	if !hasPassword || password == "" {
		return errors.New("REDIS_URL must include a password when ENVIRONMENT=production (for example redis://:<password>@host:6379/0)")
	}
	return nil
}

func containsAny(s string, fragments []string) bool {
	for _, f := range fragments {
		if strings.Contains(s, f) {
			return true
		}
	}
	return false
}
