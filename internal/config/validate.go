package config

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

const minProductionJWTSecretLen = 32

// Placeholder fragments that ship in sample configuration and must never sign real tokens.
var knownPlaceholderSecrets = []string{"your-secret-key", "change-in-production", "changeme", "securestor123"}

// relaxedEnvironments may run with sample secrets and the mock KMS.
var relaxedEnvironments = map[string]bool{"development": true, "dev": true, "local": true, "test": true}

// placeholderSMTPKey is the old built-in SMTP_ENCRYPTION_KEY fallback.
const placeholderSMTPKey = "your-32-byte-encryption-key-change-this!"

// IsRelaxed reports whether the environment is a development one.
func (c *Config) IsRelaxed() bool {
	return relaxedEnvironments[strings.ToLower(strings.TrimSpace(c.Environment))]
}

// Warnings lists insecure settings that are allowed in this environment but
// should not reach users. The server logs them at start.
func (c *Config) Warnings() []string {
	var w []string
	if strings.EqualFold(strings.TrimSpace(c.EncryptionMode), "mock") {
		w = append(w, "ENCRYPTION_MODE=mock: keys are not protected and encrypted data does not survive a restart")
	}
	if strings.TrimSpace(c.SMTPEncryptionKey) == "" {
		w = append(w, "SMTP_ENCRYPTION_KEY is not set: tenant SMTP passwords use a built-in key")
	}
	if !c.IsRelaxed() {
		switch anchor := strings.TrimSpace(c.AuditChainAnchorFile); {
		case strings.EqualFold(anchor, "off"):
			w = append(w, "AUDIT_CHAIN_ANCHOR_FILE=off: deleting the newest audit entries together with their checkpoints is not detectable")
		case anchor != "" && pathWithin(c.StoragePath, anchor):
			w = append(w, "AUDIT_CHAIN_ANCHOR_FILE is on the storage volume: whoever can rewrite the data can rewrite the audit anchor too; put it on separate, ideally write-once storage")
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

// ValidateProduction rejects insecure defaults. Outside development
// (development, dev, local, test) a sample JWT secret is always refused;
// ENVIRONMENT=production adds the full set of checks.
func (c *Config) ValidateProduction() error {
	if !strings.EqualFold(strings.TrimSpace(c.Environment), "production") {
		if c.IsRelaxed() {
			return nil
		}
		if containsAny(strings.ToLower(strings.TrimSpace(c.JWTSecret)), knownPlaceholderSecrets) {
			return fmt.Errorf("JWT_SECRET is a sample placeholder value; generate a random secret (allowed only with ENVIRONMENT=development)")
		}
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

func containsAny(s string, fragments []string) bool {
	for _, f := range fragments {
		if strings.Contains(s, f) {
			return true
		}
	}
	return false
}
