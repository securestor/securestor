package bootstrap

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/service"
)

// Config describes the identity created on first start. Every field has a safe
// default except the optional platform operator, which is opt-in.
type Config struct {
	TenantName string
	TenantSlug string

	AdminUsername  string
	AdminEmail     string
	AdminFirstName string
	AdminLastName  string
	// AdminPassword is optional; when empty a random password is generated, printed
	// once and the user is flagged to change it.
	AdminPassword string

	// SuperAdminUsername enables creation of a platform operator (break-glass) account.
	// It is separate from the tenant admin so platform access is never implicit.
	SuperAdminUsername string
	SuperAdminEmail    string
	SuperAdminPassword string

	// Production is set by every ENVIRONMENT that is not a development one. The first admin is then only
	// created from an explicitly configured identity, never from the built-in defaults.
	Production bool

	adminUsernameSet bool
	adminEmailSet    bool
}

const (
	defaultAdminUsername = "admin"
	defaultAdminEmail    = "admin@securestor.io"
)

var (
	slugRe     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)
	usernameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{3,64}$`)
	emailRe    = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

	// Well-known passwords that must never be accepted for a privileged account.
	deniedPasswords = map[string]bool{
		"admin123": true, "Admin123": true, "Admin123!": true, "Password1!": true,
		"changeme": true, "ChangeMe123!": true, "securestor123": true,
	}
)

// ConfigFromEnv reads the bootstrap settings. Secrets can be supplied directly
// (BOOTSTRAP_ADMIN_PASSWORD) or, preferably, as a file path (BOOTSTRAP_ADMIN_PASSWORD_FILE)
// for Docker/Kubernetes secrets.
func ConfigFromEnv() (Config, error) {
	return configFrom(os.Getenv, os.ReadFile)
}

func configFrom(getenv func(string) string, readFile func(string) ([]byte, error)) (Config, error) {
	def := func(key, fallback string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return fallback
	}

	secret := func(key string) (string, error) {
		if path := strings.TrimSpace(getenv(key + "_FILE")); path != "" {
			b, err := readFile(path)
			if err != nil {
				return "", fmt.Errorf("%s_FILE: %w", key, err)
			}
			v := strings.TrimRight(string(b), "\r\n")
			if v == "" {
				return "", fmt.Errorf("%s_FILE %s is empty", key, path)
			}
			return v, nil
		}
		return getenv(key), nil
	}

	cfg := Config{
		TenantName:         def("BOOTSTRAP_TENANT_NAME", "Admin Organization"),
		TenantSlug:         def("BOOTSTRAP_TENANT_SLUG", "admin"),
		AdminUsername:      def("BOOTSTRAP_ADMIN_USERNAME", defaultAdminUsername),
		AdminEmail:         def("BOOTSTRAP_ADMIN_EMAIL", defaultAdminEmail),
		AdminFirstName:     def("BOOTSTRAP_ADMIN_FIRST_NAME", "Admin"),
		AdminLastName:      def("BOOTSTRAP_ADMIN_LAST_NAME", "User"),
		SuperAdminUsername: def("BOOTSTRAP_SUPER_ADMIN_USERNAME", ""),
		SuperAdminEmail:    def("BOOTSTRAP_SUPER_ADMIN_EMAIL", ""),

		Production:       config.IsProduction(getenv("ENVIRONMENT")),
		adminUsernameSet: strings.TrimSpace(getenv("BOOTSTRAP_ADMIN_USERNAME")) != "",
		adminEmailSet:    strings.TrimSpace(getenv("BOOTSTRAP_ADMIN_EMAIL")) != "",
	}

	var err error
	if cfg.AdminPassword, err = secret("BOOTSTRAP_ADMIN_PASSWORD"); err != nil {
		return cfg, err
	}
	if cfg.SuperAdminPassword, err = secret("BOOTSTRAP_SUPER_ADMIN_PASSWORD"); err != nil {
		return cfg, err
	}
	return cfg, cfg.Validate()
}

// Validate rejects configuration that would create an insecure or unusable account.
func (c Config) Validate() error {
	var errs []error
	if !slugRe.MatchString(c.TenantSlug) {
		errs = append(errs, fmt.Errorf("BOOTSTRAP_TENANT_SLUG %q must be lowercase letters, digits and dashes", c.TenantSlug))
	}
	if strings.TrimSpace(c.TenantName) == "" {
		errs = append(errs, errors.New("BOOTSTRAP_TENANT_NAME must not be empty"))
	}
	if !usernameRe.MatchString(c.AdminUsername) {
		errs = append(errs, fmt.Errorf("BOOTSTRAP_ADMIN_USERNAME %q must be 3-64 characters (letters, digits, . _ @ -)", c.AdminUsername))
	}
	if !emailRe.MatchString(c.AdminEmail) {
		errs = append(errs, fmt.Errorf("BOOTSTRAP_ADMIN_EMAIL %q is not a valid email address", c.AdminEmail))
	}
	if c.AdminPassword != "" {
		if err := checkPassword(c.AdminPassword); err != nil {
			errs = append(errs, fmt.Errorf("BOOTSTRAP_ADMIN_PASSWORD: %w", err))
		}
	}

	if c.SuperAdminUsername != "" {
		if !usernameRe.MatchString(c.SuperAdminUsername) {
			errs = append(errs, fmt.Errorf("BOOTSTRAP_SUPER_ADMIN_USERNAME %q must be 3-64 characters (letters, digits, . _ @ -)", c.SuperAdminUsername))
		}
		if !emailRe.MatchString(c.SuperAdminEmail) {
			errs = append(errs, errors.New("BOOTSTRAP_SUPER_ADMIN_EMAIL is required and must be valid when BOOTSTRAP_SUPER_ADMIN_USERNAME is set"))
		}
		if c.SuperAdminPassword != "" {
			if err := checkPassword(c.SuperAdminPassword); err != nil {
				errs = append(errs, fmt.Errorf("BOOTSTRAP_SUPER_ADMIN_PASSWORD: %w", err))
			}
		}
		if strings.EqualFold(c.SuperAdminUsername, c.AdminUsername) {
			errs = append(errs, errors.New("the platform operator must be a different user than the tenant admin"))
		}
	}
	return errors.Join(errs...)
}

// requireExplicitAdminIdentity refuses to create the first admin in production
// from defaults, which would leave the customer with a vendor-owned account.
// It is checked only on first run so upgrades of existing installs are unaffected.
func (c Config) requireExplicitAdminIdentity() error {
	if !c.Production {
		return nil
	}
	var errs []error
	if !c.adminUsernameSet {
		errs = append(errs, errors.New("BOOTSTRAP_ADMIN_USERNAME must be set explicitly when ENVIRONMENT=production"))
	}
	if !c.adminEmailSet {
		errs = append(errs, errors.New("BOOTSTRAP_ADMIN_EMAIL must be set explicitly when ENVIRONMENT=production"))
	} else if strings.EqualFold(c.AdminEmail, defaultAdminEmail) {
		errs = append(errs, fmt.Errorf("BOOTSTRAP_ADMIN_EMAIL must be the customer's own address, not the default %s", defaultAdminEmail))
	}
	return errors.Join(errs...)
}

func checkPassword(p string) error {
	if deniedPasswords[p] {
		return errors.New("this is a well-known password and is not allowed")
	}
	return service.NewPasswordService().ValidatePassword(p)
}
