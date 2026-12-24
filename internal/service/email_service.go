package service

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/publicurl"
	"gopkg.in/gomail.v2"
)

// EmailService handles sending emails
type EmailService struct {
	dialer      *gomail.Dialer
	from        string
	fromName    string
	baseURL     string
	db          *sql.DB // Database connection for tenant SMTP lookup
	smtpService *SMTPConfigurationService
}

// EmailConfig contains SMTP configuration
type EmailConfig struct {
	SMTPHost     string
	SMTPPort     int
	SMTPUsername string
	SMTPPassword string
	FromEmail    string
	FromName     string
	BaseURL      string
	TLSEnabled   bool
}

// ErrEmailNotConfigured is returned when no SMTP server is set up (neither
// SMTP_HOST nor an enabled tenant SMTP configuration). Nothing is sent and,
// unlike before, nothing is printed: message bodies hold sign-in links.
var ErrEmailNotConfigured = errors.New("email is not configured: set SMTP_HOST (or a tenant SMTP server under Settings > Email)")

// productName is the name used in emails (EMAIL_PRODUCT_NAME).
func productName() string {
	return getEnvWithDefault("EMAIL_PRODUCT_NAME", "SecureStor")
}

// Configured reports whether a global SMTP server is set.
func (s *EmailService) Configured() bool {
	return s != nil && s.dialer != nil && strings.TrimSpace(s.dialer.Host) != ""
}

// BaseURL returns the public URL used in email links.
func (s *EmailService) BaseURL() string { return s.baseURL }

// NewEmailService creates a new email service
func NewEmailService(config EmailConfig) *EmailService {
	dialer := gomail.NewDialer(config.SMTPHost, config.SMTPPort, config.SMTPUsername, config.SMTPPassword)

	if !config.TLSEnabled {
		dialer.TLSConfig = nil
	}

	return &EmailService{
		dialer:   dialer,
		from:     config.FromEmail,
		fromName: config.FromName,
		baseURL:  config.BaseURL,
		db:       nil, // Set later via SetDatabase()
	}
}

// SetDatabase sets the database connection and initializes SMTP service
func (s *EmailService) SetDatabase(db *sql.DB, encryptionKey string) {
	s.db = db
	s.smtpService = NewSMTPConfigurationService(db, encryptionKey, s)
}

// GetSMTPService returns the SMTP configuration service (for handlers)
func (s *EmailService) GetSMTPService() *SMTPConfigurationService {
	return s.smtpService
}

// LoadEmailConfigFromEnv loads email configuration from environment variables
func LoadEmailConfigFromEnv() EmailConfig {
	port, _ := strconv.Atoi(getEnvWithDefault("SMTP_PORT", "587"))
	tlsEnabled, _ := strconv.ParseBool(getEnvWithDefault("SMTP_TLS", "true"))

	return EmailConfig{
		SMTPHost:     getEnvWithDefault("SMTP_HOST", ""),
		SMTPPort:     port,
		SMTPUsername: getEnvWithDefault("SMTP_USERNAME", ""),
		SMTPPassword: getEnvWithDefault("SMTP_PASSWORD", ""),
		FromEmail:    getEnvWithDefault("FROM_EMAIL", "noreply@securestor.local"),
		FromName:     getEnvWithDefault("FROM_NAME", "SecureStor"),
		// Links in emails: BASE_URL, else the public origin (PUBLIC_URL)
		BaseURL:    publicurl.Normalize(getEnvWithDefault("BASE_URL", getEnvWithDefault("PUBLIC_URL", "http://localhost:3000"))),
		TLSEnabled: tlsEnabled,
	}
}

// SendUserInvitation sends an invitation email to a new user
func (s *EmailService) SendUserInvitation(email, firstName, lastName, inviteToken string) error {
	return s.SendUserInvitationWithTenant(uuid.Nil, email, firstName, lastName, inviteToken)
}

// SendUserInvitationWithTenant sends an invitation email using tenant-specific or global SMTP
func (s *EmailService) SendUserInvitationWithTenant(tenantID uuid.UUID, email, firstName, lastName, inviteToken string) error {
	subject := fmt.Sprintf("You're invited to %s", productName())

	// Create invitation data
	data := struct {
		FirstName   string
		LastName    string
		Email       string
		InviteURL   string
		CompanyName string
		BaseURL     string
	}{
		FirstName:   firstName,
		LastName:    lastName,
		Email:       email,
		InviteURL:   fmt.Sprintf("%s/invite/accept?token=%s", s.baseURL, inviteToken),
		CompanyName: productName(),
		BaseURL:     s.baseURL,
	}

	// Generate email content
	htmlContent, err := s.generateInvitationHTML(data)
	if err != nil {
		return fmt.Errorf("failed to generate email content: %w", err)
	}

	textContent := s.generateInvitationText(data)

	return s.sendEmailWithTenant(tenantID, email, subject, htmlContent, textContent)
}

// SendPasswordReset sends a password reset email
func (s *EmailService) SendPasswordReset(email, firstName, resetToken string) error {
	return s.SendPasswordResetWithTenant(uuid.Nil, email, firstName, resetToken)
}

// SendPasswordResetWithTenant sends a password reset email through the
// tenant's SMTP server when it has one.
func (s *EmailService) SendPasswordResetWithTenant(tenantID uuid.UUID, email, firstName, resetToken string) error {
	subject := fmt.Sprintf("Reset your %s password", productName())

	data := struct {
		FirstName   string
		Email       string
		ResetURL    string
		CompanyName string
		BaseURL     string
	}{
		FirstName:   firstName,
		Email:       email,
		ResetURL:    fmt.Sprintf("%s/reset-password?token=%s", s.baseURL, resetToken),
		CompanyName: productName(),
		BaseURL:     s.baseURL,
	}

	htmlContent, err := s.generatePasswordResetHTML(data)
	if err != nil {
		return fmt.Errorf("failed to generate email content: %w", err)
	}

	textContent := s.generatePasswordResetText(data)

	return s.sendEmailWithTenant(tenantID, email, subject, htmlContent, textContent)
}

// sendEmail sends an email using the configured SMTP settings
func (s *EmailService) sendEmail(to, subject, htmlContent, textContent string) error {
	return s.sendEmailWithTenant(uuid.Nil, to, subject, htmlContent, textContent)
}

// sendEmailWithTenant sends an email using tenant-specific SMTP or global fallback
func (s *EmailService) sendEmailWithTenant(tenantID uuid.UUID, to, subject, htmlContent, textContent string) error {
	var dialer *gomail.Dialer
	var fromEmail, fromName string

	// Try to get tenant-specific SMTP configuration
	if s.smtpService != nil && tenantID != uuid.Nil {
		ctx := context.Background()

		tenantConfig, err := s.smtpService.GetConfiguration(ctx, tenantID)
		if err == nil && tenantConfig != nil && tenantConfig.IsEnabled {
			// Use tenant-specific SMTP
			dialer, err = TenantSMTPDialer(ctx, tenantConfig)
			if err != nil {
				return fmt.Errorf("tenant SMTP: %w", err)
			}
			fromEmail = tenantConfig.FromEmail
			fromName = tenantConfig.FromName

			// Increment tenant email counter
			_ = s.smtpService.IncrementEmailCount(ctx, tenantID)
		} else {
			// Fallback to global SMTP
			dialer = s.dialer
			fromEmail = s.from
			fromName = s.fromName
		}
	} else {
		// Use global SMTP
		dialer = s.dialer
		fromEmail = s.from
		fromName = s.fromName
	}

	m := gomail.NewMessage()
	m.SetHeader("From", m.FormatAddress(fromEmail, fromName))
	m.SetHeader("To", to)
	m.SetHeader("Subject", subject)
	m.SetBody("text/plain", textContent)
	m.AddAlternative("text/html", htmlContent)

	if dialer == nil || strings.TrimSpace(dialer.Host) == "" {
		// Never print the message: it may carry an invite or reset link.
		// For local testing, point SMTP_HOST at a catcher such as Mailpit.
		slog.Warn("email not sent, no smtp server configured", "tenant_id", tenantID, "subject", subject)
		return ErrEmailNotConfigured
	}
	if err := dialer.DialAndSend(m); err != nil {
		return fmt.Errorf("SMTP delivery to %s failed: %w", maskAddress(to), err)
	}
	return nil
}

// SendMessage sends a message through the tenant's SMTP server (or the global
// one when the tenant has none, or tenantID is uuid.Nil).
func (s *EmailService) SendMessage(tenantID uuid.UUID, to, subject, htmlContent, textContent string) error {
	return s.sendEmailWithTenant(tenantID, to, subject, htmlContent, textContent)
}

// maskAddress shortens an address for logs: a***@example.com.
func maskAddress(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return "***"
	}
	return addr[:1] + "***" + addr[at:]
}

// generateInvitationHTML generates HTML content for invitation emails
func (s *EmailService) generateInvitationHTML(data interface{}) (string, error) {
	tmpl := `
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>You're invited to {{.CompanyName}}</title>
    <style>
        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
        .header { background: #2563eb; color: white; padding: 20px; text-align: center; }
        .content { padding: 30px 20px; background: #f9fafb; }
        .button { display: inline-block; padding: 12px 24px; background: #2563eb; color: white; text-decoration: none; border-radius: 6px; margin: 20px 0; }
        .footer { padding: 20px; text-align: center; color: #6b7280; font-size: 14px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Welcome to {{.CompanyName}}</h1>
        </div>
        <div class="content">
            <h2>Hello {{.FirstName}}!</h2>
            <p>You've been invited to join <strong>{{.CompanyName}}</strong>, a secure artifact storage and management platform.</p>
            <p>Click the button below to accept your invitation and set up your account:</p>
            <p style="text-align: center;">
                <a href="{{.InviteURL}}" class="button">Accept Invitation</a>
            </p>
            <p>Or copy and paste this link into your browser:</p>
            <p style="word-break: break-all; color: #2563eb;">{{.InviteURL}}</p>
            <p><strong>Note:</strong> This invitation will expire in 7 days for security reasons.</p>
        </div>
        <div class="footer">
            <p>If you didn't expect this invitation, you can safely ignore this email.</p>
            <p>© {{.CompanyName}} - Secure Artifact Storage</p>
        </div>
    </div>
</body>
</html>`

	t, err := template.New("invitation").Parse(tmpl)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	err = t.Execute(&buf, data)
	if err != nil {
		return "", err
	}

	return buf.String(), nil
}

// generateInvitationText generates plain text content for invitation emails
func (s *EmailService) generateInvitationText(data interface{}) string {
	d := data.(struct {
		FirstName   string
		LastName    string
		Email       string
		InviteURL   string
		CompanyName string
		BaseURL     string
	})

	return fmt.Sprintf(`Welcome to %s!

Hello %s,

You've been invited to join %s, a secure artifact storage and management platform.

To accept your invitation and set up your account, please visit:
%s

This invitation will expire in 7 days for security reasons.

If you didn't expect this invitation, you can safely ignore this email.

Best regards,
The %s Team`, d.CompanyName, d.FirstName, d.CompanyName, d.InviteURL, d.CompanyName)
}

// generatePasswordResetHTML generates HTML content for password reset emails
func (s *EmailService) generatePasswordResetHTML(data interface{}) (string, error) {
	tmpl := `
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Reset your password</title>
    <style>
        body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
        .header { background: #dc2626; color: white; padding: 20px; text-align: center; }
        .content { padding: 30px 20px; background: #f9fafb; }
        .button { display: inline-block; padding: 12px 24px; background: #dc2626; color: white; text-decoration: none; border-radius: 6px; margin: 20px 0; }
        .footer { padding: 20px; text-align: center; color: #6b7280; font-size: 14px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Password Reset</h1>
        </div>
        <div class="content">
            <h2>Hello {{.FirstName}}!</h2>
            <p>We received a request to reset your password for your {{.CompanyName}} account.</p>
            <p>Click the button below to reset your password:</p>
            <p style="text-align: center;">
                <a href="{{.ResetURL}}" class="button">Reset Password</a>
            </p>
            <p>Or copy and paste this link into your browser:</p>
            <p style="word-break: break-all; color: #dc2626;">{{.ResetURL}}</p>
            <p><strong>Note:</strong> This link will expire in 1 hour for security reasons.</p>
        </div>
        <div class="footer">
            <p>If you didn't request this password reset, you can safely ignore this email.</p>
            <p>© {{.CompanyName}} - Secure Artifact Storage</p>
        </div>
    </div>
</body>
</html>`

	t, err := template.New("reset").Parse(tmpl)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	err = t.Execute(&buf, data)
	if err != nil {
		return "", err
	}

	return buf.String(), nil
}

// generatePasswordResetText generates plain text content for password reset emails
func (s *EmailService) generatePasswordResetText(data interface{}) string {
	d := data.(struct {
		FirstName   string
		Email       string
		ResetURL    string
		CompanyName string
		BaseURL     string
	})

	return fmt.Sprintf(`Password Reset Request

Hello %s,

We received a request to reset your password for your %s account.

To reset your password, please visit:
%s

This link will expire in 1 hour for security reasons.

If you didn't request this password reset, you can safely ignore this email.

Best regards,
The %s Team`, d.FirstName, d.CompanyName, d.ResetURL, d.CompanyName)
}

// getEnvWithDefault gets environment variable with a default value
func getEnvWithDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}
