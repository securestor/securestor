package service

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/securestor/securestor/internal/netguard"

	"github.com/google/uuid"
	"gopkg.in/gomail.v2"
)

// SMTPConfigurationService handles tenant-specific SMTP configuration
type SMTPConfigurationService struct {
	db             *sql.DB
	encryptionKey  []byte // 32-byte AES-256 key
	globalEmailSvc *EmailService
}

// NewSMTPConfigurationService creates a new SMTP configuration service
func NewSMTPConfigurationService(db *sql.DB, encryptionKey string, globalEmailSvc *EmailService) *SMTPConfigurationService {
	// Ensure 32-byte key for AES-256
	key := make([]byte, 32)
	copy(key, []byte(encryptionKey))

	return &SMTPConfigurationService{
		db:             db,
		encryptionKey:  key,
		globalEmailSvc: globalEmailSvc,
	}
}

// SMTPConfiguration represents tenant SMTP settings
type SMTPConfiguration struct {
	ConfigID        uuid.UUID              `json:"config_id"`
	TenantID        uuid.UUID              `json:"tenant_id"`
	SMTPHost        string                 `json:"smtp_host"`
	SMTPPort        int                    `json:"smtp_port"`
	SMTPUsername    string                 `json:"smtp_username"`
	SMTPPassword    string                 `json:"smtp_password,omitempty"` // Excluded from JSON by default
	SMTPEncryption  string                 `json:"smtp_encryption"`         // tls, ssl, none
	FromEmail       string                 `json:"from_email"`
	FromName        string                 `json:"from_name"`
	ReplyToEmail    *string                `json:"reply_to_email,omitempty"`
	ProviderType    *string                `json:"provider_type,omitempty"` // gmail, aws_ses, sendgrid, microsoft365, custom
	ProviderConfig  map[string]interface{} `json:"provider_config,omitempty"`
	IsEnabled       bool                   `json:"is_enabled"`
	IsVerified      bool                   `json:"is_verified"`
	LastTestAt      *time.Time             `json:"last_test_at,omitempty"`
	LastTestStatus  *string                `json:"last_test_status,omitempty"`
	LastTestError   *string                `json:"last_test_error,omitempty"`
	EmailsSent      int                    `json:"emails_sent"`
	LastEmailSentAt *time.Time             `json:"last_email_sent_at,omitempty"`
	CreatedAt       time.Time              `json:"created_at"`
	CreatedBy       *uuid.UUID             `json:"created_by,omitempty"`
	UpdatedAt       time.Time              `json:"updated_at"`
	UpdatedBy       *uuid.UUID             `json:"updated_by,omitempty"`
}

// SMTPTestResult represents the result of SMTP connection test
type SMTPTestResult struct {
	Success        bool   `json:"success"`
	ResponseTimeMs int    `json:"response_time_ms"`
	SMTPResponse   string `json:"smtp_response,omitempty"`
	ErrorMessage   string `json:"error_message,omitempty"`
	ErrorCode      string `json:"error_code,omitempty"`
}

// SMTPStatistics represents SMTP usage statistics
type SMTPStatistics struct {
	TotalEmailsSent int64      `json:"total_emails_sent"`
	LastEmailSent   *time.Time `json:"last_email_sent,omitempty"`
	TotalTests      int        `json:"total_tests"`
	SuccessfulTests int        `json:"successful_tests"`
	FailedTests     int        `json:"failed_tests"`
	LastTestAt      *time.Time `json:"last_test_at,omitempty"`
	IsConfigured    bool       `json:"is_configured"`
	IsVerified      bool       `json:"is_verified"`
}

// ProviderPreset represents preset configuration for common email providers
type ProviderPreset struct {
	Name           string `json:"name"`
	ProviderType   string `json:"provider_type"`
	SMTPHost       string `json:"smtp_host"`
	SMTPPort       int    `json:"smtp_port"`
	SMTPEncryption string `json:"smtp_encryption"`
	Description    string `json:"description"`
	SetupURL       string `json:"setup_url,omitempty"`
}

// GetProviderPresets returns common email provider configurations
func GetProviderPresets() []ProviderPreset {
	return []ProviderPreset{
		{
			Name:           "Gmail",
			ProviderType:   "gmail",
			SMTPHost:       "smtp.gmail.com",
			SMTPPort:       587,
			SMTPEncryption: "tls",
			Description:    "Google Gmail SMTP Server (requires App Password)",
			SetupURL:       "https://support.google.com/accounts/answer/185833",
		},
		{
			Name:           "AWS SES",
			ProviderType:   "aws_ses",
			SMTPHost:       "email-smtp.us-east-1.amazonaws.com",
			SMTPPort:       587,
			SMTPEncryption: "tls",
			Description:    "Amazon Simple Email Service (adjust region as needed)",
			SetupURL:       "https://docs.aws.amazon.com/ses/latest/dg/smtp-credentials.html",
		},
		{
			Name:           "SendGrid",
			ProviderType:   "sendgrid",
			SMTPHost:       "smtp.sendgrid.net",
			SMTPPort:       587,
			SMTPEncryption: "tls",
			Description:    "SendGrid SMTP Relay (username: apikey)",
			SetupURL:       "https://docs.sendgrid.com/for-developers/sending-email/integrating-with-the-smtp-api",
		},
		{
			Name:           "Microsoft 365",
			ProviderType:   "microsoft365",
			SMTPHost:       "smtp.office365.com",
			SMTPPort:       587,
			SMTPEncryption: "tls",
			Description:    "Microsoft 365 / Outlook.com SMTP",
			SetupURL:       "https://support.microsoft.com/en-us/office/pop-imap-and-smtp-settings-8361e398-8af4-4e97-b147-6c6c4ac95353",
		},
		{
			Name:           "SMTP2GO",
			ProviderType:   "smtp2go",
			SMTPHost:       "mail.smtp2go.com",
			SMTPPort:       587,
			SMTPEncryption: "tls",
			Description:    "SMTP2GO Email Service",
			SetupURL:       "https://www.smtp2go.com/setup/",
		},
		{
			Name:           "Mailgun",
			ProviderType:   "mailgun",
			SMTPHost:       "smtp.mailgun.org",
			SMTPPort:       587,
			SMTPEncryption: "tls",
			Description:    "Mailgun Email API",
			SetupURL:       "https://documentation.mailgun.com/en/latest/user_manual.html#smtp",
		},
	}
}

// ===============================================================
// ENCRYPTION / DECRYPTION
// ===============================================================

// encryptPassword encrypts SMTP password using AES-256-GCM
func (s *SMTPConfigurationService) encryptPassword(password string) (string, error) {
	if password == "" {
		return "", nil
	}

	block, err := aes.NewCipher(s.encryptionKey)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(password), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// decryptPassword decrypts SMTP password
func (s *SMTPConfigurationService) decryptPassword(encrypted string) (string, error) {
	if encrypted == "" {
		return "", nil
	}

	ciphertext, err := base64.StdEncoding.DecodeString(encrypted)
	if err != nil {
		return "", fmt.Errorf("failed to decode base64: %w", err)
	}

	block, err := aes.NewCipher(s.encryptionKey)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("failed to create GCM: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return "", errors.New("ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt: %w", err)
	}

	return string(plaintext), nil
}

// ===============================================================
// CRUD OPERATIONS
// ===============================================================

// CreateConfiguration creates or updates SMTP configuration for a tenant
func (s *SMTPConfigurationService) CreateConfiguration(ctx context.Context, config *SMTPConfiguration) error {
	// Encrypt password
	encryptedPassword, err := s.encryptPassword(config.SMTPPassword)
	if err != nil {
		return fmt.Errorf("failed to encrypt password: %w", err)
	}

	// Marshal provider config to JSONB
	providerConfigJSON, err := json.Marshal(config.ProviderConfig)
	if err != nil {
		return fmt.Errorf("failed to marshal provider config: %w", err)
	}

	query := `
		INSERT INTO tenant_smtp_configurations (
			tenant_id, smtp_host, smtp_port, smtp_username, smtp_password_enc,
			smtp_encryption, from_email, from_name, reply_to_email,
			provider_type, provider_config, is_enabled, created_by, updated_by
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (tenant_id) DO UPDATE SET
			smtp_host = EXCLUDED.smtp_host,
			smtp_port = EXCLUDED.smtp_port,
			smtp_username = EXCLUDED.smtp_username,
			-- never shown, so an empty one means unchanged; it stays with its server and account
			smtp_password_enc = CASE WHEN EXCLUDED.smtp_password_enc = ''
				AND EXCLUDED.smtp_host = tenant_smtp_configurations.smtp_host
				AND EXCLUDED.smtp_username IS NOT DISTINCT FROM tenant_smtp_configurations.smtp_username
				THEN tenant_smtp_configurations.smtp_password_enc ELSE EXCLUDED.smtp_password_enc END,
			smtp_encryption = EXCLUDED.smtp_encryption,
			from_email = EXCLUDED.from_email,
			from_name = EXCLUDED.from_name,
			reply_to_email = EXCLUDED.reply_to_email,
			provider_type = EXCLUDED.provider_type,
			provider_config = EXCLUDED.provider_config,
			is_enabled = EXCLUDED.is_enabled,
			updated_by = EXCLUDED.updated_by,
			is_verified = false
		RETURNING config_id, created_at, updated_at
	`

	err = s.db.QueryRowContext(
		ctx, query,
		config.TenantID, config.SMTPHost, config.SMTPPort, config.SMTPUsername, encryptedPassword,
		config.SMTPEncryption, config.FromEmail, config.FromName, config.ReplyToEmail,
		config.ProviderType, providerConfigJSON, config.IsEnabled, config.CreatedBy, config.UpdatedBy,
	).Scan(&config.ConfigID, &config.CreatedAt, &config.UpdatedAt)

	if err != nil {
		return fmt.Errorf("failed to create SMTP configuration: %w", err)
	}

	slog.InfoContext(ctx, "smtp configuration saved", "tenant_id", config.TenantID, "config_id", config.ConfigID)
	return nil
}

// GetConfiguration retrieves SMTP configuration for a tenant
func (s *SMTPConfigurationService) GetConfiguration(ctx context.Context, tenantID uuid.UUID) (*SMTPConfiguration, error) {
	query := `
		SELECT 
			config_id, tenant_id, smtp_host, smtp_port, smtp_username, smtp_password_enc,
			smtp_encryption, from_email, from_name, reply_to_email,
			provider_type, provider_config, is_enabled, is_verified,
			last_test_at, last_test_status, last_test_error,
			emails_sent, last_email_sent_at,
			created_at, created_by, updated_at, updated_by
		FROM tenant_smtp_configurations
		WHERE tenant_id = $1
	`

	var config SMTPConfiguration
	var encryptedPassword string
	var providerConfigJSON []byte

	err := s.db.QueryRowContext(ctx, query, tenantID).Scan(
		&config.ConfigID, &config.TenantID, &config.SMTPHost, &config.SMTPPort,
		&config.SMTPUsername, &encryptedPassword, &config.SMTPEncryption,
		&config.FromEmail, &config.FromName, &config.ReplyToEmail,
		&config.ProviderType, &providerConfigJSON, &config.IsEnabled, &config.IsVerified,
		&config.LastTestAt, &config.LastTestStatus, &config.LastTestError,
		&config.EmailsSent, &config.LastEmailSentAt,
		&config.CreatedAt, &config.CreatedBy, &config.UpdatedAt, &config.UpdatedBy,
	)

	if err == sql.ErrNoRows {
		return nil, nil // No configuration found (will use global fallback)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get SMTP configuration: %w", err)
	}

	// Decrypt password
	config.SMTPPassword, err = s.decryptPassword(encryptedPassword)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt password: %w", err)
	}

	// Unmarshal provider config
	if len(providerConfigJSON) > 0 {
		if err := json.Unmarshal(providerConfigJSON, &config.ProviderConfig); err != nil {
			return nil, fmt.Errorf("failed to unmarshal provider config: %w", err)
		}
	}

	return &config, nil
}

// DeleteConfiguration deletes SMTP configuration for a tenant
func (s *SMTPConfigurationService) DeleteConfiguration(ctx context.Context, tenantID uuid.UUID) error {
	query := `DELETE FROM tenant_smtp_configurations WHERE tenant_id = $1`

	result, err := s.db.ExecContext(ctx, query, tenantID)
	if err != nil {
		return fmt.Errorf("failed to delete SMTP configuration: %w", err)
	}

	rows, _ := result.RowsAffected()
	if rows == 0 {
		return sql.ErrNoRows
	}

	slog.InfoContext(ctx, "smtp configuration deleted", "tenant_id", tenantID)
	return nil
}

// ===============================================================
// TESTING AND VALIDATION
// ===============================================================

// TestConnection tests SMTP connection without sending email
func (s *SMTPConfigurationService) TestConnection(ctx context.Context, config *SMTPConfiguration, testedBy *uuid.UUID) (*SMTPTestResult, error) {
	startTime := time.Now()
	result := &SMTPTestResult{}

	// Tenant-supplied host: only public mail servers on mail ports
	dialer, err := TenantSMTPDialer(ctx, config)
	if err != nil {
		result.Success = false
		result.ErrorMessage = err.Error()
		result.ErrorCode = "DESTINATION_NOT_ALLOWED"
		result.ResponseTimeMs = int(time.Since(startTime).Milliseconds())
		return result, nil
	}

	// Test connection
	smtpClient, err := dialer.Dial()
	if err != nil {
		result.Success = false
		result.ErrorMessage = err.Error()
		result.ErrorCode = "CONNECTION_FAILED"
	} else {
		result.Success = true
		result.SMTPResponse = "Connection established successfully"
		smtpClient.Close()
	}

	result.ResponseTimeMs = int(time.Since(startTime).Milliseconds())

	// Log test result
	s.logTestResult(ctx, config.ConfigID, config.TenantID, "connection", nil, result, testedBy)

	// Update configuration with test result
	if result.Success {
		s.updateTestStatus(ctx, config.ConfigID, "success", "", true)
	} else {
		s.updateTestStatus(ctx, config.ConfigID, "failed", result.ErrorMessage, false)
	}

	return result, nil
}

// SendTestEmail sends a test email using the SMTP configuration
func (s *SMTPConfigurationService) SendTestEmail(ctx context.Context, config *SMTPConfiguration, toEmail string, testedBy *uuid.UUID) (*SMTPTestResult, error) {
	startTime := time.Now()
	result := &SMTPTestResult{}

	// Create email message
	m := gomail.NewMessage()
	m.SetHeader("From", m.FormatAddress(config.FromEmail, config.FromName))
	m.SetHeader("To", toEmail)
	m.SetHeader("Subject", "SMTP Configuration Test - SecurStor")
	m.SetBody("text/html", fmt.Sprintf(`
		<h2>SMTP Configuration Test</h2>
		<p>This is a test email from SecurStor to verify your SMTP configuration.</p>
		<hr>
		<p><strong>Configuration Details:</strong></p>
		<ul>
			<li>SMTP Host: %s</li>
			<li>SMTP Port: %d</li>
			<li>Encryption: %s</li>
			<li>Provider: %s</li>
		</ul>
		<p>If you received this email, your SMTP configuration is working correctly!</p>
		<p><em>Sent at: %s</em></p>
	`, config.SMTPHost, config.SMTPPort, config.SMTPEncryption,
		func() string {
			if config.ProviderType != nil {
				return *config.ProviderType
			}
			return "custom"
		}(), time.Now().Format(time.RFC1123)))

	// Create dialer (tenant-supplied host: see TenantSMTPDialer)
	dialer, err := TenantSMTPDialer(ctx, config)
	if err == nil {
		err = dialer.DialAndSend(m)
	}
	if err != nil {
		result.Success = false
		result.ErrorMessage = err.Error()
		result.ErrorCode = "SEND_FAILED"
	} else {
		result.Success = true
		result.SMTPResponse = "Test email sent successfully"
	}

	result.ResponseTimeMs = int(time.Since(startTime).Milliseconds())

	// Log test result
	s.logTestResult(ctx, config.ConfigID, config.TenantID, "send_test_email", &toEmail, result, testedBy)

	// Update configuration with test result
	if result.Success {
		s.updateTestStatus(ctx, config.ConfigID, "success", "", true)
	} else {
		s.updateTestStatus(ctx, config.ConfigID, "failed", result.ErrorMessage, false)
	}

	return result, nil
}

// ===============================================================
// STATISTICS
// ===============================================================

// GetStatistics retrieves SMTP usage statistics for a tenant
func (s *SMTPConfigurationService) GetStatistics(ctx context.Context, tenantID uuid.UUID) (*SMTPStatistics, error) {
	query := `SELECT * FROM get_tenant_smtp_statistics($1)`

	var stats SMTPStatistics
	err := s.db.QueryRowContext(ctx, query, tenantID).Scan(
		&stats.TotalEmailsSent,
		&stats.LastEmailSent,
		&stats.TotalTests,
		&stats.SuccessfulTests,
		&stats.FailedTests,
		&stats.LastTestAt,
		&stats.IsConfigured,
		&stats.IsVerified,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to get SMTP statistics: %w", err)
	}

	return &stats, nil
}

// IncrementEmailCount increments the emails_sent counter for a tenant
func (s *SMTPConfigurationService) IncrementEmailCount(ctx context.Context, tenantID uuid.UUID) error {
	query := `
		UPDATE tenant_smtp_configurations
		SET emails_sent = emails_sent + 1,
		    last_email_sent_at = CURRENT_TIMESTAMP
		WHERE tenant_id = $1 AND is_enabled = true
	`

	_, err := s.db.ExecContext(ctx, query, tenantID)
	return err
}

// ===============================================================
// HELPER METHODS
// ===============================================================

// logTestResult logs SMTP test results to audit table
func (s *SMTPConfigurationService) logTestResult(ctx context.Context, configID, tenantID uuid.UUID, testType string, testEmail *string, result *SMTPTestResult, testedBy *uuid.UUID) {
	query := `
		INSERT INTO tenant_smtp_test_log (
			config_id, tenant_id, test_type, test_email, test_status,
			response_time_ms, smtp_response, error_message, error_code, tested_by
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`

	status := "failed"
	if result.Success {
		status = "success"
	}

	_, err := s.db.ExecContext(
		ctx, query,
		configID, tenantID, testType, testEmail, status,
		result.ResponseTimeMs, result.SMTPResponse, result.ErrorMessage, result.ErrorCode, testedBy,
	)

	if err != nil {
		slog.WarnContext(ctx, "smtp test result could not be recorded", "config_id", configID, "tenant_id", tenantID, "error", err)
	}
}

// updateTestStatus updates the test status in SMTP configuration
func (s *SMTPConfigurationService) updateTestStatus(ctx context.Context, configID uuid.UUID, status, errorMsg string, verified bool) {
	query := `
		UPDATE tenant_smtp_configurations
		SET last_test_at = CURRENT_TIMESTAMP,
		    last_test_status = $1,
		    last_test_error = $2,
		    is_verified = $3
		WHERE config_id = $4
	`

	_, err := s.db.ExecContext(ctx, query, status, errorMsg, verified, configID)
	if err != nil {
		slog.WarnContext(ctx, "smtp test status update failed", "config_id", configID, "error", err)
	}
}

var smtpGuard = netguard.FromEnv()

// TenantSMTPDialer returns a dialer for a tenant's mail server. The host is
// resolved and checked once, then dialled by IP with TLS verified against
// the host name, so a tenant cannot reach internal services or the cloud
// metadata endpoint through the SMTP settings, even by changing DNS later.
func TenantSMTPDialer(ctx context.Context, config *SMTPConfiguration) (*gomail.Dialer, error) {
	addr, err := smtpGuard.PinSMTP(ctx, config.SMTPHost, config.SMTPPort)
	if err != nil {
		return nil, fmt.Errorf("SMTP server %s: %w", netguard.HostPort(config.SMTPHost, config.SMTPPort), err)
	}
	dialer := gomail.NewDialer(addr, config.SMTPPort, config.SMTPUsername, config.SMTPPassword)
	dialer.LocalName = "securestor"
	// Same certificate check as before, against the name the tenant entered
	dialer.TLSConfig = &tls.Config{ServerName: config.SMTPHost, MinVersion: tls.VersionTLS12}
	return dialer, nil
}
