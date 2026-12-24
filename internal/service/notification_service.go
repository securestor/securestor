package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

// NotificationService handles sending notifications for retention policies
type NotificationService struct {
	db     *sql.DB
	config NotificationConfig
}

// NotificationConfig holds notification service configuration
type NotificationConfig struct {
	EnableEmail       bool     `json:"enable_email"`
	EnableWebhook     bool     `json:"enable_webhook"`
	DefaultRecipients []string `json:"default_recipients"`
	WebhookURL        string   `json:"webhook_url"`
	NotificationDays  []int    `json:"notification_days"` // Days before expiry to send notifications
	MaxRetries        int      `json:"max_retries"`
	RetryDelayMinutes int      `json:"retry_delay_minutes"`
}

// DefaultNotificationConfig returns default notification configuration
func DefaultNotificationConfig() NotificationConfig {
	return NotificationConfig{
		EnableEmail:       true,
		EnableWebhook:     false,
		NotificationDays:  []int{30, 14, 7, 3, 1}, // Send notifications at these intervals before expiry
		MaxRetries:        3,
		RetryDelayMinutes: 60,
	}
}

// NewNotificationService creates a new notification service
func NewNotificationService(db *sql.DB, config NotificationConfig) *NotificationService {
	return &NotificationService{
		db:     db,
		config: config,
	}
}

// CreateNotification creates a new retention notification record
func (s *NotificationService) CreateNotification(ctx context.Context, notification *models.RetentionNotification) error {
	recipientsJSON, err := json.Marshal(notification.Recipients)
	if err != nil {
		return fmt.Errorf("failed to marshal recipients: %w", err)
	}

	query := `
		INSERT INTO retention_notifications (
			tenant_id, retention_record_id, artifact_id, notification_type,
			recipients, subject, message, days_until_expiry, status
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING notification_id, sent_at, created_at
	`

	err = s.db.QueryRowContext(ctx, query,
		notification.TenantID,
		notification.RetentionRecordID,
		notification.ArtifactID,
		notification.NotificationType,
		recipientsJSON,
		notification.Subject,
		notification.Message,
		notification.DaysUntilExpiry,
		notification.Status,
	).Scan(&notification.ID, &notification.SentAt, &notification.CreatedAt)

	if err != nil {
		return fmt.Errorf("failed to create notification: %w", err)
	}

	return nil
}

// SendRetentionWarning sends a warning notification for an expiring artifact
func (s *NotificationService) SendRetentionWarning(ctx context.Context, record *models.RetentionRecord, daysUntilExpiry int) error {
	// Get artifact details
	artifactInfo, err := s.getArtifactInfo(ctx, record.ArtifactID)
	if err != nil {
		slog.WarnContext(ctx, "artifact info lookup failed", "component", "retention", "artifact_id", record.ArtifactID, "error", err)
		return err
	}

	// Determine recipients (could be from tenant config, artifact owner, etc.)
	recipients := s.getRecipients(ctx, record.TenantID, record.ArtifactID)
	if len(recipients) == 0 {
		recipients = s.config.DefaultRecipients
	}

	// Create notification message
	subject := fmt.Sprintf("Data Retention Alert: Artifact Expiring in %d Days", daysUntilExpiry)
	message := s.buildWarningMessage(artifactInfo, record, daysUntilExpiry)

	notification := &models.RetentionNotification{
		TenantID:          record.TenantID,
		RetentionRecordID: record.ID,
		ArtifactID:        record.ArtifactID,
		NotificationType:  "warning",
		Recipients:        recipients,
		Subject:           subject,
		Message:           message,
		DaysUntilExpiry:   daysUntilExpiry,
		Status:            "pending",
	}

	// Create notification record
	if err := s.CreateNotification(ctx, notification); err != nil {
		return err
	}

	// Actually send the notification
	if err := s.sendNotification(ctx, notification); err != nil {
		s.updateNotificationStatus(ctx, notification.ID, "failed", err.Error())
		return err
	}

	// Update notification status to sent
	if err := s.updateNotificationStatus(ctx, notification.ID, "sent", ""); err != nil {
		slog.WarnContext(ctx, "notification status update failed", "component", "retention", "artifact_id", record.ArtifactID, "error", err)
	}

	// Update retention record notification count
	if err := s.incrementNotificationCount(ctx, record.ID); err != nil {
		slog.WarnContext(ctx, "notification count increment failed", "component", "retention", "artifact_id", record.ArtifactID, "error", err)
	}

	slog.InfoContext(ctx, "retention warning sent", "component", "retention", "artifact_id", record.ArtifactID, "days_until_expiry", daysUntilExpiry)

	return nil
}

// SendGracePeriodNotification sends notification when artifact enters grace period
func (s *NotificationService) SendGracePeriodNotification(ctx context.Context, record *models.RetentionRecord) error {
	artifactInfo, err := s.getArtifactInfo(ctx, record.ArtifactID)
	if err != nil {
		slog.WarnContext(ctx, "artifact info lookup failed", "component", "retention", "artifact_id", record.ArtifactID, "error", err)
		return err
	}

	recipients := s.getRecipients(ctx, record.TenantID, record.ArtifactID)
	if len(recipients) == 0 {
		recipients = s.config.DefaultRecipients
	}

	subject := "Data Retention: Artifact Entered Grace Period"
	message := s.buildGracePeriodMessage(artifactInfo, record)

	notification := &models.RetentionNotification{
		TenantID:          record.TenantID,
		RetentionRecordID: record.ID,
		ArtifactID:        record.ArtifactID,
		NotificationType:  "grace_period",
		Recipients:        recipients,
		Subject:           subject,
		Message:           message,
		DaysUntilExpiry:   int(time.Until(record.GracePeriodExpiresAt).Hours() / 24),
		Status:            "pending",
	}

	if err := s.CreateNotification(ctx, notification); err != nil {
		return err
	}

	if err := s.sendNotification(ctx, notification); err != nil {
		s.updateNotificationStatus(ctx, notification.ID, "failed", err.Error())
		return err
	}

	s.updateNotificationStatus(ctx, notification.ID, "sent", "")
	s.incrementNotificationCount(ctx, record.ID)

	slog.InfoContext(ctx, "grace period notification sent", "component", "retention", "artifact_id", record.ArtifactID)
	return nil
}

// SendFinalNotice sends final notification before deletion
func (s *NotificationService) SendFinalNotice(ctx context.Context, record *models.RetentionRecord) error {
	artifactInfo, err := s.getArtifactInfo(ctx, record.ArtifactID)
	if err != nil {
		slog.WarnContext(ctx, "artifact info lookup failed", "component", "retention", "artifact_id", record.ArtifactID, "error", err)
		return err
	}

	recipients := s.getRecipients(ctx, record.TenantID, record.ArtifactID)
	if len(recipients) == 0 {
		recipients = s.config.DefaultRecipients
	}

	subject := "URGENT: Artifact Scheduled for Deletion"
	message := s.buildFinalNoticeMessage(artifactInfo, record)

	notification := &models.RetentionNotification{
		TenantID:          record.TenantID,
		RetentionRecordID: record.ID,
		ArtifactID:        record.ArtifactID,
		NotificationType:  "final_notice",
		Recipients:        recipients,
		Subject:           subject,
		Message:           message,
		DaysUntilExpiry:   0,
		Status:            "pending",
	}

	if err := s.CreateNotification(ctx, notification); err != nil {
		return err
	}

	if err := s.sendNotification(ctx, notification); err != nil {
		s.updateNotificationStatus(ctx, notification.ID, "failed", err.Error())
		return err
	}

	s.updateNotificationStatus(ctx, notification.ID, "sent", "")
	s.incrementNotificationCount(ctx, record.ID)

	slog.InfoContext(ctx, "final retention notice sent", "component", "retention", "artifact_id", record.ArtifactID)
	return nil
}

// SendDeletionConfirmation sends confirmation after artifact deletion
func (s *NotificationService) SendDeletionConfirmation(ctx context.Context, record *models.RetentionRecord) error {
	artifactInfo, err := s.getArtifactInfo(ctx, record.ArtifactID)
	if err != nil {
		// Artifact might already be deleted, use cached info if available
		slog.InfoContext(ctx, "artifact already deleted, using retention record data", "component", "retention", "artifact_id", record.ArtifactID)
		artifactInfo = map[string]interface{}{
			"id":   record.ArtifactID,
			"name": "Deleted Artifact",
		}
	}

	recipients := s.getRecipients(ctx, record.TenantID, record.ArtifactID)
	if len(recipients) == 0 {
		recipients = s.config.DefaultRecipients
	}

	subject := "Data Retention: Artifact Deleted"
	message := s.buildDeletionConfirmationMessage(artifactInfo, record)

	notification := &models.RetentionNotification{
		TenantID:          record.TenantID,
		RetentionRecordID: record.ID,
		ArtifactID:        record.ArtifactID,
		NotificationType:  "deleted",
		Recipients:        recipients,
		Subject:           subject,
		Message:           message,
		Status:            "pending",
	}

	if err := s.CreateNotification(ctx, notification); err != nil {
		return err
	}

	if err := s.sendNotification(ctx, notification); err != nil {
		s.updateNotificationStatus(ctx, notification.ID, "failed", err.Error())
		return err
	}

	s.updateNotificationStatus(ctx, notification.ID, "sent", "")

	slog.InfoContext(ctx, "deletion confirmation sent", "component", "retention", "artifact_id", record.ArtifactID)
	return nil
}

// ProcessPendingNotifications processes notifications that failed to send,
// for every tenant (the scheduler).
func (s *NotificationService) ProcessPendingNotifications(ctx context.Context) error {
	return s.processPending(ctx, nil)
}

// ProcessPendingNotificationsForTenant does the same for one tenant only:
// what a tenant's own request may trigger.
func (s *NotificationService) ProcessPendingNotificationsForTenant(ctx context.Context, tenantID uuid.UUID) error {
	return s.processPending(ctx, &tenantID)
}

func (s *NotificationService) processPending(ctx context.Context, tenantID *uuid.UUID) error {
	query := `
		SELECT notification_id, tenant_id, retention_record_id, artifact_id,
			   notification_type, recipients, subject, message, days_until_expiry,
			   error_message, created_at
		FROM retention_notifications
		WHERE status = 'failed'
		  AND created_at > CURRENT_TIMESTAMP - INTERVAL '24 hours'
		  AND ($1::uuid IS NULL OR tenant_id = $1::uuid)
		ORDER BY created_at ASC
		LIMIT 100
	`

	var tenantArg interface{}
	if tenantID != nil {
		tenantArg = *tenantID
	}
	rows, err := s.db.QueryContext(ctx, query, tenantArg)
	if err != nil {
		return fmt.Errorf("failed to query pending notifications: %w", err)
	}
	defer rows.Close()

	processed := 0
	failed := 0

	for rows.Next() {
		notification := &models.RetentionNotification{}
		var recipientsJSON []byte

		err := rows.Scan(
			&notification.ID,
			&notification.TenantID,
			&notification.RetentionRecordID,
			&notification.ArtifactID,
			&notification.NotificationType,
			&recipientsJSON,
			&notification.Subject,
			&notification.Message,
			&notification.DaysUntilExpiry,
			&notification.ErrorMessage,
			&notification.CreatedAt,
		)

		if err != nil {
			slog.WarnContext(ctx, "notification row scan failed", "component", "retention", "error", err)
			continue
		}

		// Parse recipients
		if err := json.Unmarshal(recipientsJSON, &notification.Recipients); err != nil {
			slog.WarnContext(ctx, "notification recipients parse failed", "component", "retention", "notification_id", notification.ID, "error", err)
			continue
		}

		// Retry sending
		if err := s.sendNotification(ctx, notification); err != nil {
			slog.ErrorContext(ctx, "notification resend failed", "component", "retention", "notification_id", notification.ID, "error", err)
			failed++
			continue
		}

		s.updateNotificationStatus(ctx, notification.ID, "sent", "")
		processed++
	}

	slog.InfoContext(ctx, "pending notifications processed", "component", "retention", "sent", processed, "failed", failed)
	return nil
}

// Helper methods

func (s *NotificationService) getArtifactInfo(ctx context.Context, artifactID uuid.UUID) (map[string]interface{}, error) {
	query := `
		SELECT artifact_id, name, type, size, created_at, repository_id
		FROM artifacts
		WHERE artifact_id = $1
	`

	var (
		id           uuid.UUID
		name         string
		artifactType string
		size         int64
		createdAt    time.Time
		repoID       uuid.UUID
	)

	err := s.db.QueryRowContext(ctx, query, artifactID).Scan(
		&id, &name, &artifactType, &size, &createdAt, &repoID,
	)

	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"id":         id,
		"name":       name,
		"type":       artifactType,
		"size":       size,
		"created_at": createdAt,
		"repo_id":    repoID,
	}, nil
}

func (s *NotificationService) getRecipients(ctx context.Context, tenantID, artifactID uuid.UUID) []string {
	// In a real implementation, this would query for tenant admins, artifact owners, etc.
	// For now, return empty slice to use default recipients
	return []string{}
}

func (s *NotificationService) buildWarningMessage(artifactInfo map[string]interface{}, record *models.RetentionRecord, days int) string {
	return fmt.Sprintf(`
Data Retention Policy Warning

An artifact in your tenant is approaching its retention expiration date and will be automatically deleted if not renewed.

Artifact Details:
- Name: %s
- Type: %s
- ID: %s
- Created: %s
- Expires: %s
- Days Until Expiry: %d

Grace Period: %d days after expiration

Action Required:
If you need to retain this artifact beyond the retention period, please:
1. Review the artifact and verify it's still needed
2. Extend the grace period or update the retention policy
3. Contact your administrator if you need assistance

This is an automated notification. Please do not reply to this message.
`,
		artifactInfo["name"],
		artifactInfo["type"],
		artifactInfo["id"],
		artifactInfo["created_at"],
		record.ExpiresAt.Format("2006-01-02 15:04:05"),
		days,
		record.GracePeriodDays,
	)
}

func (s *NotificationService) buildGracePeriodMessage(artifactInfo map[string]interface{}, record *models.RetentionRecord) string {
	return fmt.Sprintf(`
Data Retention: Grace Period Started

An artifact has exceeded its retention period and has entered the grace period before deletion.

Artifact Details:
- Name: %s
- Type: %s
- ID: %s
- Expired: %s
- Grace Period Ends: %s

The artifact will be automatically deleted after the grace period expires unless you take action.

Action Required:
1. Determine if the artifact is still needed
2. If needed, extend the grace period or update the retention policy
3. If not needed, the artifact will be automatically deleted

This is an automated notification. Please do not reply to this message.
`,
		artifactInfo["name"],
		artifactInfo["type"],
		artifactInfo["id"],
		record.ExpiresAt.Format("2006-01-02 15:04:05"),
		record.GracePeriodExpiresAt.Format("2006-01-02 15:04:05"),
	)
}

func (s *NotificationService) buildFinalNoticeMessage(artifactInfo map[string]interface{}, record *models.RetentionRecord) string {
	return fmt.Sprintf(`
URGENT: Final Notice Before Deletion

This is your final notice that an artifact has been scheduled for permanent deletion.

Artifact Details:
- Name: %s
- Type: %s
- ID: %s
- Scheduled for Deletion: Imminent

The grace period has expired and this artifact will be permanently deleted shortly.

LAST CHANCE:
If you need to preserve this artifact, contact your administrator IMMEDIATELY.
Once deleted, the artifact cannot be recovered.

This is an automated notification. Please do not reply to this message.
`,
		artifactInfo["name"],
		artifactInfo["type"],
		artifactInfo["id"],
	)
}

func (s *NotificationService) buildDeletionConfirmationMessage(artifactInfo map[string]interface{}, record *models.RetentionRecord) string {
	return fmt.Sprintf(`
Data Retention: Artifact Deleted

This is a confirmation that an artifact has been permanently deleted in accordance with your retention policy.

Artifact Details:
- Name: %s
- Type: %s
- ID: %s
- Deleted: %s
- Retention Period: %d days
- Grace Period: %d days

The artifact and all associated data have been permanently removed from the system.

This is an automated notification. Please do not reply to this message.
`,
		artifactInfo["name"],
		artifactInfo["type"],
		artifactInfo["id"],
		time.Now().Format("2006-01-02 15:04:05"),
		record.RetentionDays,
		record.GracePeriodDays,
	)
}

func (s *NotificationService) sendNotification(ctx context.Context, notification *models.RetentionNotification) error {
	// In a real implementation, this would:
	// 1. Send emails if configured
	// 2. Call webhooks if configured
	// 3. Create in-app notifications
	// 4. Log the notification

	slog.InfoContext(ctx, "retention notification sending", "component", "retention", "notification_type", notification.NotificationType, "recipient_count", len(notification.Recipients), "artifact_id", notification.ArtifactID)

	// Simulate sending (replace with actual email/webhook logic)
	// For now, just log that we would send
	if s.config.EnableEmail {
		slog.DebugContext(ctx, "email notification simulated", "component", "retention", "notification_id", notification.ID)
	}

	if s.config.EnableWebhook && s.config.WebhookURL != "" {
		slog.DebugContext(ctx, "webhook notification simulated", "component", "retention", "notification_id", notification.ID)
	}

	return nil
}

func (s *NotificationService) updateNotificationStatus(ctx context.Context, notificationID uuid.UUID, status, errorMsg string) error {
	query := `
		UPDATE retention_notifications
		SET status = $1, error_message = $2, sent_at = CURRENT_TIMESTAMP
		WHERE notification_id = $3
	`

	_, err := s.db.ExecContext(ctx, query, status, errorMsg, notificationID)
	return err
}

func (s *NotificationService) incrementNotificationCount(ctx context.Context, recordID uuid.UUID) error {
	query := `
		UPDATE retention_records
		SET notifications_sent = notifications_sent + 1,
			last_notified_at = CURRENT_TIMESTAMP,
			updated_at = CURRENT_TIMESTAMP
		WHERE record_id = $1
	`

	_, err := s.db.ExecContext(ctx, query, recordID)
	return err
}
