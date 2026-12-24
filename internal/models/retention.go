package models

import (
	"time"

	"github.com/google/uuid"
)

// RetentionRecord tracks detailed retention policy enforcement for artifacts
type RetentionRecord struct {
	ID                   uuid.UUID  `json:"id" db:"record_id"`
	TenantID             uuid.UUID  `json:"tenant_id" db:"tenant_id"`
	ArtifactID           uuid.UUID  `json:"artifact_id" db:"artifact_id"`
	PolicyID             uuid.UUID  `json:"policy_id" db:"policy_id"`
	RetentionDays        int        `json:"retention_days" db:"retention_days"`
	CreatedAt            time.Time  `json:"created_at" db:"created_at"`
	ExpiresAt            time.Time  `json:"expires_at" db:"expires_at"`
	GracePeriodDays      int        `json:"grace_period_days" db:"grace_period_days"`
	GracePeriodExpiresAt time.Time  `json:"grace_period_expires_at" db:"grace_period_expires_at"`
	Status               string     `json:"status" db:"status"` // active, expiring_soon, grace_period, expired, deleted
	NotificationsSent    int        `json:"notifications_sent" db:"notifications_sent"`
	LastNotifiedAt       *time.Time `json:"last_notified_at" db:"last_notified_at"`
	DeletionScheduledAt  *time.Time `json:"deletion_scheduled_at" db:"deletion_scheduled_at"`
	DeletedAt            *time.Time `json:"deleted_at" db:"deleted_at"`
	UpdatedAt            time.Time  `json:"updated_at" db:"updated_at"`
	Notes                string     `json:"notes" db:"notes"`
}

// RetentionNotification tracks notifications sent for retention policy enforcement
type RetentionNotification struct {
	ID                uuid.UUID `json:"id" db:"notification_id"`
	TenantID          uuid.UUID `json:"tenant_id" db:"tenant_id"`
	RetentionRecordID uuid.UUID `json:"retention_record_id" db:"retention_record_id"`
	ArtifactID        uuid.UUID `json:"artifact_id" db:"artifact_id"`
	NotificationType  string    `json:"notification_type" db:"notification_type"` // warning, grace_period, final_notice, deleted
	Recipients        []string  `json:"recipients" db:"recipients"`               // stored as JSONB
	Subject           string    `json:"subject" db:"subject"`
	Message           string    `json:"message" db:"message"`
	DaysUntilExpiry   int       `json:"days_until_expiry" db:"days_until_expiry"`
	SentAt            time.Time `json:"sent_at" db:"sent_at"`
	Status            string    `json:"status" db:"status"` // pending, sent, failed, cancelled
	ErrorMessage      string    `json:"error_message" db:"error_message"`
	CreatedAt         time.Time `json:"created_at" db:"created_at"`
}

// RetentionMetrics provides aggregated metrics for retention policy compliance
type RetentionMetrics struct {
	TenantID               uuid.UUID `json:"tenant_id"`
	TotalArtifacts         int       `json:"total_artifacts"`
	ActiveRetentionRecords int       `json:"active_retention_records"`
	ExpiringWithin7Days    int       `json:"expiring_within_7_days"`
	ExpiringWithin30Days   int       `json:"expiring_within_30_days"`
	InGracePeriod          int       `json:"in_grace_period"`
	ExpiredAwaiting        int       `json:"expired_awaiting_deletion"`
	DeletedThisMonth       int       `json:"deleted_this_month"`
	TotalSpaceReclaimed    int64     `json:"total_space_reclaimed_bytes"`
	ComplianceRate         float64   `json:"compliance_rate_percent"`
	LastEnforcementRun     time.Time `json:"last_enforcement_run"`
}

// RetentionPolicyReport generates detailed reporting on retention policy effectiveness
type RetentionPolicyReport struct {
	PolicyID          uuid.UUID      `json:"policy_id"`
	PolicyName        string         `json:"policy_name"`
	RetentionDays     int            `json:"retention_days"`
	GracePeriodDays   int            `json:"grace_period_days"`
	ArtifactTypes     []string       `json:"artifact_types"`
	Status            string         `json:"status"`
	TotalArtifacts    int            `json:"total_artifacts"`
	ActiveRecords     int            `json:"active_records"`
	ExpiredRecords    int            `json:"expired_records"`
	DeletedRecords    int            `json:"deleted_records"`
	SpaceReclaimed    int64          `json:"space_reclaimed_bytes"`
	NotificationsSent int            `json:"notifications_sent"`
	AverageAge        float64        `json:"average_artifact_age_days"`
	ComplianceScore   float64        `json:"compliance_score"`
	Violations        []string       `json:"violations"`
	CreatedAt         time.Time      `json:"created_at"`
	LastEnforced      time.Time      `json:"last_enforced"`
	ArtifactBreakdown map[string]int `json:"artifact_breakdown"`
}

// RetentionWarningLevel defines the urgency level of retention warnings
type RetentionWarningLevel string

const (
	RetentionWarningInfo     RetentionWarningLevel = "info"
	RetentionWarningLow      RetentionWarningLevel = "low"
	RetentionWarningMedium   RetentionWarningLevel = "medium"
	RetentionWarningHigh     RetentionWarningLevel = "high"
	RetentionWarningCritical RetentionWarningLevel = "critical"
)

// RetentionAlert represents an alert that needs attention
type RetentionAlert struct {
	ID             uuid.UUID             `json:"id"`
	TenantID       uuid.UUID             `json:"tenant_id"`
	AlertType      string                `json:"alert_type"` // expiring, failed_deletion, grace_period_ending, policy_violation
	Severity       RetentionWarningLevel `json:"severity"`
	ArtifactID     uuid.UUID             `json:"artifact_id,omitempty"`
	PolicyID       uuid.UUID             `json:"policy_id,omitempty"`
	Title          string                `json:"title"`
	Description    string                `json:"description"`
	AffectedCount  int                   `json:"affected_count"`
	ActionRequired string                `json:"action_required"`
	CreatedAt      time.Time             `json:"created_at"`
	ResolvedAt     *time.Time            `json:"resolved_at,omitempty"`
	Status         string                `json:"status"` // active, acknowledged, resolved
}

// DeletionQueueEntry represents an artifact scheduled for deletion
type DeletionQueueEntry struct {
	ID                uuid.UUID  `json:"id" db:"queue_id"`
	TenantID          uuid.UUID  `json:"tenant_id" db:"tenant_id"`
	ArtifactID        uuid.UUID  `json:"artifact_id" db:"artifact_id"`
	RetentionRecordID *uuid.UUID `json:"retention_record_id" db:"retention_record_id"`
	ScheduledBy       string     `json:"scheduled_by" db:"scheduled_by"`
	Reason            string     `json:"reason" db:"reason"`
	ScheduledAt       time.Time  `json:"scheduled_at" db:"scheduled_at"`
	ExecutedAt        *time.Time `json:"executed_at" db:"executed_at"`
	Status            string     `json:"status" db:"status"` // pending, executing, completed, failed, cancelled
	ErrorMessage      string     `json:"error_message" db:"error_message"`
	RetryCount        int        `json:"retry_count" db:"retry_count"`
	Priority          int        `json:"priority" db:"priority"` // 1-10, higher is more urgent
	CreatedAt         time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at" db:"updated_at"`
}

// RetentionEnforcementLog tracks each retention policy enforcement run
type RetentionEnforcementLog struct {
	ID                 uuid.UUID  `json:"id" db:"log_id"`
	TenantID           uuid.UUID  `json:"tenant_id" db:"tenant_id"`
	PolicyID           uuid.UUID  `json:"policy_id" db:"policy_id"`
	StartedAt          time.Time  `json:"started_at" db:"started_at"`
	CompletedAt        *time.Time `json:"completed_at" db:"completed_at"`
	Status             string     `json:"status" db:"status"` // running, completed, failed, partial
	ArtifactsEvaluated int        `json:"artifacts_evaluated" db:"artifacts_evaluated"`
	ArtifactsExpired   int        `json:"artifacts_expired" db:"artifacts_expired"`
	ArtifactsDeleted   int        `json:"artifacts_deleted" db:"artifacts_deleted"`
	NotificationsSent  int        `json:"notifications_sent" db:"notifications_sent"`
	Errors             []string   `json:"errors" db:"errors"` // stored as JSONB
	DurationMs         int64      `json:"duration_ms" db:"duration_ms"`
	SpaceReclaimed     int64      `json:"space_reclaimed_bytes" db:"space_reclaimed_bytes"`
	TriggeredBy        string     `json:"triggered_by" db:"triggered_by"` // scheduler, manual, api
}
