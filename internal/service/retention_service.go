package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

// ErrRetentionNotFound is returned when a retention record, policy or
// artifact does not exist in the caller's tenant. Another tenant's ID gets
// the same answer as an unknown one.
var ErrRetentionNotFound = errors.New("retention record not found")

// ErrRetentionState is returned when a retention record exists but its status
// does not allow the requested change.
var ErrRetentionState = errors.New("retention record status does not allow this change")

// RetentionService handles comprehensive data retention policy enforcement.
// Every method that takes a record, policy or artifact ID also takes the
// tenant, and matches on both, so tenant isolation does not rest on RLS alone.
type RetentionService struct {
	db        *sql.DB
	notifySvc *NotificationService
}

// NewRetentionService creates a new retention service
func NewRetentionService(db *sql.DB, notifySvc *NotificationService) *RetentionService {
	return &RetentionService{
		db:        db,
		notifySvc: notifySvc,
	}
}

// CreateRetentionRecord creates a new retention record for an artifact. The
// artifact and the policy must both belong to record.TenantID, or it returns
// ErrRetentionNotFound and writes nothing.
func (s *RetentionService) CreateRetentionRecord(ctx context.Context, record *models.RetentionRecord) error {
	query := `
		INSERT INTO retention_records (
			tenant_id, artifact_id, policy_id, retention_days,
			expires_at, grace_period_days, grace_period_expires_at, status
		)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8
		WHERE EXISTS (SELECT 1 FROM artifacts WHERE artifact_id = $2 AND tenant_id = $1)
		  AND EXISTS (SELECT 1 FROM compliance_policies WHERE policy_id = $3 AND tenant_id = $1)
		RETURNING record_id, created_at, updated_at
	`

	err := s.db.QueryRowContext(ctx, query,
		record.TenantID,
		record.ArtifactID,
		record.PolicyID,
		record.RetentionDays,
		record.ExpiresAt,
		record.GracePeriodDays,
		record.GracePeriodExpiresAt,
		record.Status,
	).Scan(&record.ID, &record.CreatedAt, &record.UpdatedAt)

	if errors.Is(err, sql.ErrNoRows) {
		return ErrRetentionNotFound
	}
	if err != nil {
		slog.ErrorContext(ctx, "retention record create failed", "artifact_id", record.ArtifactID, "error", err)
		return fmt.Errorf("failed to create retention record: %w", err)
	}

	slog.InfoContext(ctx, "retention record created", "component", "retention", "record_id", record.ID, "artifact_id", record.ArtifactID, "expires_at", record.ExpiresAt.Format("2006-01-02"))

	return nil
}

// GetRetentionRecord retrieves one of the tenant's retention records, or
// ErrRetentionNotFound.
func (s *RetentionService) GetRetentionRecord(ctx context.Context, tenantID, recordID uuid.UUID) (*models.RetentionRecord, error) {
	query := `
		SELECT record_id, tenant_id, artifact_id, policy_id, retention_days,
			   created_at, expires_at, grace_period_days, grace_period_expires_at,
			   status, notifications_sent, last_notified_at, deletion_scheduled_at,
			   deleted_at, updated_at, COALESCE(notes, '')
		FROM retention_records
		WHERE record_id = $1 AND tenant_id = $2
	`

	record := &models.RetentionRecord{}
	err := s.db.QueryRowContext(ctx, query, recordID, tenantID).Scan(
		&record.ID,
		&record.TenantID,
		&record.ArtifactID,
		&record.PolicyID,
		&record.RetentionDays,
		&record.CreatedAt,
		&record.ExpiresAt,
		&record.GracePeriodDays,
		&record.GracePeriodExpiresAt,
		&record.Status,
		&record.NotificationsSent,
		&record.LastNotifiedAt,
		&record.DeletionScheduledAt,
		&record.DeletedAt,
		&record.UpdatedAt,
		&record.Notes,
	)

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRetentionNotFound
		}
		return nil, fmt.Errorf("failed to get retention record: %w", err)
	}

	return record, nil
}

// GetRetentionRecordsByArtifact retrieves the tenant's retention records for
// an artifact; another tenant's artifact has none.
func (s *RetentionService) GetRetentionRecordsByArtifact(ctx context.Context, tenantID, artifactID uuid.UUID) ([]*models.RetentionRecord, error) {
	query := `
		SELECT record_id, tenant_id, artifact_id, policy_id, retention_days,
			   created_at, expires_at, grace_period_days, grace_period_expires_at,
			   status, notifications_sent, last_notified_at, deletion_scheduled_at,
			   deleted_at, updated_at, COALESCE(notes, '')
		FROM retention_records
		WHERE artifact_id = $1 AND tenant_id = $2
		ORDER BY created_at DESC
	`

	rows, err := s.db.QueryContext(ctx, query, artifactID, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to query retention records: %w", err)
	}
	defer rows.Close()

	var records []*models.RetentionRecord
	for rows.Next() {
		record := &models.RetentionRecord{}
		err := rows.Scan(
			&record.ID,
			&record.TenantID,
			&record.ArtifactID,
			&record.PolicyID,
			&record.RetentionDays,
			&record.CreatedAt,
			&record.ExpiresAt,
			&record.GracePeriodDays,
			&record.GracePeriodExpiresAt,
			&record.Status,
			&record.NotificationsSent,
			&record.LastNotifiedAt,
			&record.DeletionScheduledAt,
			&record.DeletedAt,
			&record.UpdatedAt,
			&record.Notes,
		)
		if err != nil {
			slog.WarnContext(ctx, "retention record row scan failed", "component", "retention", "error", err)
			continue
		}
		records = append(records, record)
	}

	return records, nil
}

// GetExpiringRecords retrieves records that are expiring soon
func (s *RetentionService) GetExpiringRecords(ctx context.Context, tenantID uuid.UUID, daysAhead int) ([]*models.RetentionRecord, error) {
	query := `
		SELECT record_id, tenant_id, artifact_id, policy_id, retention_days,
			   created_at, expires_at, grace_period_days, grace_period_expires_at,
			   status, notifications_sent, last_notified_at, deletion_scheduled_at,
			   deleted_at, updated_at, COALESCE(notes, '')
		FROM retention_records
		WHERE tenant_id = $1
		  AND status = 'active'
		  AND expires_at <= $2
		  AND expires_at > CURRENT_TIMESTAMP
		ORDER BY expires_at ASC
	`

	expiryDate := time.Now().AddDate(0, 0, daysAhead)
	rows, err := s.db.QueryContext(ctx, query, tenantID, expiryDate)
	if err != nil {
		return nil, fmt.Errorf("failed to query expiring records: %w", err)
	}
	defer rows.Close()

	var records []*models.RetentionRecord
	for rows.Next() {
		record := &models.RetentionRecord{}
		err := rows.Scan(
			&record.ID,
			&record.TenantID,
			&record.ArtifactID,
			&record.PolicyID,
			&record.RetentionDays,
			&record.CreatedAt,
			&record.ExpiresAt,
			&record.GracePeriodDays,
			&record.GracePeriodExpiresAt,
			&record.Status,
			&record.NotificationsSent,
			&record.LastNotifiedAt,
			&record.DeletionScheduledAt,
			&record.DeletedAt,
			&record.UpdatedAt,
			&record.Notes,
		)
		if err != nil {
			slog.WarnContext(ctx, "retention record row scan failed", "component", "retention", "error", err)
			continue
		}
		records = append(records, record)
	}

	return records, nil
}

// UpdateRetentionStatus updates the status of one of the tenant's retention
// records, or returns ErrRetentionNotFound.
func (s *RetentionService) UpdateRetentionStatus(ctx context.Context, tenantID, recordID uuid.UUID, status string) error {
	query := `
		UPDATE retention_records
		SET status = $1, updated_at = CURRENT_TIMESTAMP
		WHERE record_id = $2 AND tenant_id = $3
	`

	result, err := s.db.ExecContext(ctx, query, status, recordID, tenantID)
	if err != nil {
		return fmt.Errorf("failed to update retention status: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to update retention status: %w", err)
	}
	if rowsAffected == 0 {
		return ErrRetentionNotFound
	}

	slog.InfoContext(ctx, "retention record status updated", "component", "retention", "record_id", recordID, "status", status)
	return nil
}

// EnforceRetentionPolicies runs comprehensive retention policy enforcement
func (s *RetentionService) EnforceRetentionPolicies(ctx context.Context, tenantID uuid.UUID) (*models.RetentionEnforcementLog, error) {
	startTime := time.Now()
	log := &models.RetentionEnforcementLog{
		TenantID:    tenantID,
		StartedAt:   startTime,
		Status:      "running",
		TriggeredBy: "scheduler",
	}

	// Create enforcement log entry
	logID, err := s.createEnforcementLog(ctx, log)
	if err != nil {
		return nil, fmt.Errorf("failed to create enforcement log: %w", err)
	}
	log.ID = logID

	slog.InfoContext(ctx, "retention policy enforcement started", "component", "retention", "tenant_id", tenantID)

	// Step 1: Update statuses for expiring records
	if err := s.updateExpiringStatuses(ctx, tenantID); err != nil {
		slog.ErrorContext(ctx, "expiring status update failed", "component", "retention", "tenant_id", tenantID, "error", err)
	}

	// Step 2: Send notifications for expiring artifacts
	notificationsSent, err := s.sendExpirationNotifications(ctx, tenantID)
	if err != nil {
		slog.WarnContext(ctx, "some retention notifications not sent", "component", "retention", "tenant_id", tenantID, "error", err)
	}
	log.NotificationsSent = notificationsSent

	// Step 3: Move expired records to grace period
	if err := s.moveToGracePeriod(ctx, tenantID); err != nil {
		slog.ErrorContext(ctx, "move to grace period failed", "component", "retention", "tenant_id", tenantID, "error", err)
	}

	// Step 4: Schedule deletions for grace period expired artifacts
	deletionsScheduled, spaceReclaimed, err := s.scheduleExpiredDeletions(ctx, tenantID)
	if err != nil {
		slog.ErrorContext(ctx, "deletion scheduling failed", "component", "retention", "tenant_id", tenantID, "error", err)
	}
	log.ArtifactsDeleted = deletionsScheduled
	log.SpaceReclaimed = spaceReclaimed

	// Complete the enforcement log
	completedAt := time.Now()
	log.CompletedAt = &completedAt
	log.Status = "completed"
	log.DurationMs = time.Since(startTime).Milliseconds()

	if err := s.completeEnforcementLog(ctx, log); err != nil {
		slog.WarnContext(ctx, "enforcement log update failed", "component", "retention", "tenant_id", tenantID, "error", err)
	}

	slog.InfoContext(ctx, "retention enforcement completed", "component", "retention", "tenant_id", tenantID, "duration_ms", time.Since(startTime).Milliseconds(), "notifications_sent", notificationsSent, "deletions_scheduled", deletionsScheduled, "space_reclaimed_bytes", spaceReclaimed)

	return log, nil
}

// GetRetentionMetrics retrieves comprehensive retention metrics for a tenant
func (s *RetentionService) GetRetentionMetrics(ctx context.Context, tenantID uuid.UUID) (*models.RetentionMetrics, error) {
	query := `
		SELECT 
			total_artifacts,
			active_records,
			expiring_within_7_days,
			expiring_within_30_days,
			in_grace_period,
			expired_awaiting_deletion,
			deleted_this_month,
			space_reclaimed_bytes,
			compliance_rate_percent,
			last_enforcement_run
		FROM retention_dashboard_metrics
		WHERE tenant_id = $1
	`

	metrics := &models.RetentionMetrics{TenantID: tenantID}
	err := s.db.QueryRowContext(ctx, query, tenantID).Scan(
		&metrics.TotalArtifacts,
		&metrics.ActiveRetentionRecords,
		&metrics.ExpiringWithin7Days,
		&metrics.ExpiringWithin30Days,
		&metrics.InGracePeriod,
		&metrics.ExpiredAwaiting,
		&metrics.DeletedThisMonth,
		&metrics.TotalSpaceReclaimed,
		&metrics.ComplianceRate,
		&metrics.LastEnforcementRun,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			// Return empty metrics if no data exists
			return metrics, nil
		}
		return nil, fmt.Errorf("failed to get retention metrics: %w", err)
	}

	return metrics, nil
}

// GetPolicyReport generates a detailed report for one of the tenant's
// retention policies, or returns ErrRetentionNotFound.
func (s *RetentionService) GetPolicyReport(ctx context.Context, tenantID, policyID uuid.UUID) (*models.RetentionPolicyReport, error) {
	query := `
		SELECT
			policy_id, policy_name, retention_days, grace_period_days,
			artifact_types, status, total_artifacts, active_records, expired_records,
			deleted_records, space_reclaimed_bytes, total_notifications_sent,
			avg_artifact_age_days, compliance_score, created_at, last_enforced
		FROM retention_policy_effectiveness
		WHERE policy_id = $1 AND tenant_id = $2
	`

	report := &models.RetentionPolicyReport{}
	var (
		artifactTypesJSON          []byte
		retentionDays, graceDays   sql.NullInt64
		status                     sql.NullString
		averageAge, complianceRate sql.NullFloat64
		createdAt, lastEnforced    sql.NullTime
	)

	err := s.db.QueryRowContext(ctx, query, policyID, tenantID).Scan(
		&report.PolicyID,
		&report.PolicyName,
		&retentionDays,
		&graceDays,
		&artifactTypesJSON,
		&status,
		&report.TotalArtifacts,
		&report.ActiveRecords,
		&report.ExpiredRecords,
		&report.DeletedRecords,
		&report.SpaceReclaimed,
		&report.NotificationsSent,
		&averageAge,
		&complianceRate,
		&createdAt,
		&lastEnforced,
	)

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRetentionNotFound
		}
		return nil, fmt.Errorf("failed to get policy report: %w", err)
	}
	report.RetentionDays, report.GracePeriodDays = int(retentionDays.Int64), int(graceDays.Int64)
	report.Status = status.String
	report.AverageAge, report.ComplianceScore = averageAge.Float64, complianceRate.Float64
	report.CreatedAt, report.LastEnforced = createdAt.Time, lastEnforced.Time

	// Parse artifact types from JSON
	if len(artifactTypesJSON) > 0 {
		if err := json.Unmarshal(artifactTypesJSON, &report.ArtifactTypes); err != nil {
			slog.WarnContext(ctx, "artifact types parse failed", "component", "retention", "policy_id", policyID, "error", err)
		}
	}

	return report, nil
}

// CreateAlert creates a new retention alert
func (s *RetentionService) CreateAlert(ctx context.Context, alert *models.RetentionAlert) error {
	query := `
		INSERT INTO retention_alerts (
			tenant_id, alert_type, severity, artifact_id, policy_id,
			title, description, affected_count, action_required
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING alert_id, created_at
	`

	err := s.db.QueryRowContext(ctx, query,
		alert.TenantID,
		alert.AlertType,
		alert.Severity,
		alert.ArtifactID,
		alert.PolicyID,
		alert.Title,
		alert.Description,
		alert.AffectedCount,
		alert.ActionRequired,
	).Scan(&alert.ID, &alert.CreatedAt)

	if err != nil {
		return fmt.Errorf("failed to create alert: %w", err)
	}

	slog.InfoContext(ctx, "retention alert created", "component", "retention", "alert_id", alert.ID, "severity", alert.Severity)
	return nil
}

// GetActiveAlerts retrieves active retention alerts for a tenant
func (s *RetentionService) GetActiveAlerts(ctx context.Context, tenantID uuid.UUID) ([]*models.RetentionAlert, error) {
	query := `
		SELECT alert_id, tenant_id, alert_type, severity, artifact_id, policy_id,
			   title, description, affected_count, action_required, created_at,
			   resolved_at, status
		FROM retention_alerts
		WHERE tenant_id = $1 AND status = 'active'
		ORDER BY severity DESC, created_at DESC
	`

	rows, err := s.db.QueryContext(ctx, query, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to query alerts: %w", err)
	}
	defer rows.Close()

	var alerts []*models.RetentionAlert
	for rows.Next() {
		alert := &models.RetentionAlert{}
		err := rows.Scan(
			&alert.ID,
			&alert.TenantID,
			&alert.AlertType,
			&alert.Severity,
			&alert.ArtifactID,
			&alert.PolicyID,
			&alert.Title,
			&alert.Description,
			&alert.AffectedCount,
			&alert.ActionRequired,
			&alert.CreatedAt,
			&alert.ResolvedAt,
			&alert.Status,
		)
		if err != nil {
			slog.WarnContext(ctx, "retention alert row scan failed", "component", "retention", "error", err)
			continue
		}
		alerts = append(alerts, alert)
	}

	return alerts, nil
}

// Helper methods for internal operations

func (s *RetentionService) createEnforcementLog(ctx context.Context, log *models.RetentionEnforcementLog) (uuid.UUID, error) {
	query := `
		INSERT INTO retention_enforcement_logs (tenant_id, started_at, status, triggered_by)
		VALUES ($1, $2, $3, $4)
		RETURNING log_id
	`

	var logID uuid.UUID
	err := s.db.QueryRowContext(ctx, query, log.TenantID, log.StartedAt, log.Status, log.TriggeredBy).Scan(&logID)
	return logID, err
}

func (s *RetentionService) completeEnforcementLog(ctx context.Context, log *models.RetentionEnforcementLog) error {
	query := `
		UPDATE retention_enforcement_logs
		SET completed_at = $1, status = $2, artifacts_evaluated = $3,
			artifacts_expired = $4, artifacts_deleted = $5, notifications_sent = $6,
			duration_ms = $7, space_reclaimed_bytes = $8
		WHERE log_id = $9 AND tenant_id = $10
	`

	_, err := s.db.ExecContext(ctx, query,
		log.CompletedAt, log.Status, log.ArtifactsEvaluated,
		log.ArtifactsExpired, log.ArtifactsDeleted, log.NotificationsSent,
		log.DurationMs, log.SpaceReclaimed, log.ID, log.TenantID)

	return err
}

func (s *RetentionService) updateExpiringStatuses(ctx context.Context, tenantID uuid.UUID) error {
	query := `
		UPDATE retention_records
		SET status = 'expiring_soon', updated_at = CURRENT_TIMESTAMP
		WHERE tenant_id = $1
		  AND status = 'active'
		  AND expires_at <= CURRENT_TIMESTAMP + INTERVAL '30 days'
		  AND expires_at > CURRENT_TIMESTAMP
	`

	result, err := s.db.ExecContext(ctx, query, tenantID)
	if err != nil {
		return err
	}

	rowsAffected, _ := result.RowsAffected()
	slog.InfoContext(ctx, "retention records marked expiring soon", "component", "retention", "tenant_id", tenantID, "count", rowsAffected)
	return nil
}

func (s *RetentionService) moveToGracePeriod(ctx context.Context, tenantID uuid.UUID) error {
	query := `
		UPDATE retention_records
		SET status = 'grace_period', updated_at = CURRENT_TIMESTAMP
		WHERE tenant_id = $1
		  AND status IN ('active', 'expiring_soon')
		  AND expires_at <= CURRENT_TIMESTAMP
		  AND grace_period_expires_at > CURRENT_TIMESTAMP
	`

	result, err := s.db.ExecContext(ctx, query, tenantID)
	if err != nil {
		return err
	}

	rowsAffected, _ := result.RowsAffected()
	slog.InfoContext(ctx, "retention records moved to grace period", "component", "retention", "tenant_id", tenantID, "count", rowsAffected)
	return nil
}

func (s *RetentionService) sendExpirationNotifications(ctx context.Context, tenantID uuid.UUID) (int, error) {
	// This would integrate with the notification service
	// For now, return 0 as a placeholder
	return 0, nil
}

func (s *RetentionService) scheduleExpiredDeletions(ctx context.Context, tenantID uuid.UUID) (int, int64, error) {
	query := `
		WITH expired_records AS (
			SELECT rr.record_id, rr.artifact_id, a.size
			FROM retention_records rr
			LEFT JOIN artifacts a ON rr.artifact_id = a.artifact_id
			WHERE rr.tenant_id = $1
			  AND rr.status = 'grace_period'
			  AND rr.grace_period_expires_at <= CURRENT_TIMESTAMP
			  -- never schedule what a legal hold preserves
			  AND (a.artifact_id IS NULL OR NOT legal_hold_covers(a.tenant_id, a.repository_id, a.artifact_id))
		),
		inserted AS (
			INSERT INTO deletion_queue (tenant_id, artifact_id, retention_record_id, scheduled_by, reason, scheduled_at, priority)
			SELECT $1, er.artifact_id, er.record_id, 'system', 'retention_policy_expired', CURRENT_TIMESTAMP, 5
			FROM expired_records er
			ON CONFLICT (tenant_id, artifact_id) DO NOTHING
			RETURNING artifact_id
		)
		SELECT COUNT(*), COALESCE(SUM(er.size), 0)
		FROM expired_records er
		WHERE er.artifact_id IN (SELECT artifact_id FROM inserted)
	`

	var count int
	var spaceReclaimed int64
	err := s.db.QueryRowContext(ctx, query, tenantID).Scan(&count, &spaceReclaimed)
	if err != nil {
		return 0, 0, err
	}

	slog.InfoContext(ctx, "artifacts scheduled for deletion", "component", "retention", "tenant_id", tenantID, "count", count, "estimated_bytes", spaceReclaimed)
	return count, spaceReclaimed, nil
}

// ExtendGracePeriod extends the grace period for one of the tenant's
// retention records. It returns ErrRetentionNotFound for another tenant's or
// an unknown record, and ErrRetentionState unless the record is in its grace
// period or expired.
func (s *RetentionService) ExtendGracePeriod(ctx context.Context, tenantID, recordID uuid.UUID, additionalDays int) error {
	query := `
		UPDATE retention_records
		SET grace_period_expires_at = grace_period_expires_at + ($1 || ' days')::INTERVAL,
			status = 'grace_period',
			notes = COALESCE(notes, '') || ' Grace period extended by ' || $1 || ' days on ' || CURRENT_TIMESTAMP,
			updated_at = CURRENT_TIMESTAMP
		WHERE record_id = $2 AND tenant_id = $3
		  AND status IN ('grace_period', 'expired')
	`

	result, err := s.db.ExecContext(ctx, query, additionalDays, recordID, tenantID)
	if err != nil {
		return fmt.Errorf("failed to extend grace period: %w", err)
	}
	if err := s.requireChanged(ctx, result, tenantID, recordID); err != nil {
		return err
	}

	slog.InfoContext(ctx, "retention grace period extended", "component", "retention", "record_id", recordID, "additional_days", additionalDays)
	return nil
}

// CancelRetentionRecord cancels one of the tenant's retention records (e.g.,
// when the artifact is kept). It returns ErrRetentionNotFound for another
// tenant's or an unknown record, and ErrRetentionState once it is deleted or
// cancelled.
func (s *RetentionService) CancelRetentionRecord(ctx context.Context, tenantID, recordID uuid.UUID, reason string) error {
	query := `
		UPDATE retention_records
		SET status = 'cancelled',
			notes = COALESCE(notes, '') || ' Cancelled: ' || $1,
			updated_at = CURRENT_TIMESTAMP
		WHERE record_id = $2 AND tenant_id = $3
		  AND status NOT IN ('deleted', 'cancelled')
	`

	result, err := s.db.ExecContext(ctx, query, reason, recordID, tenantID)
	if err != nil {
		return fmt.Errorf("failed to cancel retention record: %w", err)
	}
	if err := s.requireChanged(ctx, result, tenantID, recordID); err != nil {
		return err
	}

	slog.InfoContext(ctx, "retention record cancelled", "component", "retention", "record_id", recordID, "reason", reason)
	return nil
}

// requireChanged turns a conditional update that changed no row into
// ErrRetentionNotFound (no such record in the tenant) or ErrRetentionState
// (the record exists but its status ruled the change out).
func (s *RetentionService) requireChanged(ctx context.Context, result sql.Result, tenantID, recordID uuid.UUID) error {
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("retention update: %w", err)
	}
	if n > 0 {
		return nil
	}
	var exists bool
	if err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM retention_records WHERE record_id = $1 AND tenant_id = $2)`,
		recordID, tenantID).Scan(&exists); err != nil {
		return fmt.Errorf("retention update: %w", err)
	}
	if !exists {
		return ErrRetentionNotFound
	}
	return ErrRetentionState
}
