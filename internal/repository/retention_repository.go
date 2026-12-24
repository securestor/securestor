package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/models"
)

// RetentionRepository reads retention records, enforcement logs,
// notifications, alerts and the deletion queue for the retention API. Every
// method is scoped to one tenant.
type RetentionRepository struct {
	db *sql.DB
}

func NewRetentionRepository(db *sql.DB) *RetentionRepository {
	return &RetentionRepository{db: db}
}

// RetentionRecordListItem is a retention record with the names of its
// artifact and policy.
type RetentionRecordListItem struct {
	Record       models.RetentionRecord
	ArtifactName string
	ArtifactType string
	ArtifactSize int64
	PolicyName   string
}

// ListRecords returns one page of the tenant's retention records, newest
// first, optionally filtered by status ("" for all), and the total count.
func (r *RetentionRepository) ListRecords(ctx context.Context, tenantID uuid.UUID, status string, limit, offset int) ([]RetentionRecordListItem, int, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT rr.record_id, rr.tenant_id, rr.artifact_id, rr.policy_id,
			   rr.retention_days, rr.created_at, rr.expires_at, rr.grace_period_days,
			   rr.grace_period_expires_at, rr.status, rr.notifications_sent,
			   rr.last_notified_at, rr.deletion_scheduled_at, rr.deleted_at,
			   rr.updated_at, rr.notes,
			   a.name as artifact_name, a.type as artifact_type, a.size as artifact_size,
			   cp.name as policy_name
		FROM retention_records rr
		LEFT JOIN artifacts a ON rr.artifact_id = a.artifact_id
		LEFT JOIN compliance_policies cp ON rr.policy_id = cp.policy_id
		WHERE rr.tenant_id = $1
		  AND ($2 = '' OR rr.status = $2)
		ORDER BY rr.created_at DESC
		LIMIT $3 OFFSET $4`, tenantID, status, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("query retention records: %w", err)
	}
	defer rows.Close()

	var items []RetentionRecordListItem
	for rows.Next() {
		var (
			it                                     RetentionRecordListItem
			graceDays, notificationsSent           sql.NullInt64
			status, notes                          sql.NullString
			updatedAt                              sql.NullTime
			artifactName, artifactType, policyName sql.NullString
			artifactSize                           sql.NullInt64
		)
		rec := &it.Record
		if err := rows.Scan(
			&rec.ID, &rec.TenantID, &rec.ArtifactID, &rec.PolicyID,
			&rec.RetentionDays, &rec.CreatedAt, &rec.ExpiresAt, &graceDays,
			&rec.GracePeriodExpiresAt, &status, &notificationsSent,
			&rec.LastNotifiedAt, &rec.DeletionScheduledAt, &rec.DeletedAt,
			&updatedAt, &notes,
			&artifactName, &artifactType, &artifactSize, &policyName,
		); err != nil {
			return nil, 0, fmt.Errorf("scan retention record: %w", err)
		}
		rec.GracePeriodDays = int(graceDays.Int64)
		rec.Status = status.String
		rec.NotificationsSent = int(notificationsSent.Int64)
		rec.UpdatedAt = updatedAt.Time
		rec.Notes = notes.String
		it.ArtifactName, it.ArtifactType, it.PolicyName = artifactName.String, artifactType.String, policyName.String
		it.ArtifactSize = artifactSize.Int64
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("read retention records: %w", err)
	}

	var total int
	if err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM retention_records WHERE tenant_id = $1 AND ($2 = '' OR status = $2)`,
		tenantID, status).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count retention records: %w", err)
	}
	return items, total, nil
}

// retentionLogCounters holds the nullable counter columns of
// retention_enforcement_logs while scanning.
type retentionLogCounters struct {
	evaluated, expired, deleted, notified, duration, reclaimed sql.NullInt64
	status, triggeredBy                                        sql.NullString
}

func (c retentionLogCounters) apply(l *models.RetentionEnforcementLog) {
	l.ArtifactsEvaluated = int(c.evaluated.Int64)
	l.ArtifactsExpired = int(c.expired.Int64)
	l.ArtifactsDeleted = int(c.deleted.Int64)
	l.NotificationsSent = int(c.notified.Int64)
	l.DurationMs = c.duration.Int64
	l.SpaceReclaimed = c.reclaimed.Int64
	l.Status = c.status.String
	l.TriggeredBy = c.triggeredBy.String
}

// ListEnforcementLogs returns one page of the tenant's enforcement runs,
// newest first, and the total count.
func (r *RetentionRepository) ListEnforcementLogs(ctx context.Context, tenantID uuid.UUID, limit, offset int) ([]models.RetentionEnforcementLog, int, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT log_id, tenant_id, policy_id, started_at, completed_at, status,
			   artifacts_evaluated, artifacts_expired, artifacts_deleted,
			   notifications_sent, duration_ms, space_reclaimed_bytes, triggered_by
		FROM retention_enforcement_logs
		WHERE tenant_id = $1
		ORDER BY started_at DESC
		LIMIT $2 OFFSET $3`, tenantID, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("query enforcement logs: %w", err)
	}
	defer rows.Close()

	var logs []models.RetentionEnforcementLog
	for rows.Next() {
		var l models.RetentionEnforcementLog
		var c retentionLogCounters
		if err := rows.Scan(
			&l.ID, &l.TenantID, &l.PolicyID, &l.StartedAt, &l.CompletedAt,
			&c.status, &c.evaluated, &c.expired, &c.deleted,
			&c.notified, &c.duration, &c.reclaimed, &c.triggeredBy,
		); err != nil {
			return nil, 0, fmt.Errorf("scan enforcement log: %w", err)
		}
		c.apply(&l)
		logs = append(logs, l)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("read enforcement logs: %w", err)
	}

	var total int
	if err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM retention_enforcement_logs WHERE tenant_id = $1`, tenantID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count enforcement logs: %w", err)
	}
	return logs, total, nil
}

// GetEnforcementLog returns one of the tenant's enforcement runs, or
// ErrNotFound.
func (r *RetentionRepository) GetEnforcementLog(ctx context.Context, tenantID, logID uuid.UUID) (*models.RetentionEnforcementLog, error) {
	var l models.RetentionEnforcementLog
	var c retentionLogCounters
	var errorsJSON []byte
	err := r.db.QueryRowContext(ctx, `
		SELECT log_id, tenant_id, policy_id, started_at, completed_at, status,
			   artifacts_evaluated, artifacts_expired, artifacts_deleted,
			   notifications_sent, errors, duration_ms, space_reclaimed_bytes, triggered_by
		FROM retention_enforcement_logs
		WHERE log_id = $1 AND tenant_id = $2`, logID, tenantID).Scan(
		&l.ID, &l.TenantID, &l.PolicyID, &l.StartedAt, &l.CompletedAt,
		&c.status, &c.evaluated, &c.expired, &c.deleted,
		&c.notified, &errorsJSON, &c.duration, &c.reclaimed, &c.triggeredBy,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get enforcement log: %w", err)
	}
	c.apply(&l)
	if l.Errors, err = decodeRetentionLogErrors(errorsJSON); err != nil {
		return nil, fmt.Errorf("decode enforcement log errors: %w", err)
	}
	return &l, nil
}

// decodeRetentionLogErrors reads the errors JSONB column: NULL or a JSON array
// of strings.
func decodeRetentionLogErrors(raw []byte) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RecentEnforcementLogs returns the tenant's n most recent enforcement runs
// (summary columns only).
func (r *RetentionRepository) RecentEnforcementLogs(ctx context.Context, tenantID uuid.UUID, n int) ([]models.RetentionEnforcementLog, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT log_id, tenant_id, started_at, completed_at, status,
			   artifacts_evaluated, artifacts_deleted, space_reclaimed_bytes
		FROM retention_enforcement_logs
		WHERE tenant_id = $1
		ORDER BY started_at DESC
		LIMIT $2`, tenantID, n)
	if err != nil {
		return nil, fmt.Errorf("query recent enforcement logs: %w", err)
	}
	defer rows.Close()

	logs := []models.RetentionEnforcementLog{}
	for rows.Next() {
		var l models.RetentionEnforcementLog
		var c retentionLogCounters
		if err := rows.Scan(&l.ID, &l.TenantID, &l.StartedAt, &l.CompletedAt,
			&c.status, &c.evaluated, &c.deleted, &c.reclaimed); err != nil {
			return nil, fmt.Errorf("scan enforcement log: %w", err)
		}
		c.apply(&l)
		logs = append(logs, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read recent enforcement logs: %w", err)
	}
	return logs, nil
}

// RetentionNotificationListItem is one row of the notifications list.
type RetentionNotificationListItem struct {
	ID                uuid.UUID
	RetentionRecordID uuid.UUID
	ArtifactID        uuid.UUID
	Type              string
	Subject           string
	DaysUntilExpiry   *int
	SentAt            *time.Time
	Status            string
	Error             string
}

// ListNotifications returns one page of the tenant's retention
// notifications, newest first, optionally filtered by status, and the total.
func (r *RetentionRepository) ListNotifications(ctx context.Context, tenantID uuid.UUID, status string, limit, offset int) ([]RetentionNotificationListItem, int, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT notification_id, retention_record_id, artifact_id,
			   notification_type, subject, days_until_expiry, sent_at, status, error_message
		FROM retention_notifications
		WHERE tenant_id = $1
		  AND ($2 = '' OR status = $2)
		ORDER BY sent_at DESC
		LIMIT $3 OFFSET $4`, tenantID, status, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("query retention notifications: %w", err)
	}
	defer rows.Close()

	var items []RetentionNotificationListItem
	for rows.Next() {
		var it RetentionNotificationListItem
		var days sql.NullInt64
		var sentAt sql.NullTime
		var st, errMsg sql.NullString
		if err := rows.Scan(&it.ID, &it.RetentionRecordID, &it.ArtifactID, &it.Type, &it.Subject,
			&days, &sentAt, &st, &errMsg); err != nil {
			return nil, 0, fmt.Errorf("scan retention notification: %w", err)
		}
		if days.Valid {
			d := int(days.Int64)
			it.DaysUntilExpiry = &d
		}
		if sentAt.Valid {
			it.SentAt = &sentAt.Time
		}
		it.Status, it.Error = st.String, errMsg.String
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("read retention notifications: %w", err)
	}

	var total int
	if err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM retention_notifications WHERE tenant_id = $1 AND ($2 = '' OR status = $2)`,
		tenantID, status).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count retention notifications: %w", err)
	}
	return items, total, nil
}

// AcknowledgeAlert marks one of the tenant's retention alerts acknowledged.
// It returns ErrNotFound when the tenant has no such alert.
func (r *RetentionRepository) AcknowledgeAlert(ctx context.Context, tenantID, alertID uuid.UUID) error {
	if err := expectRow(r.db.ExecContext(ctx,
		`UPDATE retention_alerts SET status = 'acknowledged' WHERE alert_id = $1 AND tenant_id = $2`,
		alertID, tenantID)); err != nil {
		if errors.Is(err, ErrNotFound) {
			return err
		}
		return fmt.Errorf("acknowledge retention alert: %w", err)
	}
	return nil
}

// ResolveAlert marks one of the tenant's retention alerts resolved. It
// returns ErrNotFound when the tenant has no such alert.
func (r *RetentionRepository) ResolveAlert(ctx context.Context, tenantID, alertID uuid.UUID) error {
	if err := expectRow(r.db.ExecContext(ctx,
		`UPDATE retention_alerts SET status = 'resolved', resolved_at = CURRENT_TIMESTAMP WHERE alert_id = $1 AND tenant_id = $2`,
		alertID, tenantID)); err != nil {
		if errors.Is(err, ErrNotFound) {
			return err
		}
		return fmt.Errorf("resolve retention alert: %w", err)
	}
	return nil
}

// RetentionDeletionQueueItem is one row of the deletion queue with its
// artifact's name, type and size.
type RetentionDeletionQueueItem struct {
	ID                uuid.UUID
	ArtifactID        uuid.UUID
	ArtifactName      string
	ArtifactType      string
	ArtifactSize      int64
	RetentionRecordID *uuid.UUID
	ScheduledBy       string
	Reason            string
	ScheduledAt       *time.Time
	ExecutedAt        *time.Time
	Status            string
	Error             string
	Priority          int
}

// ListDeletionQueue returns one page of the tenant's deletion queue, highest
// priority first, optionally filtered by status, and the total count.
func (r *RetentionRepository) ListDeletionQueue(ctx context.Context, tenantID uuid.UUID, status string, limit, offset int) ([]RetentionDeletionQueueItem, int, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT dq.queue_id, dq.artifact_id, dq.retention_record_id, dq.scheduled_by,
			   dq.reason, dq.scheduled_at, dq.executed_at, dq.status, dq.error_message,
			   dq.priority, a.name as artifact_name, a.type as artifact_type, a.size
		FROM deletion_queue dq
		LEFT JOIN artifacts a ON dq.artifact_id = a.artifact_id
		WHERE dq.tenant_id = $1
		  AND ($2 = '' OR dq.status = $2)
		ORDER BY dq.priority DESC, dq.scheduled_at ASC
		LIMIT $3 OFFSET $4`, tenantID, status, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("query deletion queue: %w", err)
	}
	defer rows.Close()

	var items []RetentionDeletionQueueItem
	for rows.Next() {
		var it RetentionDeletionQueueItem
		var st, errMsg, name, typ sql.NullString
		var priority, size sql.NullInt64
		if err := rows.Scan(&it.ID, &it.ArtifactID, &it.RetentionRecordID, &it.ScheduledBy, &it.Reason,
			&it.ScheduledAt, &it.ExecutedAt, &st, &errMsg, &priority, &name, &typ, &size); err != nil {
			return nil, 0, fmt.Errorf("scan deletion queue entry: %w", err)
		}
		it.Status, it.Error = st.String, errMsg.String
		it.ArtifactName, it.ArtifactType, it.ArtifactSize = name.String, typ.String, size.Int64
		it.Priority = int(priority.Int64)
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("read deletion queue: %w", err)
	}

	var total int
	if err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM deletion_queue WHERE tenant_id = $1 AND ($2 = '' OR status = $2)`,
		tenantID, status).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count deletion queue: %w", err)
	}
	return items, total, nil
}

// CancelDeletion cancels one of the tenant's pending deletions. It returns
// ErrNotFound when the tenant has no pending deletion with that ID.
func (r *RetentionRepository) CancelDeletion(ctx context.Context, tenantID, queueID uuid.UUID) error {
	if err := expectRow(r.db.ExecContext(ctx,
		`UPDATE deletion_queue SET status = 'cancelled', updated_at = CURRENT_TIMESTAMP WHERE queue_id = $1 AND tenant_id = $2 AND status = 'pending'`,
		queueID, tenantID)); err != nil {
		if errors.Is(err, ErrNotFound) {
			return err
		}
		return fmt.Errorf("cancel deletion: %w", err)
	}
	return nil
}
