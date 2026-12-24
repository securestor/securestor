package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/license"
)

// LicenseRepository reads the installation's license catalog, notifications
// and audit trail. These tables belong to the installation, not to a tenant:
// the queries are platform-wide by design and are filtered by license ID.
type LicenseRepository struct {
	db *sql.DB
}

func NewLicenseRepository(db *sql.DB) *LicenseRepository {
	return &LicenseRepository{db: db}
}

// licenseFeatureColumns is selected by both feature queries. Nullable text
// columns are coalesced so a feature without a description still scans.
const licenseFeatureColumns = `feature_id, feature_code, feature_name, feature_category, COALESCE(description, ''),
		available_in_community, available_in_professional, available_in_enterprise, available_in_ultimate,
		enabled, deprecated`

func scanLicenseFeature(row interface{ Scan(...interface{}) error }) (license.LicenseFeature, error) {
	var f license.LicenseFeature
	err := row.Scan(
		&f.FeatureID, &f.FeatureCode, &f.FeatureName,
		&f.FeatureCategory, &f.Description,
		&f.AvailableInCommunity, &f.AvailableInProfessional,
		&f.AvailableInEnterprise, &f.AvailableInUltimate,
		&f.Enabled, &f.Deprecated,
	)
	return f, err
}

// licenseFeatureCatalogQuery builds the enabled-features query, optionally
// limited to one category.
func licenseFeatureCatalogQuery(category string) (string, []interface{}) {
	query := `SELECT ` + licenseFeatureColumns + ` FROM license_features WHERE enabled = true`
	args := []interface{}{}
	if category != "" {
		args = append(args, category)
		query += " AND feature_category = $" + strconv.Itoa(len(args))
	}
	return query + " ORDER BY feature_category, feature_name", args
}

// ListFeatures returns the enabled features, optionally of one category.
func (r *LicenseRepository) ListFeatures(ctx context.Context, category string) ([]license.LicenseFeature, error) {
	query, args := licenseFeatureCatalogQuery(category)
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list license features: %w", err)
	}
	defer rows.Close()
	var out []license.LicenseFeature
	for rows.Next() {
		f, err := scanLicenseFeature(rows)
		if err != nil {
			return nil, fmt.Errorf("scan license feature: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list license features: %w", err)
	}
	return out, nil
}

// GetFeature returns one feature by code.
func (r *LicenseRepository) GetFeature(ctx context.Context, code string) (license.LicenseFeature, error) {
	f, err := scanLicenseFeature(r.db.QueryRowContext(ctx,
		`SELECT `+licenseFeatureColumns+` FROM license_features WHERE feature_code = $1`, code))
	if errors.Is(err, sql.ErrNoRows) {
		return f, ErrNotFound
	}
	if err != nil {
		return f, fmt.Errorf("get license feature: %w", err)
	}
	return f, nil
}

// licenseHistoryQuery appends the optional equality filter, the ordering and
// the limit to a query whose $1 is the license ID.
func licenseHistoryQuery(base, filterColumn, filterValue string, licenseID uuid.UUID, limit int) (string, []interface{}) {
	args := []interface{}{licenseID}
	query := base
	if filterValue != "" {
		args = append(args, filterValue)
		query += " AND " + filterColumn + " = $" + strconv.Itoa(len(args))
	}
	args = append(args, limit)
	query += " ORDER BY created_at DESC LIMIT $" + strconv.Itoa(len(args))
	return query, args
}

// ListNotifications returns the license's notifications, newest first,
// optionally of one status.
func (r *LicenseRepository) ListNotifications(ctx context.Context, licenseID uuid.UUID, status string, limit int) ([]license.LicenseNotification, error) {
	query, args := licenseHistoryQuery(`SELECT notification_id, license_id, notification_type, severity, title, message,
		status, sent_at, dismissed_at, created_at
		FROM license_notifications WHERE license_id = $1`, "status", status, licenseID, limit)
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list license notifications: %w", err)
	}
	defer rows.Close()
	var out []license.LicenseNotification
	for rows.Next() {
		var n license.LicenseNotification
		if err := rows.Scan(
			&n.NotificationID, &n.LicenseID, &n.NotificationType,
			&n.Severity, &n.Title, &n.Message,
			&n.Status, &n.SentAt, &n.DismissedAt, &n.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan license notification: %w", err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list license notifications: %w", err)
	}
	return out, nil
}

// DismissNotification marks one of the license's notifications dismissed.
// ErrNotFound means the license has no such notification.
func (r *LicenseRepository) DismissNotification(ctx context.Context, licenseID, notificationID uuid.UUID, by *uuid.UUID) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE license_notifications
		SET status = 'dismissed', dismissed_at = CURRENT_TIMESTAMP, dismissed_by = $3
		WHERE notification_id = $1 AND license_id = $2
	`, notificationID, licenseID, by)
	if err != nil {
		return fmt.Errorf("dismiss license notification: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListAuditEvents returns the installation's license changes, newest first,
// optionally of one event type. They cover every license used here, not only
// the current one: a replacement is what an auditor looks for.
func (r *LicenseRepository) ListAuditEvents(ctx context.Context, eventType string, limit int) ([]license.LicenseAuditEvent, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT a.audit_id, a.license_id, a.event_type, a.event_category, COALESCE(a.event_message, ''),
		       COALESCE(a.feature_code, ''), a.created_at, a.user_id, COALESCE(u.username, ''), COALESCE(a.ip_address, '')
		FROM license_audit_log a LEFT JOIN users u ON u.user_id = a.user_id
		WHERE $1 = '' OR a.event_type = $1 ORDER BY a.created_at DESC LIMIT $2`, eventType, limit)
	if err != nil {
		return nil, fmt.Errorf("list license audit events: %w", err)
	}
	defer rows.Close()
	out := []license.LicenseAuditEvent{}
	for rows.Next() {
		var e license.LicenseAuditEvent
		if err := rows.Scan(&e.AuditID, &e.LicenseID, &e.EventType, &e.EventCategory, &e.EventMessage,
			&e.FeatureCode, &e.CreatedAt, &e.UserID, &e.Username, &e.IPAddress); err != nil {
			return nil, fmt.Errorf("scan license audit event: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// LicenseRecord is a license that is or was in use here. It never carries the key.
type LicenseRecord struct {
	LicenseID     uuid.UUID  `json:"license_id"`
	CustomerName  string     `json:"customer_name"`
	FeatureTier   string     `json:"feature_tier"`
	Plan          string     `json:"plan"`
	Community     bool       `json:"community"`
	Status        string     `json:"status"`
	IssuedAt      time.Time  `json:"issued_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	ActivatedAt   *time.Time `json:"activated_at"`
	ActivatedBy   string     `json:"activated_by"`
	DeactivatedAt *time.Time `json:"deactivated_at"`
}

// History lists the licenses used on this installation, newest first.
func (r *LicenseRepository) History(ctx context.Context) ([]LicenseRecord, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT l.license_id, l.customer_name, l.feature_tier, l.license_key = $1, l.status, l.issued_at, l.expires_at,
		       l.activated_at, COALESCE(u.username, ''), l.superseded_at
		FROM licenses l LEFT JOIN users u ON u.user_id = l.activated_by
		ORDER BY l.activated_at DESC NULLS LAST, l.created_at DESC LIMIT 200`, license.CommunityKey)
	if err != nil {
		return nil, fmt.Errorf("license history: %w", err)
	}
	defer rows.Close()
	out := []LicenseRecord{}
	for rows.Next() {
		var l LicenseRecord
		if err := rows.Scan(&l.LicenseID, &l.CustomerName, &l.FeatureTier, &l.Community, &l.Status, &l.IssuedAt, &l.ExpiresAt,
			&l.ActivatedAt, &l.ActivatedBy, &l.DeactivatedAt); err != nil {
			return nil, fmt.Errorf("license history: %w", err)
		}
		l.Plan = license.PlanName(license.FeatureTier(l.FeatureTier))
		out = append(out, l)
	}
	return out, rows.Err()
}

// Username resolves who activated a license; empty when the account is gone.
func (r *LicenseRepository) Username(ctx context.Context, id *uuid.UUID) string {
	var name string
	if id != nil {
		_ = r.db.QueryRowContext(ctx, `SELECT username FROM users WHERE user_id = $1`, *id).Scan(&name)
	}
	return name
}
