package license

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

const (
	gib = int64(1) << 30
	// meterEvery is how often usage is counted. Replicas share the result:
	// whichever refreshes first counts, the others read it.
	meterEvery = 5 * time.Minute
	// meterTimeout bounds one count.
	meterTimeout = 2 * time.Minute
	// usageHistoryDays is how long daily usage is kept (two yearly terms).
	usageHistoryDays = 760
)

// UsageMeter counts what the installation uses against the license's limits.
type UsageMeter struct {
	db *sql.DB
}

// NewUsageMeter creates a new usage meter
func NewUsageMeter(db *sql.DB) *UsageMeter {
	return &UsageMeter{db: db}
}

func meterContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(database.WithSystemScope(context.Background()), meterTimeout)
}

// InitializeMetrics creates a license's usage row and counts at once.
func (m *UsageMeter) InitializeMetrics(licenseID uuid.UUID) error {
	ctx, cancel := meterContext()
	defer cancel()
	if _, err := m.db.ExecContext(ctx, `INSERT INTO license_usage_metrics (license_id) VALUES ($1) ON CONFLICT (license_id) DO NOTHING`, licenseID); err != nil {
		return fmt.Errorf("failed to initialize metrics: %w", err)
	}
	return m.count(ctx, licenseID)
}

// CalculateUsage counts again unless a replica did so in this interval. The
// first count of a day, and of an upgraded installation, is never put off.
func (m *UsageMeter) CalculateUsage(licenseID uuid.UUID) error {
	ctx, cancel := meterContext()
	defer cancel()
	var due bool
	err := m.db.QueryRowContext(ctx, `SELECT last_calculated_at < CURRENT_TIMESTAMP - make_interval(secs => $2)
		OR NOT EXISTS (SELECT 1 FROM license_usage_daily WHERE day = CURRENT_DATE) FROM license_usage_metrics WHERE license_id = $1`,
		licenseID, (meterEvery * 9 / 10).Seconds()).Scan(&due)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return m.InitializeMetrics(licenseID)
	case err != nil:
		return fmt.Errorf("read last usage count: %w", err)
	case !due:
		return nil
	}
	return m.count(ctx, licenseID)
}

// count measures usage and records it with the peaks and the day's highest
// values. A failed count changes nothing: usage must never drop to zero, and
// so lift a limit, because of an error.
func (m *UsageMeter) count(ctx context.Context, licenseID uuid.UUID) error {
	var u UsageMetrics
	err := m.db.QueryRowContext(ctx, `
		SELECT (SELECT COUNT(*) FROM tenants WHERE is_active),
		       (SELECT GREATEST(COUNT(*), 1) FROM cluster_nodes WHERE last_heartbeat > now() - interval '2 minutes'),
		       (SELECT COUNT(*) FROM users WHERE is_active AND NOT is_service_account),
		       (SELECT COUNT(*) FROM repositories),
		       a.n, a.bytes
		FROM (SELECT COUNT(*) AS n, COALESCE(SUM(size), 0)::bigint AS bytes FROM artifacts) a`).
		Scan(&u.CurrentTenants, &u.CurrentNodes, &u.CurrentUsers, &u.CurrentRepositories, &u.CurrentArtifacts, &u.CurrentStorageBytes)
	if err != nil {
		return fmt.Errorf("count usage: %w", err)
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("record usage: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
		UPDATE license_usage_metrics SET
			current_tenants = $2, peak_tenants = GREATEST(peak_tenants, $2),
			current_nodes = $3, peak_nodes = GREATEST(peak_nodes, $3),
			current_users = $4, peak_users = GREATEST(peak_users, $4),
			current_repositories = $5, peak_repositories = GREATEST(peak_repositories, $5),
			current_artifacts = $6, peak_artifacts = GREATEST(peak_artifacts, $6),
			current_storage_bytes = $7, peak_storage_bytes = GREATEST(peak_storage_bytes, $7),
			current_storage_gb = $8, peak_storage_gb = GREATEST(peak_storage_gb, $8),
			last_calculated_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
		WHERE license_id = $1`,
		licenseID, u.CurrentTenants, u.CurrentNodes, u.CurrentUsers, u.CurrentRepositories,
		u.CurrentArtifacts, u.CurrentStorageBytes, u.CurrentStorageBytes/gib); err != nil {
		return fmt.Errorf("record usage: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO license_usage_daily AS d (day, license_id, tenants, nodes, users, repositories, artifacts, storage_bytes)
		VALUES (CURRENT_DATE, $1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (day) DO UPDATE SET license_id = EXCLUDED.license_id,
			tenants = GREATEST(d.tenants, EXCLUDED.tenants), nodes = GREATEST(d.nodes, EXCLUDED.nodes),
			users = GREATEST(d.users, EXCLUDED.users), repositories = GREATEST(d.repositories, EXCLUDED.repositories),
			artifacts = GREATEST(d.artifacts, EXCLUDED.artifacts), storage_bytes = GREATEST(d.storage_bytes, EXCLUDED.storage_bytes)`,
		licenseID, u.CurrentTenants, u.CurrentNodes, u.CurrentUsers, u.CurrentRepositories, u.CurrentArtifacts, u.CurrentStorageBytes); err != nil {
		return fmt.Errorf("record daily usage: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM license_usage_daily WHERE day < CURRENT_DATE - $1::int`, usageHistoryDays); err != nil {
		return fmt.Errorf("trim daily usage: %w", err)
	}
	return tx.Commit()
}

// GetMetrics returns the last count.
func (m *UsageMeter) GetMetrics(licenseID uuid.UUID) (*UsageMetrics, error) {
	ctx, cancel := meterContext()
	defer cancel()
	metrics, err := m.read(ctx, licenseID)
	if errors.Is(err, sql.ErrNoRows) {
		if err := m.InitializeMetrics(licenseID); err != nil {
			return nil, err
		}
		metrics, err = m.read(ctx, licenseID)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get metrics: %w", err)
	}
	return metrics, nil
}

func (m *UsageMeter) read(ctx context.Context, licenseID uuid.UUID) (*UsageMetrics, error) {
	var u UsageMetrics
	err := m.db.QueryRowContext(ctx, `
		SELECT license_id, current_tenants, current_nodes, current_storage_gb, current_storage_bytes, current_artifacts,
		       current_users, current_repositories, peak_tenants, peak_nodes, peak_storage_gb, peak_storage_bytes,
		       peak_artifacts, peak_users, peak_repositories, last_calculated_at
		FROM license_usage_metrics WHERE license_id = $1`, licenseID).Scan(
		&u.LicenseID, &u.CurrentTenants, &u.CurrentNodes, &u.CurrentStorageGB, &u.CurrentStorageBytes, &u.CurrentArtifacts,
		&u.CurrentUsers, &u.CurrentRepositories, &u.PeakTenants, &u.PeakNodes, &u.PeakStorageGB, &u.PeakStorageBytes,
		&u.PeakArtifacts, &u.PeakUsers, &u.PeakRepositories, &u.LastCalculatedAt)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// warn raises notifications for limits that are close or passed: one a day
// for a passed limit, one a month for a limit that is close.
func (m *UsageMeter) warn(licenseID uuid.UUID, items []UsageItem) {
	now := time.Now().UTC()
	for _, it := range items {
		if it.Limit == nil || it.State == UsageOK {
			continue
		}
		label := resourceLabel(it.Resource)
		title, kind, key := "License limit close: "+label, "limit_near", "near:"+it.Resource+":"+now.Format("2006-01")
		message := fmt.Sprintf("%d of %d %s are in use.", it.Current, *it.Limit, label)
		severity := "info"
		if it.State != UsageNear {
			title, kind, severity = "License limit reached: "+label, "limit_warning", "warning"
			key = "limit:" + it.Resource + ":" + now.Format("2006-01-02")
			if it.Enforced {
				message += " New ones are refused until the license is extended or usage goes down."
			} else {
				message += " Nothing is blocked; the difference is settled when the license is renewed."
			}
		}
		if err := insertNotification(m.db, licenseID, kind, severity, title, message, key); err != nil {
			slog.Error("Failed to create limit notification", "component", "license", "error", err)
		}
	}
}

// UsageDay is the highest usage of one day.
type UsageDay struct {
	Day          string     `json:"day"`
	LicenseID    *uuid.UUID `json:"license_id,omitempty"`
	Tenants      int64      `json:"tenants"`
	Users        int64      `json:"users"`
	Repositories int64      `json:"repositories"`
	Artifacts    int64      `json:"artifacts"`
	StorageBytes int64      `json:"storage_bytes"`
	Nodes        int64      `json:"nodes"`
}

// History returns the last days of usage, oldest first.
func (m *UsageMeter) History(ctx context.Context, days int) ([]UsageDay, error) {
	rows, err := m.db.QueryContext(database.WithSystemScope(ctx), `
		SELECT to_char(day, 'YYYY-MM-DD'), license_id, tenants, users, repositories, artifacts, storage_bytes, nodes
		FROM license_usage_daily WHERE day > CURRENT_DATE - $1::int ORDER BY day`, days)
	if err != nil {
		return nil, fmt.Errorf("usage history: %w", err)
	}
	defer rows.Close()
	out := []UsageDay{}
	for rows.Next() {
		var d UsageDay
		var id uuid.NullUUID
		if err := rows.Scan(&d.Day, &id, &d.Tenants, &d.Users, &d.Repositories, &d.Artifacts, &d.StorageBytes, &d.Nodes); err != nil {
			return nil, fmt.Errorf("usage history: %w", err)
		}
		if id.Valid {
			d.LicenseID = &id.UUID
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func calculatePercentage(current int64, maximum *int64) *float64 {
	if maximum == nil || *maximum == 0 {
		return nil
	}
	percent := (float64(current) / float64(*maximum)) * 100.0
	return &percent
}
