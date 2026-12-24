package repository

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// SecurityToolsRepository reads how a tenant's scans used the installed
// scanners, from the plan every scan records in its metadata.
type SecurityToolsRepository struct {
	db *sql.DB
}

func NewSecurityToolsRepository(db *sql.DB) *SecurityToolsRepository {
	return &SecurityToolsRepository{db: db}
}

// ScannerUsage counts the finished scans that used a scanner.
type ScannerUsage struct {
	Scans     int64
	ScansDay  int64 // in the last 24 hours
	LastUsage time.Time
}

// ScanTotals summarises the tenant's finished scans.
type ScanTotals struct {
	Scans              int64
	ScansDay           int64           // in the last 24 hours
	AvgDurationSeconds sql.NullFloat64 // completed scans only
}

// ScannerUsageSince returns the usage of each scanner, by name, for scans
// started at or after since.
func (r *SecurityToolsRepository) ScannerUsageSince(ctx context.Context, tenantID uuid.UUID, since, now time.Time) (map[string]ScannerUsage, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT step->>'scanner', COUNT(*), COUNT(*) FILTER (WHERE s.started_at >= $3), MAX(s.started_at)
		FROM security_scans s
		CROSS JOIN LATERAL jsonb_array_elements(
			CASE WHEN jsonb_typeof(s.metadata->'workflow_steps') = 'array'
				THEN s.metadata->'workflow_steps' ELSE '[]'::jsonb END) AS step
		WHERE s.tenant_id = $1
			AND s.metadata ? 'workflow_id'
			AND s.started_at >= $2
			AND s.status IN ('completed', 'failed')
			AND step->>'outcome' = 'run'
			AND step->>'scanner' IS NOT NULL
		GROUP BY 1`, tenantID, since, now.Add(-24*time.Hour))
	if err != nil {
		return nil, fmt.Errorf("query scanner usage: %w", err)
	}
	defer rows.Close()
	out := map[string]ScannerUsage{}
	for rows.Next() {
		var name string
		var u ScannerUsage
		if err := rows.Scan(&name, &u.Scans, &u.ScansDay, &u.LastUsage); err != nil {
			return nil, fmt.Errorf("read scanner usage: %w", err)
		}
		out[name] = u
	}
	return out, rows.Err()
}

// ScanTotalsSince counts the tenant's scans started at or after since.
func (r *SecurityToolsRepository) ScanTotalsSince(ctx context.Context, tenantID uuid.UUID, since, now time.Time) (ScanTotals, error) {
	var t ScanTotals
	err := r.db.QueryRowContext(ctx, `
		SELECT COUNT(*), COUNT(*) FILTER (WHERE started_at >= $3), AVG(duration) FILTER (WHERE status = 'completed')
		FROM security_scans
		WHERE tenant_id = $1 AND started_at >= $2 AND status IN ('completed', 'failed')`,
		tenantID, since, now.Add(-24*time.Hour)).Scan(&t.Scans, &t.ScansDay, &t.AvgDurationSeconds)
	if err != nil {
		return t, fmt.Errorf("query scan totals: %w", err)
	}
	return t, nil
}
