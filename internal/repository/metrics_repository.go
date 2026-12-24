package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// MetricsRepository reads the monitoring dashboard's data. Cache statistics,
// performance metrics and system alerts are platform-wide tables with no
// tenant column; repository health is per tenant.
type MetricsRepository struct {
	db *sql.DB
}

func NewMetricsRepository(db *sql.DB) *MetricsRepository {
	return &MetricsRepository{db: db}
}

// CacheTierStats is one cache tier's hits, misses and average latency.
type CacheTierStats struct {
	Hits, Misses int64
	AvgLatencyMs float64
}

// CacheStats sums cache statistics for tiers L1, L2 and L3.
type CacheStats struct {
	L1, L2, L3 CacheTierStats
}

// CacheStatsSince sums cache statistics recorded since the given time
// (platform-wide).
func (r *MetricsRepository) CacheStatsSince(ctx context.Context, since time.Time) (CacheStats, error) {
	var l1Hits, l1Misses, l2Hits, l2Misses, l3Hits, l3Misses sql.NullInt64
	var l1Size, l2Size, l3Size, l1Latency, l2Latency, l3Latency sql.NullFloat64
	err := r.db.QueryRowContext(ctx, `
		SELECT
			SUM(l1_hits) as l1_hits,
			SUM(l1_misses) as l1_misses,
			SUM(l2_hits) as l2_hits,
			SUM(l2_misses) as l2_misses,
			SUM(l3_hits) as l3_hits,
			SUM(l3_misses) as l3_misses,
			AVG(l1_size_mb) as l1_avg_size,
			AVG(l2_size_gb) as l2_avg_size,
			AVG(l3_size_gb) as l3_avg_size,
			AVG(l1_latency_ms) as l1_avg_latency,
			AVG(l2_latency_ms) as l2_avg_latency,
			AVG(l3_latency_ms) as l3_avg_latency
		FROM cache_statistics
		WHERE timestamp >= $1
	`, since).Scan(
		&l1Hits, &l1Misses, &l2Hits, &l2Misses, &l3Hits, &l3Misses,
		&l1Size, &l2Size, &l3Size, &l1Latency, &l2Latency, &l3Latency,
	)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return CacheStats{}, fmt.Errorf("cache statistics: %w", err)
	}
	return CacheStats{
		L1: CacheTierStats{l1Hits.Int64, l1Misses.Int64, l1Latency.Float64},
		L2: CacheTierStats{l2Hits.Int64, l2Misses.Int64, l2Latency.Float64},
		L3: CacheTierStats{l3Hits.Int64, l3Misses.Int64, l3Latency.Float64},
	}, nil
}

// PerformanceStats summarizes request performance over a period.
type PerformanceStats struct {
	AvgRequests, AvgErrors     float64
	P50Ms, P95Ms, P99Ms, MaxMs float64
	TotalBandwidthMB           float64
}

// PerformanceStatsSince summarizes performance metrics recorded since the
// given time (platform-wide).
func (r *MetricsRepository) PerformanceStatsSince(ctx context.Context, since time.Time) (PerformanceStats, error) {
	var avgRequests, avgErrors, p50, p95, p99, maxResponseTime, totalBandwidth sql.NullFloat64
	err := r.db.QueryRowContext(ctx, `
		SELECT
			AVG(request_count) as avg_requests,
			AVG(error_count) as avg_errors,
			PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY response_time_ms) as p50_response_time,
			PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY response_time_ms) as p95_response_time,
			PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY response_time_ms) as p99_response_time,
			MAX(response_time_ms) as max_response_time,
			SUM(bandwidth_mb) as total_bandwidth
		FROM performance_metrics
		WHERE timestamp >= $1
	`, since).Scan(&avgRequests, &avgErrors, &p50, &p95, &p99, &maxResponseTime, &totalBandwidth)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return PerformanceStats{}, fmt.Errorf("performance metrics: %w", err)
	}
	return PerformanceStats{
		AvgRequests:      avgRequests.Float64,
		AvgErrors:        avgErrors.Float64,
		P50Ms:            p50.Float64,
		P95Ms:            p95.Float64,
		P99Ms:            p99.Float64,
		MaxMs:            maxResponseTime.Float64,
		TotalBandwidthMB: totalBandwidth.Float64,
	}, nil
}

// RepositoryHealthRow is one repository on the health page.
type RepositoryHealthRow struct {
	ID, Name, Type, Status string
	LastCheck              time.Time
	ResponseTime           int
	ErrorCount             int
}

// RepositoryHealth lists up to 100 of the tenant's repositories by name.
func (r *MetricsRepository) RepositoryHealth(ctx context.Context, tenantID uuid.UUID) ([]RepositoryHealthRow, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT
			r.repository_id::text,
			r.name,
			r.type,
			COALESCE(r.status, '') as status,
			NOW() as last_check,
			0 as response_time,
			0 as error_count
		FROM repositories r
		WHERE r.tenant_id = $1
		ORDER BY r.name
		LIMIT 100
	`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("repository health: %w", err)
	}
	defer rows.Close()
	out := []RepositoryHealthRow{}
	for rows.Next() {
		var h RepositoryHealthRow
		if err := rows.Scan(&h.ID, &h.Name, &h.Type, &h.Status, &h.LastCheck, &h.ResponseTime, &h.ErrorCount); err != nil {
			return nil, fmt.Errorf("repository health: scan: %w", err)
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("repository health: %w", err)
	}
	return out, nil
}

// SystemAlert is one row of system_alerts.
type SystemAlert struct {
	ID, AlertType, Severity, Message string
	RepositoryID                     sql.NullString
	CreatedAt                        time.Time
	ResolvedAt                       sql.NullTime
	Metadata                         sql.NullString
}

// SystemAlertsByStatus returns the newest 100 alerts in a status
// (platform-wide).
func (r *MetricsRepository) SystemAlertsByStatus(ctx context.Context, status string) ([]SystemAlert, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT
			id::text,
			alert_type,
			severity,
			message,
			repository_id::text,
			COALESCE(created_at, NOW()),
			resolved_at,
			metadata
		FROM system_alerts
		WHERE status = $1
		ORDER BY created_at DESC
		LIMIT 100
	`, status)
	if err != nil {
		return nil, fmt.Errorf("system alerts: %w", err)
	}
	defer rows.Close()
	out := []SystemAlert{}
	for rows.Next() {
		var a SystemAlert
		if err := rows.Scan(&a.ID, &a.AlertType, &a.Severity, &a.Message, &a.RepositoryID, &a.CreatedAt, &a.ResolvedAt, &a.Metadata); err != nil {
			return nil, fmt.Errorf("system alerts: scan: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("system alerts: %w", err)
	}
	return out, nil
}
