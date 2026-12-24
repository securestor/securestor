package repository

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// WorkflowRepository reads scan-workflow execution history: the
// security_scans rows whose metadata names the workflow that ran
// (idx_security_scans_workflow).
type WorkflowRepository struct {
	db *sql.DB
}

func NewWorkflowRepository(db *sql.DB) *WorkflowRepository {
	return &WorkflowRepository{db: db}
}

// WorkflowRunStats summarises a workflow's runs in one tenant.
type WorkflowRunStats struct {
	TotalRuns     int64
	CompletedRuns int64
	FailedRuns    int64
	AvgDuration   sql.NullFloat64 // seconds, completed runs only
	LastRun       sql.NullTime
}

// RunStats counts the tenant's runs of a workflow started at or after since.
func (r *WorkflowRepository) RunStats(ctx context.Context, tenantID uuid.UUID, workflowID string, since time.Time) (WorkflowRunStats, error) {
	var s WorkflowRunStats
	err := r.db.QueryRowContext(ctx, `
		SELECT 
			COUNT(*) as total_runs,
			COUNT(CASE WHEN status = 'completed' THEN 1 END) as completed_runs,
			COUNT(CASE WHEN status = 'failed' THEN 1 END) as failed_runs,
			AVG(CASE WHEN duration IS NOT NULL AND status = 'completed' THEN duration ELSE NULL END) as avg_duration,
			MAX(completed_at) as last_run_time
		FROM security_scans
		WHERE tenant_id = $3
			AND metadata ? 'workflow_id'
			AND metadata->>'workflow_id' = $1
			AND started_at >= $2
	`, workflowID, since, tenantID).Scan(&s.TotalRuns, &s.CompletedRuns, &s.FailedRuns, &s.AvgDuration, &s.LastRun)
	if err != nil {
		return s, fmt.Errorf("query workflow statistics: %w", err)
	}
	return s, nil
}
