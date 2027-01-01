package scanworkflow

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
)

// Trigger names, as stored on runs and in scan metadata.
const (
	TriggerSchedule          = "schedule"
	TriggerVulnerabilityData = "vulnerability_data"
	TriggerManual            = "manual"
)

// ErrBackpressure tells the runner the scan queue is full; the run stops and
// the remaining artifacts wait for the next one.
var ErrBackpressure = errors.New("scan queue is full")

// ErrNotEnabled is returned when a disabled workflow is asked to run.
var ErrNotEnabled = errors.New("workflow is disabled")

// Rescanner queues a system rescan of an artifact. queued is false when the
// artifact already has a scan waiting or running. It returns ErrBackpressure
// (or an error wrapping it) when the tenant's scan queue is full.
type Rescanner func(ctx context.Context, artifactID uuid.UUID, metadata map[string]interface{}) (queued bool, err error)

// VulnerabilityData reports when the scanners' vulnerability data was built.
type VulnerabilityData func() (built time.Time, ok bool)

// TriggerRun is one run of a workflow's trigger.
type TriggerRun struct {
	ID              uuid.UUID  `json:"id"`
	WorkflowVersion int        `json:"workflow_version"`
	Trigger         string     `json:"trigger"`
	StartedAt       time.Time  `json:"started_at"`
	FinishedAt      *time.Time `json:"finished_at,omitempty"`
	Candidates      int        `json:"candidates"`
	Queued          int        `json:"queued"`
	Skipped         int        `json:"skipped"`
	Status          string     `json:"status"`
	Detail          string     `json:"detail,omitempty"`
}

// Candidate is an artifact a trigger may rescan.
type Candidate struct {
	ID uuid.UUID
	Subject
}

// scanTypeSQL is models.Artifact.ScanType of the row a.
const scanTypeSQL = `(CASE WHEN a.metadata->>'oci_model' <> '' THEN 'model' ELSE a.type END)`

// Candidates lists the tenant's artifacts in scope that have no scan waiting
// or running, those scanned longest ago first, so runs capped by limit work
// through all of them over time.
func (s *Store) Candidates(ctx context.Context, tenantID uuid.UUID, scope Scope, latestOnly bool, limit int) ([]Candidate, error) {
	repos := make([]string, len(scope.RepositoryIDs))
	for i, id := range scope.RepositoryIDs {
		repos[i] = id.String()
	}
	out := []Candidate{}
	err := database.WithTenant(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT a.artifact_id, a.repository_id, a.name, `+scanTypeSQL+`, a.size,
			       COALESCE(a.metadata->>'original_filename', ''),
			       COALESCE((SELECT array_agg(t.tag) FROM artifact_tags t WHERE t.artifact_id = a.artifact_id), '{}')
			FROM artifacts a
			LEFT JOIN LATERAL (
				SELECT max(COALESCE(ss.completed_at, ss.created_at)) AS last_scan
				FROM security_scans ss
				WHERE ss.artifact_id = a.artifact_id AND ss.status IN ('completed', 'failed')
				  AND ss.scan_type <> 'sbom_recheck'
			) ls ON true
			WHERE a.tenant_id = $1
			  AND (cardinality($2::uuid[]) = 0 OR a.repository_id = ANY($2::uuid[]))
			  AND (cardinality($3::text[]) = 0 OR lower(`+scanTypeSQL+`) = ANY($3::text[]))
			  AND (cardinality($4::text[]) = 0 OR EXISTS (
			       SELECT 1 FROM artifact_tags t WHERE t.artifact_id = a.artifact_id AND lower(t.tag) = ANY($4::text[])))
			  AND NOT EXISTS (SELECT 1 FROM security_scans r
			                  WHERE r.artifact_id = a.artifact_id AND r.status IN ('initiated', 'pending', 'running'))
			  AND ($5::boolean = false OR NOT EXISTS (
			       SELECT 1 FROM artifacts n
			       WHERE n.tenant_id = a.tenant_id AND n.repository_id = a.repository_id
			         AND n.name = a.name AND n.created_at > a.created_at))
			ORDER BY ls.last_scan ASC NULLS FIRST, a.artifact_id
			LIMIT $6`,
			tenantID, pq.Array(repos), pq.Array(scope.ArtifactTypes), pq.Array(scope.Tags), latestOnly, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				c        Candidate
				name     string
				filename string
				tags     []string
			)
			if err := rows.Scan(&c.ID, &c.RepositoryID, &name, &c.Type, &c.SizeBytes, &filename, pq.Array(&tags)); err != nil {
				return err
			}
			if filename == "" {
				filename = name
			}
			c.Filename, c.Tags = filename, tags
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("list trigger candidates: %w", err)
	}
	return out, nil
}

func (s *Store) startRun(ctx context.Context, w Workflow, trigger string) (uuid.UUID, error) {
	var id uuid.UUID
	err := database.WithTenant(ctx, s.db, w.TenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO scan_workflow_trigger_runs (workflow_id, tenant_id, workflow_version, trigger)
			VALUES ($1, $2, $3, $4) RETURNING run_id`, w.ID, w.TenantID, w.Version, trigger).Scan(&id)
	})
	return id, err
}

func (s *Store) finishRun(ctx context.Context, tenantID, runID uuid.UUID, r TriggerRun) error {
	return database.WithTenant(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE scan_workflow_trigger_runs
			SET finished_at = NOW(), candidates = $3, queued = $4, skipped = $5, status = $6, detail = $7
			WHERE tenant_id = $1 AND run_id = $2`,
			tenantID, runID, r.Candidates, r.Queued, r.Skipped, r.Status, r.Detail)
		return err
	})
}

// Runs lists a workflow's trigger runs, newest first.
func (s *Store) Runs(ctx context.Context, tenantID, workflowID uuid.UUID, limit int) ([]TriggerRun, error) {
	out := []TriggerRun{}
	err := database.WithTenant(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT run_id, workflow_version, trigger, started_at, finished_at,
				candidates, queued, skipped, status, detail
			FROM scan_workflow_trigger_runs WHERE tenant_id = $1 AND workflow_id = $2
			ORDER BY started_at DESC LIMIT $3`, tenantID, workflowID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r TriggerRun
			var finished sql.NullTime
			if err := rows.Scan(&r.ID, &r.WorkflowVersion, &r.Trigger, &r.StartedAt, &finished,
				&r.Candidates, &r.Queued, &r.Skipped, &r.Status, &r.Detail); err != nil {
				return err
			}
			if finished.Valid {
				r.FinishedAt = &finished.Time
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("list trigger runs: %w", err)
	}
	return out, nil
}

type claimed struct {
	workflowID, tenantID uuid.UUID
	triggers             Triggers
	previous             sql.NullTime
}

// claimScheduled takes up to limit workflows whose schedule is due and moves
// their next run forward, in one transaction across tenants. Rows locked by
// another replica are skipped.
func (s *Store) claimScheduled(ctx context.Context, now time.Time, limit int) ([]claimed, error) {
	var out []claimed
	err := s.acrossTenants(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT workflow_id, tenant_id, triggers FROM scan_workflows
			WHERE enabled AND next_scheduled_at IS NOT NULL AND next_scheduled_at <= $1
			ORDER BY next_scheduled_at LIMIT $2 FOR UPDATE SKIP LOCKED`, now, limit)
		if err != nil {
			return err
		}
		for rows.Next() {
			var c claimed
			var raw []byte
			if err := rows.Scan(&c.workflowID, &c.tenantID, &raw); err != nil {
				rows.Close()
				return err
			}
			if err := jsonUnmarshal(raw, &c.triggers); err != nil {
				rows.Close()
				return err
			}
			out = append(out, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, c := range out {
			next := sql.NullTime{}
			if t := c.triggers.NextRun(now); !t.IsZero() {
				next = sql.NullTime{Time: t, Valid: true}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE scan_workflows SET next_scheduled_at = $2 WHERE workflow_id = $1`,
				c.workflowID, next); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// claimVulnerabilityData records that the workflows watching for new
// vulnerability data have seen the data built at built, and returns them with
// the build time they had seen before. A workflow that had seen none only
// records it: there is nothing to compare against.
func (s *Store) claimVulnerabilityData(ctx context.Context, built time.Time, limit int) ([]claimed, error) {
	var out []claimed
	err := s.acrossTenants(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			WITH due AS (
				SELECT workflow_id, vulnerability_data_at AS previous FROM scan_workflows
				WHERE enabled AND (triggers->>'on_new_vulnerability_data')::boolean IS TRUE
				  AND (vulnerability_data_at IS NULL OR vulnerability_data_at < $1)
				LIMIT $2 FOR UPDATE SKIP LOCKED)
			UPDATE scan_workflows w SET vulnerability_data_at = $1
			FROM due WHERE w.workflow_id = due.workflow_id
			RETURNING w.workflow_id, w.tenant_id, due.previous`, built, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c claimed
			if err := rows.Scan(&c.workflowID, &c.tenantID, &c.previous); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// acrossTenants runs fn in a transaction that sees every tenant's rows.
func (s *Store) acrossTenants(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := database.BypassTenantScope(ctx, tx); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// runnerLockKey is the advisory lock that keeps trigger runs on one replica.
const runnerLockKey int64 = 0x53574654 // "SWFT"

// Runner fires workflow triggers: schedules, and new vulnerability data.
type Runner struct {
	db       *sql.DB
	store    *Store
	rescan   Rescanner
	vulnData VulnerabilityData
	maintain func()
	every    time.Duration
	now      func() time.Time
}

// NewRunner creates a Runner. vulnData and maintain may be nil.
func NewRunner(db *sql.DB, store *Store, rescan Rescanner, vulnData VulnerabilityData, maintain func()) *Runner {
	return &Runner{db: db, store: store, rescan: rescan, vulnData: vulnData, maintain: maintain, every: time.Minute, now: time.Now}
}

// Run checks triggers every minute until ctx ends. Only the replica holding
// the advisory lock works; the others wait for their turn.
func (r *Runner) Run(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(45 * time.Second): // let the server finish starting
	}
	ticker := time.NewTicker(r.every)
	defer ticker.Stop()
	for {
		if r.maintain != nil {
			r.maintain()
		}
		r.withLock(ctx, r.Tick)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *Runner) withLock(ctx context.Context, fn func(context.Context)) {
	conn, err := r.db.Conn(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "workflow triggers skipped: no database connection", "component", "workflow-triggers", "error", err)
		return
	}
	defer conn.Close()
	var got bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, runnerLockKey).Scan(&got); err != nil || !got {
		return
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, runnerLockKey)
	}()
	fn(ctx)
}

// Tick runs the triggers that are due now.
func (r *Runner) Tick(ctx context.Context) {
	due, err := r.store.claimScheduled(ctx, r.now(), 20)
	if err != nil {
		slog.ErrorContext(ctx, "claiming scheduled workflows failed", "component", "workflow-triggers", "error", err)
	}
	for _, c := range due {
		r.runLogged(ctx, c.tenantID, c.workflowID, TriggerSchedule, nil)
	}

	if r.vulnData == nil {
		return
	}
	built, ok := r.vulnData()
	if !ok {
		return
	}
	updated, err := r.store.claimVulnerabilityData(ctx, built, 50)
	if err != nil {
		slog.ErrorContext(ctx, "claiming workflows for new vulnerability data failed", "component", "workflow-triggers", "error", err)
		return
	}
	for _, c := range updated {
		if !c.previous.Valid {
			continue // first data this workflow has seen: nothing new to rescan for
		}
		r.runLogged(ctx, c.tenantID, c.workflowID, TriggerVulnerabilityData, map[string]interface{}{
			"vulnerability_data_built_at": built.Format(time.RFC3339),
		})
	}
}

func (r *Runner) runLogged(ctx context.Context, tenantID, workflowID uuid.UUID, trigger string, extra map[string]interface{}) {
	run, err := r.RunWorkflow(ctx, tenantID, workflowID, trigger, extra)
	if err != nil && !errors.Is(err, ErrNotEnabled) {
		slog.ErrorContext(ctx, "workflow trigger run failed", "component", "workflow-triggers",
			"tenant_id", tenantID, "workflow_id", workflowID, "trigger", trigger, "error", err)
		return
	}
	slog.InfoContext(ctx, "workflow trigger ran", "component", "workflow-triggers", "tenant_id", tenantID,
		"workflow_id", workflowID, "trigger", trigger, "queued", run.Queued, "skipped", run.Skipped, "status", run.Status)
}

// RunWorkflow rescans the artifacts a workflow covers: those in its scope for
// which it is the workflow scans choose, up to its per-run limit.
func (r *Runner) RunWorkflow(ctx context.Context, tenantID, workflowID uuid.UUID, trigger string, extra map[string]interface{}) (TriggerRun, error) {
	run := TriggerRun{Trigger: trigger, StartedAt: r.now(), Status: "completed"}
	w, err := r.store.Get(ctx, tenantID, workflowID)
	if err != nil {
		return run, err
	}
	if !w.Enabled {
		return run, ErrNotEnabled
	}
	run.WorkflowVersion = w.Version
	runID, err := r.store.startRun(ctx, w, trigger)
	if err != nil {
		return run, fmt.Errorf("record trigger run: %w", err)
	}
	run.ID = runID

	enabled, err := r.store.ListEnabled(ctx, tenantID)
	if err == nil {
		var candidates []Candidate
		candidates, err = r.store.Candidates(ctx, tenantID, w.Scope, w.Triggers.LatestVersionsOnly, w.Triggers.MaxArtifactsPerRun)
		if err == nil {
			r.rescanAll(ctx, w, enabled, candidates, trigger, extra, &run)
		}
	}
	if err != nil {
		run.Status, run.Detail = "failed", "could not list the workflow's artifacts"
		slog.ErrorContext(ctx, "workflow trigger run failed", "component", "workflow-triggers", "workflow_id", w.ID, "error", err)
	}
	if ferr := r.store.finishRun(context.WithoutCancel(ctx), tenantID, runID, run); ferr != nil {
		slog.ErrorContext(ctx, "recording trigger run failed", "component", "workflow-triggers", "run_id", runID, "error", ferr)
	}
	return run, err
}

func (r *Runner) rescanAll(ctx context.Context, w Workflow, enabled []Workflow, candidates []Candidate,
	trigger string, extra map[string]interface{}, run *TriggerRun) {
	run.Candidates = len(candidates)
	var problems []string
	for i, c := range candidates {
		if chosen := Select(enabled, c.Subject); chosen == nil || chosen.ID != w.ID {
			run.Skipped++ // another workflow covers it
			continue
		}
		meta := map[string]interface{}{"trigger": "workflow_" + trigger, "trigger_workflow_id": w.ID, "trigger_run_id": run.ID.String()}
		for k, v := range extra {
			meta[k] = v
		}
		queued, err := r.rescan(ctx, c.ID, meta)
		switch {
		case errors.Is(err, ErrBackpressure):
			run.Status = "partial"
			run.Skipped += len(candidates) - i
			problems = append(problems, "the scan queue is full; the rest wait for the next run")
			run.Detail = strings.Join(problems, "; ")
			return
		case err != nil:
			run.Skipped++
			if len(problems) < 3 {
				problems = append(problems, "an artifact could not be queued")
			}
			slog.WarnContext(ctx, "trigger rescan not queued", "component", "workflow-triggers", "artifact_id", c.ID, "error", err)
		case queued:
			run.Queued++
		default:
			run.Skipped++ // a scan is already waiting or running
		}
		if ctx.Err() != nil {
			run.Status, run.Skipped = "partial", run.Skipped+len(candidates)-i-1
			problems = append(problems, "stopped before every artifact was queued")
			break
		}
	}
	if len(problems) > 0 {
		run.Detail = strings.Join(problems, "; ")
		if run.Status == "completed" && run.Queued == 0 && run.Candidates > 0 && run.Skipped == run.Candidates {
			run.Status = "partial"
		}
	}
}

func jsonUnmarshal(raw []byte, v any) error {
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, v)
}
