package service

// Scan queue: a bounded pool of scan workers on every replica, fed from a
// durable queue in PostgreSQL (the scan_jobs table).
//
//   - Bounded: each replica runs SCAN_WORKERS workers (default
//     SCAN_CONCURRENCY, which defaults to half the CPUs, at least 2). Requests
//     never start goroutines per scan; they insert a row and return.
//   - Shared: workers on all replicas claim jobs with FOR UPDATE SKIP LOCKED,
//     so a burst of scans spreads over the cluster and no job runs twice.
//     Claims for the same tenant take turns, so its running limit holds.
//   - Durable: a claimed job carries a lease that its worker renews while it
//     scans. If the replica dies, the lease runs out and another worker claims
//     the job again, up to max_attempts times. On an orderly stop, running
//     scans get SCAN_DRAIN_SECONDS to finish and are then handed back to the
//     queue rather than failed.
//   - Fair: no tenant holds more than SCAN_TENANT_MAX_RUNNING workers across
//     the cluster, and no tenant may queue more than SCAN_QUEUE_MAX_PER_TENANT
//     scans (ErrScanQueueFull), so one tenant's bulk scan cannot starve the rest.
//
// A scan that fails on its own (unreadable content, a scanner error) is not
// retried: it ends as failed, as before. Only lost workers cause retries.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/metrics"
	"github.com/securestor/securestor/internal/models"
)

// ErrScanQueueFull is returned when a tenant already has the maximum number
// of scans waiting.
var ErrScanQueueFull = errors.New("too many scans are waiting for this tenant; try again later")

const (
	scanLease          = 2 * time.Minute
	scanLeaseRenew     = 30 * time.Second
	defaultScanTimeout = 30 * time.Minute

	// scanClaimLockClass is the first key of the per-tenant claim lock, in the
	// two-key advisory lock form (package leader uses 0x5353).
	scanClaimLockClass = 0x5351 // "SQ"
	// scanClaimRetry is the wait after finding only tenants that other workers
	// were claiming for. A claim takes a few milliseconds.
	scanClaimRetry = 25 * time.Millisecond
)

// ScanQueueConfig sets the queue's limits. Zero values take the defaults
// described in the package comment.
type ScanQueueConfig struct {
	Workers            int
	TenantMaxRunning   int
	MaxQueuedPerTenant int
	PollInterval       time.Duration
	Drain              time.Duration
}

// ScanQueueConfigFromEnv reads SCAN_WORKERS, SCAN_TENANT_MAX_RUNNING,
// SCAN_QUEUE_MAX_PER_TENANT, SCAN_POLL_SECONDS and SCAN_DRAIN_SECONDS.
func ScanQueueConfigFromEnv() ScanQueueConfig {
	num := func(name string) int {
		v, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name)))
		if err != nil || v < 0 {
			return 0
		}
		return v
	}
	return ScanQueueConfig{
		Workers:            num("SCAN_WORKERS"),
		TenantMaxRunning:   num("SCAN_TENANT_MAX_RUNNING"),
		MaxQueuedPerTenant: num("SCAN_QUEUE_MAX_PER_TENANT"),
		PollInterval:       time.Duration(num("SCAN_POLL_SECONDS")) * time.Second,
		Drain:              time.Duration(num("SCAN_DRAIN_SECONDS")) * time.Second,
	}
}

func (c ScanQueueConfig) withDefaults() ScanQueueConfig {
	if c.Workers <= 0 {
		c.Workers = scanConcurrency()
	}
	if c.TenantMaxRunning <= 0 {
		c.TenantMaxRunning = c.Workers
	}
	if c.MaxQueuedPerTenant <= 0 {
		c.MaxQueuedPerTenant = 5000
	}
	if c.PollInterval <= 0 {
		c.PollInterval = 2 * time.Second
	}
	if c.Drain <= 0 {
		c.Drain = 30 * time.Second
	}
	return c
}

// ScanQueue is the durable, bounded scan queue and this replica's workers.
type ScanQueue struct {
	db   *sql.DB
	run  func(ctx context.Context, scanID, artifactID uuid.UUID) error
	cfg  ScanQueueConfig
	node string
	wake chan struct{}

	mu       sync.Mutex
	stop     context.CancelFunc // stops claiming
	abort    context.CancelFunc // cancels running scans
	workers  sync.WaitGroup
	draining bool
}

// NewScanQueue returns a queue whose workers call run for each claimed job.
func NewScanQueue(db *sql.DB, cfg ScanQueueConfig, run func(ctx context.Context, scanID, artifactID uuid.UUID) error) *ScanQueue {
	host, _ := os.Hostname()
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	return &ScanQueue{
		db:   db,
		run:  run,
		cfg:  cfg.withDefaults(),
		node: host + "-" + hex.EncodeToString(suffix),
		wake: make(chan struct{}, 1),
	}
}

// Config returns the limits in use, defaults filled in.
func (q *ScanQueue) Config() ScanQueueConfig { return q.cfg }

func priorityRank(p string) int {
	switch strings.ToLower(p) {
	case "critical":
		return 0
	case "high":
		return 1
	case "low":
		return 3
	default:
		return 2
	}
}

// Enqueue adds a created scan to the queue. timeout bounds the scan itself,
// not the wait for a worker (0 means 30 minutes).
func (q *ScanQueue) Enqueue(ctx context.Context, scan *models.SecurityScan, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = defaultScanTimeout
	}
	sys := database.WithSystemScope(ctx)
	res, err := q.db.ExecContext(sys, `
		INSERT INTO scan_jobs (scan_id, tenant_id, artifact_id, priority, timeout_seconds)
		SELECT $1, $2, $3, $4, $5
		WHERE (SELECT count(*) FROM scan_jobs WHERE tenant_id = $2 AND locked_by IS NULL) < $6
		ON CONFLICT (scan_id) DO NOTHING`,
		scan.ID, scan.TenantID, scan.ArtifactID, priorityRank(scan.Priority), int(timeout.Seconds()), q.cfg.MaxQueuedPerTenant)
	if err != nil {
		return fmt.Errorf("queue scan: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var exists bool
		if err := q.db.QueryRowContext(sys, `SELECT EXISTS (SELECT 1 FROM scan_jobs WHERE scan_id = $1)`, scan.ID).Scan(&exists); err == nil && exists {
			return nil // already queued
		}
		metrics.ScanJobs.WithLabelValues("rejected").Inc()
		return ErrScanQueueFull
	}
	metrics.ScanJobs.WithLabelValues("queued").Inc()
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return nil
}

// HasJob reports whether the scan has a queue job, waiting or running.
func (q *ScanQueue) HasJob(ctx context.Context, scanID uuid.UUID) (bool, error) {
	var exists bool
	err := q.db.QueryRowContext(database.WithSystemScope(ctx), `SELECT EXISTS (SELECT 1 FROM scan_jobs WHERE scan_id = $1)`, scanID).Scan(&exists)
	return exists, err
}

// Start runs this replica's workers until Stop.
func (q *ScanQueue) Start() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stop != nil {
		return
	}
	claimCtx, stop := context.WithCancel(context.Background())
	runCtx, abort := context.WithCancel(context.Background())
	q.stop, q.abort = stop, abort
	for i := 0; i < q.cfg.Workers; i++ {
		q.workers.Add(1)
		go q.worker(claimCtx, runCtx)
	}
	q.workers.Add(1)
	go q.reportDepth(claimCtx)
	slog.Info("scan workers started", "component", "scan-queue", "workers", q.cfg.Workers, "node", q.node, "tenant_max_running", q.cfg.TenantMaxRunning, "max_queued_per_tenant", q.cfg.MaxQueuedPerTenant)
}

// Stop stops claiming, gives running scans the drain period to finish, then
// cancels them and hands their jobs back to the queue for another replica.
func (q *ScanQueue) Stop() {
	q.mu.Lock()
	stop, abort := q.stop, q.abort
	q.draining = true
	q.mu.Unlock()
	if stop == nil {
		return
	}
	stop()
	done := make(chan struct{})
	go func() { q.workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(q.cfg.Drain):
		slog.Warn("scan queue drain period over, handing running scans back", "component", "scan-queue")
		abort()
		<-done
	}
	abort()
}

type claimedJob struct {
	scanID, tenantID, artifactID uuid.UUID
	attempts, maxAttempts        int
	timeout                      time.Duration
}

// claim takes the next runnable job, or returns nil when there is none. With
// no job, contended reports that another worker was claiming for a tenant that
// had work, so it is worth trying again soon.
//
// Claims are serialized per tenant (see claimForTenant). A tenant another
// worker is claiming for is skipped, not waited for, so it never holds up the
// others.
func (q *ScanQueue) claim(ctx context.Context) (job *claimedJob, contended bool, err error) {
	tenants, err := q.claimableTenants(ctx)
	if err != nil {
		return nil, false, err
	}
	for _, tenant := range tenants {
		job, busy, err := q.claimForTenant(ctx, tenant)
		if err != nil || job != nil {
			return job, false, err
		}
		contended = contended || busy
	}
	return nil, contended, nil
}

// claimableTenants lists the tenants that have a runnable job and look to be
// below their limit, the tenant with the most urgent job first. It takes no
// locks: claimForTenant checks the limit again.
func (q *ScanQueue) claimableTenants(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := q.db.QueryContext(database.WithSystemScope(ctx), `
		SELECT t.tenant_id FROM (
			SELECT DISTINCT ON (c.tenant_id) c.tenant_id, c.priority, c.run_after
			FROM scan_jobs c
			WHERE (c.locked_by IS NULL AND c.run_after <= now())
			   OR (c.locked_by IS NOT NULL AND c.locked_until < now())
			ORDER BY c.tenant_id, c.priority, c.run_after) t
		WHERE (SELECT count(*) FROM scan_jobs r
		       WHERE r.tenant_id = t.tenant_id AND r.locked_by IS NOT NULL
		         AND r.locked_until >= now()) < $1
		ORDER BY t.priority, t.run_after`, q.cfg.TenantMaxRunning)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tenants []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		tenants = append(tenants, id)
	}
	return tenants, rows.Err()
}

// claimForTenant takes the tenant's next runnable job if the tenant is below
// its limit. busy reports that another worker is claiming for the tenant.
//
// The count of running jobs only holds if no one else claims for the tenant
// until this claim commits, so an advisory lock covers both, on all replicas.
// The lock must be its own statement, before the claim: under READ COMMITTED
// the claim then gets a snapshot that includes the previous holder's claim.
func (q *ScanQueue) claimForTenant(ctx context.Context, tenant uuid.UUID) (job *claimedJob, busy bool, err error) {
	sys := database.WithSystemScope(ctx)
	tx, err := q.db.BeginTx(sys, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	var locked bool
	if err := tx.QueryRowContext(sys, `SELECT pg_try_advisory_xact_lock($1::int, hashtext($2::text))`,
		scanClaimLockClass, tenant.String()).Scan(&locked); err != nil {
		return nil, false, err
	}
	if !locked {
		return nil, true, nil
	}
	var j claimedJob
	var timeoutSeconds int
	err = tx.QueryRowContext(sys, `
		UPDATE scan_jobs j
		SET locked_by = $1, locked_until = now() + make_interval(secs => $2), attempts = j.attempts + 1
		WHERE j.scan_id = (
			SELECT c.scan_id FROM scan_jobs c
			WHERE c.tenant_id = $4
			  AND ((c.locked_by IS NULL AND c.run_after <= now())
			       OR (c.locked_by IS NOT NULL AND c.locked_until < now()))
			  AND (SELECT count(*) FROM scan_jobs r
			       WHERE r.tenant_id = $4 AND r.locked_by IS NOT NULL
			         AND r.locked_until >= now()) < $3
			ORDER BY c.priority, c.run_after
			FOR UPDATE SKIP LOCKED
			LIMIT 1)
		RETURNING j.scan_id, j.tenant_id, j.artifact_id, j.attempts, j.max_attempts, j.timeout_seconds`,
		q.node, scanLease.Seconds(), q.cfg.TenantMaxRunning, tenant,
	).Scan(&j.scanID, &j.tenantID, &j.artifactID, &j.attempts, &j.maxAttempts, &timeoutSeconds)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	j.timeout = time.Duration(timeoutSeconds) * time.Second
	return &j, false, nil
}

func (q *ScanQueue) worker(claimCtx, runCtx context.Context) {
	defer q.workers.Done()
	for claimCtx.Err() == nil {
		job, contended, err := q.claim(claimCtx)
		if err != nil && claimCtx.Err() == nil {
			slog.ErrorContext(claimCtx, "scan job claim failed", "component", "scan-queue", "error", err)
		}
		if job == nil {
			wait := q.cfg.PollInterval
			if contended {
				wait = min(wait, scanClaimRetry)
			}
			select {
			case <-claimCtx.Done():
			case <-q.wake:
			case <-time.After(wait):
			}
			continue
		}
		q.process(runCtx, job)
	}
}

func (q *ScanQueue) process(runCtx context.Context, job *claimedJob) {
	if job.attempts > job.maxAttempts {
		reason := fmt.Sprintf("scan abandoned: its worker stopped %d times before finishing", job.maxAttempts)
		q.finish(job, "abandoned", &reason)
		return
	}
	if job.attempts > 1 {
		metrics.ScanJobs.WithLabelValues("retried").Inc()
	}
	metrics.ScanJobs.WithLabelValues("started").Inc()
	metrics.ScanWorkersBusy.Inc()
	defer metrics.ScanWorkersBusy.Dec()

	ctx, cancel := context.WithTimeout(runCtx, job.timeout)
	defer cancel()
	renewDone := make(chan struct{})
	go q.renew(ctx, job, renewDone)
	err := q.run(ctx, job.scanID, job.artifactID)
	cancel()
	<-renewDone

	switch {
	case err != nil && runCtx.Err() != nil:
		q.handBack(job)
	case err != nil:
		metrics.ScanJobs.WithLabelValues("failed").Inc()
		q.finish(job, "", nil)
	default:
		metrics.ScanJobs.WithLabelValues("completed").Inc()
		q.finish(job, "", nil)
	}
}

// renew extends the job's lease while the scan runs.
func (q *ScanQueue) renew(ctx context.Context, job *claimedJob, done chan struct{}) {
	defer close(done)
	t := time.NewTicker(scanLeaseRenew)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, err := q.db.ExecContext(database.WithSystemScope(ctx),
				`UPDATE scan_jobs SET locked_until = now() + make_interval(secs => $3) WHERE scan_id = $1 AND locked_by = $2`,
				job.scanID, q.node, scanLease.Seconds())
			if err != nil && ctx.Err() == nil {
				slog.WarnContext(ctx, "scan lease renew failed", "component", "scan-queue", "scan_id", job.scanID, "error", err)
			}
		}
	}
}

// finish removes the job; with a reason it also marks the scan failed.
func (q *ScanQueue) finish(job *claimedJob, outcome string, reason *string) {
	ctx, cancel := context.WithTimeout(database.WithSystemScope(context.Background()), 30*time.Second)
	defer cancel()
	if reason != nil {
		if _, err := q.db.ExecContext(ctx, `
			UPDATE security_scans SET status = 'failed', error_message = $2, completed_at = now(), updated_at = now()
			WHERE scan_id = $1 AND status IN ('initiated', 'running')`, job.scanID, *reason); err != nil {
			slog.Error("marking scan failed failed", "component", "scan-queue", "scan_id", job.scanID, "error", err)
		}
	}
	if outcome != "" {
		metrics.ScanJobs.WithLabelValues(outcome).Inc()
	}
	if _, err := q.db.ExecContext(ctx, `DELETE FROM scan_jobs WHERE scan_id = $1 AND locked_by = $2`, job.scanID, q.node); err != nil {
		slog.Error("scan job remove failed", "component", "scan-queue", "scan_id", job.scanID, "error", err)
	}
}

// handBack returns an interrupted job to the queue without counting the
// attempt, and resets the scan the interruption marked failed.
func (q *ScanQueue) handBack(job *claimedJob) {
	ctx, cancel := context.WithTimeout(database.WithSystemScope(context.Background()), 30*time.Second)
	defer cancel()
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		slog.Error("scan hand back failed", "component", "scan-queue", "scan_id", job.scanID, "error", err)
		return
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `
		UPDATE scan_jobs SET locked_by = NULL, locked_until = NULL, attempts = greatest(attempts - 1, 0), run_after = now()
		WHERE scan_id = $1 AND locked_by = $2`, job.scanID, q.node); err == nil {
		_, err = tx.ExecContext(ctx, `
			UPDATE security_scans SET status = 'initiated', error_message = NULL, completed_at = NULL, duration = NULL, updated_at = now()
			WHERE scan_id = $1 AND status IN ('failed', 'running')`, job.scanID)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		slog.Error("scan hand back failed", "component", "scan-queue", "scan_id", job.scanID, "error", err)
		return
	}
	slog.Info("scan handed back to the queue", "component", "scan-queue", "scan_id", job.scanID)
}

func (q *ScanQueue) reportDepth(ctx context.Context) {
	defer q.workers.Done()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		var n int64
		if err := q.db.QueryRowContext(database.WithSystemScope(ctx), `SELECT count(*) FROM scan_jobs WHERE locked_by IS NULL`).Scan(&n); err == nil {
			metrics.ScanQueueDepth.Set(float64(n))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// SetQueue makes Submit use the durable queue. Without one, Submit runs the
// scan in this process (tests and tools).
func (s *ScanService) SetQueue(q *ScanQueue) { s.queue = q }

// QueueConfig returns the scan queue's limits; false without a queue.
func (s *ScanService) QueueConfig() (ScanQueueConfig, bool) {
	if s.queue == nil {
		return ScanQueueConfig{}, false
	}
	return s.queue.Config(), true
}

// Queue returns the scan queue, if any.
func (s *ScanService) Queue() *ScanQueue {
	if s == nil {
		return nil
	}
	return s.queue
}

// Submit schedules a created scan. With a queue, the scan waits for a free
// worker on any replica; ErrScanQueueFull means the tenant has too many
// waiting. Any other failure to schedule marks the scan failed.
func (s *ScanService) Submit(ctx context.Context, artifact *models.Artifact, scan *models.SecurityScan) error {
	if scan.TenantID == uuid.Nil {
		scan.TenantID = artifact.TenantID
	}
	if s.queue == nil {
		go func() {
			sctx, cancel := context.WithTimeout(context.Background(), defaultScanTimeout)
			defer cancel()
			if err := s.ScanArtifact(sctx, artifact, scan); err != nil {
				slog.ErrorContext(ctx, "scan failed", "component", "scan", "scan_id", scan.ID, "artifact_id", artifact.ID, "error", err)
			}
		}()
		return nil
	}
	err := s.queue.Enqueue(ctx, scan, defaultScanTimeout)
	if err != nil {
		if ferr := s.failScan(scan, "not scheduled: "+err.Error()); ferr != nil {
			slog.ErrorContext(ctx, "recording unscheduled scan failure failed", "component", "scan-queue", "scan_id", scan.ID, "error", ferr)
		}
	}
	return err
}

// RunQueuedScan is the queue workers' entry point: it loads the scan and its
// artifact and runs the scan, unless it was cancelled while waiting.
func (s *ScanService) RunQueuedScan(ctx context.Context, scanID, artifactID uuid.UUID) error {
	scan, err := s.scanRepo.GetByUUID(scanID)
	if err != nil {
		return fmt.Errorf("load scan: %w", err)
	}
	if scan.Status != "initiated" && scan.Status != "running" {
		return nil // cancelled or superseded while it waited
	}
	artifact, err := s.artifactRepo.GetByID(artifactID)
	if err != nil {
		reason := "artifact not found: " + err.Error()
		_ = s.failScan(scan, reason)
		return errors.New(reason)
	}
	scan.StartedAt = time.Now()
	return s.ScanArtifact(ctx, artifact, scan)
}
