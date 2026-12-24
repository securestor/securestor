package service

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
)

// These tests need a disposable PostgreSQL database whose name contains "test":
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_test?sslmode=disable go test ./internal/service/ -run ScanQueue
var scanQueueMigrateOnce sync.Once

func scanQueueDB(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatalf("refusing to run: database name in TEST_DATABASE_URL must contain \"test\"")
	}
	db, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var migrateErr error
	scanQueueMigrateOnce.Do(func() { migrateErr = database.RunMigrations(db) })
	if migrateErr != nil {
		t.Fatalf("migrations: %v", migrateErr)
	}
	// Start from an empty queue: jobs left by an earlier run would be claimed here.
	if _, err := db.Exec(`DELETE FROM scan_jobs`); err != nil {
		t.Fatal(err)
	}
	return db
}

type queueTenant struct{ tenant, repo, user uuid.UUID }

func seedQueueTenant(t *testing.T, db *sql.DB) queueTenant {
	t.Helper()
	var f queueTenant
	slug := "scanq-" + uuid.NewString()[:8]
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&f.tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, f.tenant) })
	if err := db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING user_id`, f.tenant, slug).Scan(&f.user); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, f.tenant, slug).Scan(&f.repo); err != nil {
		t.Fatal(err)
	}
	return f
}

// seedScan creates an artifact and an 'initiated' scan of it.
func seedScan(t *testing.T, db *sql.DB, f queueTenant) *models.SecurityScan {
	t.Helper()
	var artifact, scan uuid.UUID
	if err := db.QueryRow(`
		INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by)
		VALUES ($1, $2, $3, '1.0.0', 'generic', 1, 'sha256:test', $4) RETURNING artifact_id`,
		f.tenant, f.repo, "a-"+uuid.NewString()[:8], f.user).Scan(&artifact); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`
		INSERT INTO security_scans (tenant_id, artifact_id, status, scan_type, priority, started_at)
		VALUES ($1, $2, 'initiated', 'full', 'normal', now()) RETURNING scan_id`, f.tenant, artifact).Scan(&scan); err != nil {
		t.Fatal(err)
	}
	return &models.SecurityScan{ID: scan, TenantID: f.tenant, ArtifactID: artifact, Priority: "normal"}
}

func waitUntil(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func queuedJobs(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM scan_jobs`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Two replicas with two workers each run 12 scans: every scan runs exactly
// once and never more than four at a time.
func TestScanQueueBoundsWorkAcrossReplicas(t *testing.T) {
	db := scanQueueDB(t)
	f := seedQueueTenant(t, db)

	var running, peak atomic.Int32
	var mu sync.Mutex
	runs := map[uuid.UUID]int{}
	run := func(ctx context.Context, scanID, _ uuid.UUID) error {
		n := running.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		running.Add(-1)
		mu.Lock()
		runs[scanID]++
		mu.Unlock()
		return nil
	}
	cfg := ScanQueueConfig{Workers: 2, TenantMaxRunning: 10, PollInterval: 20 * time.Millisecond, Drain: time.Second}
	a := NewScanQueue(db, cfg, run)
	b := NewScanQueue(db, cfg, run)

	var scans []*models.SecurityScan
	for i := 0; i < 12; i++ {
		s := seedScan(t, db, f)
		scans = append(scans, s)
		if err := a.Enqueue(context.Background(), s, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	a.Start()
	b.Start()
	defer a.Stop()
	defer b.Stop()

	waitUntil(t, "the queue to empty", 10*time.Second, func() bool { return queuedJobs(t, db) == 0 })
	mu.Lock()
	defer mu.Unlock()
	for _, s := range scans {
		if runs[s.ID] != 1 {
			t.Fatalf("scan %s ran %d times", s.ID, runs[s.ID])
		}
	}
	if peak.Load() > 4 {
		t.Fatalf("%d scans ran at once with 2 replicas x 2 workers", peak.Load())
	}
}

// One tenant cannot take more workers than SCAN_TENANT_MAX_RUNNING.
func TestScanQueueCapsRunningScansPerTenant(t *testing.T) {
	db := scanQueueDB(t)
	f := seedQueueTenant(t, db)
	var running, peak atomic.Int32
	run := func(ctx context.Context, _, _ uuid.UUID) error {
		n := running.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(60 * time.Millisecond)
		running.Add(-1)
		return nil
	}
	q := NewScanQueue(db, ScanQueueConfig{Workers: 4, TenantMaxRunning: 1, PollInterval: 20 * time.Millisecond}, run)
	for i := 0; i < 5; i++ {
		if err := q.Enqueue(context.Background(), seedScan(t, db, f), time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	q.Start()
	defer q.Stop()
	waitUntil(t, "the queue to empty", 10*time.Second, func() bool { return queuedJobs(t, db) == 0 })
	if peak.Load() != 1 {
		t.Fatalf("tenant ran %d scans at once with a limit of 1", peak.Load())
	}
}

// The limit holds per tenant across replicas, and is reached: two replicas
// with four workers each run two tenants' scans, at most two per tenant.
func TestScanQueueCapsEachTenantAcrossReplicas(t *testing.T) {
	db := scanQueueDB(t)
	const limit = 2
	var mu sync.Mutex
	tenantOf := map[uuid.UUID]uuid.UUID{}
	running, peak := map[uuid.UUID]int{}, map[uuid.UUID]int{}
	run := func(_ context.Context, scanID, _ uuid.UUID) error {
		mu.Lock()
		tenant := tenantOf[scanID]
		running[tenant]++
		peak[tenant] = max(peak[tenant], running[tenant])
		mu.Unlock()
		time.Sleep(60 * time.Millisecond)
		mu.Lock()
		running[tenant]--
		mu.Unlock()
		return nil
	}
	cfg := ScanQueueConfig{Workers: 4, TenantMaxRunning: limit, PollInterval: 20 * time.Millisecond, Drain: time.Second}
	a, b := NewScanQueue(db, cfg, run), NewScanQueue(db, cfg, run)
	tenants := []queueTenant{seedQueueTenant(t, db), seedQueueTenant(t, db)}
	for i := 0; i < 8; i++ {
		for _, f := range tenants {
			s := seedScan(t, db, f)
			tenantOf[s.ID] = f.tenant
			if err := a.Enqueue(context.Background(), s, time.Minute); err != nil {
				t.Fatal(err)
			}
		}
	}
	a.Start()
	b.Start()
	defer a.Stop()
	defer b.Stop()
	waitUntil(t, "the queue to empty", 10*time.Second, func() bool { return queuedJobs(t, db) == 0 })
	mu.Lock()
	defer mu.Unlock()
	for _, f := range tenants {
		if peak[f.tenant] != limit {
			t.Fatalf("tenant ran %d scans at once, want %d", peak[f.tenant], limit)
		}
	}
}

// A tenant whose claim is in progress elsewhere is skipped, not waited for,
// even when its job is the most urgent.
func TestScanQueueSkipsTenantBeingClaimed(t *testing.T) {
	db := scanQueueDB(t)
	busy, other := seedQueueTenant(t, db), seedQueueTenant(t, db)
	q := NewScanQueue(db, ScanQueueConfig{Workers: 1}, nil)
	urgent, normal := seedScan(t, db, busy), seedScan(t, db, other)
	urgent.Priority = "critical"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range []*models.SecurityScan{urgent, normal} {
		if err := q.Enqueue(ctx, s, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1::int, hashtext($2::text))`, scanClaimLockClass, busy.tenant.String()); err != nil {
		t.Fatal(err)
	}

	job, _, err := q.claim(ctx)
	if err != nil || job == nil || job.scanID != normal.ID {
		t.Fatalf("claim = %+v, %v; want the other tenant's scan", job, err)
	}
	if job, contended, err := q.claim(ctx); err != nil || job != nil || !contended {
		t.Fatalf("claim = %+v, contended %v, %v; want no job, contended", job, contended, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	job, _, err = q.claim(ctx)
	if err != nil || job == nil || job.scanID != urgent.ID {
		t.Fatalf("claim = %+v, %v; want the released tenant's scan", job, err)
	}
}

func TestScanQueueRefusesWhenTenantQueueIsFull(t *testing.T) {
	db := scanQueueDB(t)
	f := seedQueueTenant(t, db)
	q := NewScanQueue(db, ScanQueueConfig{MaxQueuedPerTenant: 2}, nil)
	for i := 0; i < 2; i++ {
		if err := q.Enqueue(context.Background(), seedScan(t, db, f), 0); err != nil {
			t.Fatal(err)
		}
	}
	extra := seedScan(t, db, f)
	if err := q.Enqueue(context.Background(), extra, 0); !errors.Is(err, ErrScanQueueFull) {
		t.Fatalf("third scan: got %v, want ErrScanQueueFull", err)
	}
	// Another tenant is not affected.
	if err := q.Enqueue(context.Background(), seedScan(t, db, seedQueueTenant(t, db)), 0); err != nil {
		t.Fatalf("other tenant: %v", err)
	}
}

// A job whose worker died (lease ran out) is claimed again; one that has
// used up its attempts is abandoned and its scan marked failed.
func TestScanQueueRecoversJobsFromDeadWorkers(t *testing.T) {
	db := scanQueueDB(t)
	f := seedQueueTenant(t, db)
	retry, dead := seedScan(t, db, f), seedScan(t, db, f)
	for _, s := range []*models.SecurityScan{retry, dead} {
		if _, err := db.Exec(`INSERT INTO scan_jobs (scan_id, tenant_id, artifact_id, attempts, max_attempts, locked_by, locked_until)
			VALUES ($1, $2, $3, $4, 3, 'gone-node', now() - interval '1 minute')`,
			s.ID, s.TenantID, s.ArtifactID, map[bool]int{true: 1, false: 3}[s == retry]); err != nil {
			t.Fatal(err)
		}
	}
	var ran sync.Map
	q := NewScanQueue(db, ScanQueueConfig{Workers: 1, PollInterval: 20 * time.Millisecond},
		func(ctx context.Context, id, _ uuid.UUID) error { ran.Store(id, true); return nil })
	q.Start()
	defer q.Stop()
	waitUntil(t, "both jobs to be handled", 10*time.Second, func() bool { return queuedJobs(t, db) == 0 })

	if _, ok := ran.Load(retry.ID); !ok {
		t.Fatal("job with an expired lease was not run again")
	}
	if _, ok := ran.Load(dead.ID); ok {
		t.Fatal("job past its attempts was run")
	}
	var status string
	if err := db.QueryRow(`SELECT status FROM security_scans WHERE scan_id = $1`, dead.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "failed" {
		t.Fatalf("abandoned scan has status %q, want failed", status)
	}
}

// On stop, a scan still running after the drain period goes back to the
// queue (scan 'initiated' again, attempt not counted) instead of failing.
func TestScanQueueHandsBackInterruptedScans(t *testing.T) {
	db := scanQueueDB(t)
	f := seedQueueTenant(t, db)
	s := seedScan(t, db, f)
	started := make(chan struct{})
	q := NewScanQueue(db, ScanQueueConfig{Workers: 1, PollInterval: 20 * time.Millisecond, Drain: 100 * time.Millisecond},
		func(ctx context.Context, id, _ uuid.UUID) error {
			close(started)
			// What ScanArtifact does when its context ends: mark the scan failed.
			<-ctx.Done()
			_, _ = db.Exec(`UPDATE security_scans SET status = 'failed', error_message = 'context canceled' WHERE scan_id = $1`, id)
			return ctx.Err()
		})
	if err := q.Enqueue(context.Background(), s, time.Minute); err != nil {
		t.Fatal(err)
	}
	q.Start()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("scan never started")
	}
	q.Stop()

	var lockedBy sql.NullString
	var attempts int
	if err := db.QueryRow(`SELECT locked_by, attempts FROM scan_jobs WHERE scan_id = $1`, s.ID).Scan(&lockedBy, &attempts); err != nil {
		t.Fatalf("job not back in the queue: %v", err)
	}
	if lockedBy.Valid || attempts != 0 {
		t.Fatalf("job still leased (%v) or attempt counted (%d)", lockedBy, attempts)
	}
	var status string
	if err := db.QueryRow(`SELECT status FROM security_scans WHERE scan_id = $1`, s.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "initiated" {
		t.Fatalf("interrupted scan has status %q, want initiated", status)
	}
}
