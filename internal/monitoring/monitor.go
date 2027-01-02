package monitoring

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"time"

	"github.com/google/uuid"
)

// Job names in monitoring_state.
const (
	JobKEVSync     = "kev_sync"    // CISA's catalog
	JobEUSync      = "kev_sync_eu" // the EU list
	JobKEVMatch    = "kev_match"
	JobScanRefresh = "scan_refresh"
	JobSBOMRecheck = "sbom_recheck"
)

// Advisory lock keys: one replica runs each loop at a time.
const (
	lockKEV     int64 = 0x5EC0_0001
	lockRefresh int64 = 0x5EC0_0002
	lockSBOM    int64 = 0x5EC0_0003
)

// Rescanner scans an artifact again on the system's behalf.
type Rescanner func(ctx context.Context, artifactID uuid.UUID) error

// Alerter is told about exposures the first time they are seen. A group is about
// one vulnerability in one tenant: a single artifact, or several of the same product.
type Alerter func(ctx context.Context, group []Exposure)

// FeedFetcher loads a list of exploited vulnerabilities.
type FeedFetcher func(ctx context.Context) ([]KEVEntry, string, error)

// Monitor runs the background jobs.
type Monitor struct {
	db      *sql.DB
	store   *Store
	cfg     Config
	fetch   FeedFetcher
	fetchEU FeedFetcher // nil: the EU list is off
	rescan  Rescanner
	recheck SBOMRechecker
	built   func() (time.Time, bool)
	screen  SBOMScreener
	alert   Alerter
	now     func() time.Time
	refresh time.Duration // per-artifact scan timeout
}

// New creates a Monitor that reads the lists from cfg.KEVFeedURL and cfg.EUFeedURL.
func New(db *sql.DB, cfg Config) *Monitor {
	client := &http.Client{Timeout: 60 * time.Second}
	m := &Monitor{
		db: db, store: NewStore(db), cfg: cfg, now: time.Now,
		refresh: 30 * time.Minute,
		fetch: func(ctx context.Context) ([]KEVEntry, string, error) {
			return FetchKEV(ctx, client, cfg.KEVFeedURL)
		},
	}
	if cfg.EUFeedURL != "" {
		m.fetchEU = func(ctx context.Context) ([]KEVEntry, string, error) {
			return FetchEU(ctx, client, cfg.EUFeedURL)
		}
	}
	return m
}

// Store returns the monitor's store, for the API.
func (m *Monitor) Store() *Store { return m.store }

// Config returns the settings in use.
func (m *Monitor) Config() Config { return m.cfg }

// SetRescanner enables re-scanning of stale artifacts.
func (m *Monitor) SetRescanner(fn Rescanner) { m.rescan = fn }

// SetSBOMScreener makes re-checks faster: only what fn returns is checked alone.
func (m *Monitor) SetSBOMScreener(fn SBOMScreener) { m.screen = fn }

// SetSBOMRechecker enables matching stored SBOMs against new vulnerability data.
// built says when the installed data was built.
func (m *Monitor) SetSBOMRechecker(built func() (time.Time, bool), fn SBOMRechecker) {
	m.built, m.recheck = built, fn
}

// SetAlerter receives new exposures.
func (m *Monitor) SetAlerter(fn Alerter) { m.alert = fn }

// Run starts the jobs and returns when ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	if !m.cfg.Enabled {
		slog.InfoContext(ctx, "monitoring disabled", "component", "monitoring")
		return
	}
	slog.InfoContext(ctx, "monitoring started", "component", "monitoring",
		"kev_sync_interval", m.cfg.KEVSyncInterval, "match_interval", m.cfg.MatchInterval, "refresh_after", m.cfg.RefreshAfter)
	go m.loop(ctx, m.cfg.MatchInterval, lockKEV, m.kevCycle)
	if m.cfg.RefreshAfter > 0 && m.rescan != nil {
		go m.loop(ctx, m.cfg.RefreshInterval, lockRefresh, m.refreshCycle)
	}
	if m.cfg.SBOMRecheck && m.recheck != nil {
		go m.loop(ctx, sbomRecheckEvery, lockSBOM, m.sbomCycle)
	}
	<-ctx.Done()
}

// loop runs fn now and then every interval, holding lock while it runs.
func (m *Monitor) loop(ctx context.Context, every time.Duration, lock int64, fn func(context.Context)) {
	// Let the server finish starting before the first run.
	select {
	case <-ctx.Done():
		return
	case <-time.After(30 * time.Second):
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		m.withLock(ctx, lock, fn)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// withLock runs fn only if this replica gets the advisory lock.
func (m *Monitor) withLock(ctx context.Context, key int64, fn func(context.Context)) {
	conn, err := m.db.Conn(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "monitoring lock skipped: no database connection", "component", "monitoring", "error", err)
		return
	}
	defer conn.Close()
	var got bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&got); err != nil || !got {
		return
	}
	defer func() {
		// The lock belongs to this connection; release it before it returns to the pool.
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, key)
	}()
	fn(ctx)
}

// kevCycle refreshes each list when it is due, then matches. One list failing
// does not keep the other from being refreshed.
func (m *Monitor) kevCycle(ctx context.Context) {
	m.syncIfDue(ctx, JobKEVSync, m.SyncKEV)
	if m.fetchEU != nil {
		m.syncIfDue(ctx, JobEUSync, m.SyncEU)
	}
	if _, err := m.MatchKEV(ctx); err != nil {
		slog.ErrorContext(ctx, "kev match failed", "component", "monitoring", "error", err)
	}
}

func (m *Monitor) syncIfDue(ctx context.Context, job string, sync func(context.Context) (int, error)) {
	last, err := m.store.LastSuccess(ctx, job)
	if err != nil {
		slog.WarnContext(ctx, "kev sync state read failed", "component", "monitoring", "job", job, "error", err)
	}
	if !last.IsZero() && m.now().Sub(last) < m.cfg.KEVSyncInterval {
		return
	}
	if _, err := sync(ctx); err != nil {
		slog.ErrorContext(ctx, "kev sync failed", "component", "monitoring", "job", job, "error", err)
	}
}

// SyncKEV downloads CISA's catalog and stores it.
func (m *Monitor) SyncKEV(ctx context.Context) (int, error) {
	return m.sync(ctx, JobKEVSync, m.fetch, m.store.ReplaceKEV)
}

// SyncEU downloads the EU list and adds it to the catalog.
func (m *Monitor) SyncEU(ctx context.Context) (int, error) {
	return m.sync(ctx, JobEUSync, m.fetchEU, m.store.MergeEU)
}

func (m *Monitor) sync(ctx context.Context, job string, fetch FeedFetcher, store func(context.Context, []KEVEntry) (int, error)) (int, error) {
	at := m.now()
	entries, version, err := fetch(ctx)
	if err == nil {
		var n int
		n, err = store(ctx, entries)
		if err == nil {
			slog.InfoContext(ctx, "kev catalog synced", "component", "monitoring", "job", job, "catalog_version", version, "entries", n)
			_ = m.store.RecordRun(ctx, job, at, map[string]interface{}{"entries": n, "catalog_version": version}, nil)
			return n, nil
		}
	}
	_ = m.store.RecordRun(ctx, job, at, nil, err)
	return 0, err
}

// MatchKEV records exposures and alerts on new ones.
func (m *Monitor) MatchKEV(ctx context.Context) (MatchResult, error) {
	at := m.now()
	res, err := m.store.Match(ctx, at)
	detail := map[string]interface{}{"matched": res.Matched, "new": len(res.New), "resolved": res.Resolved}
	_ = m.store.RecordRun(ctx, JobKEVMatch, at, detail, err)
	if err != nil {
		return res, err
	}
	if len(res.New) > 0 {
		slog.WarnContext(ctx, "new exposures to known exploited vulnerabilities", "component", "monitoring", "count", len(res.New))
		exposures, err := m.store.ExposuresByID(ctx, res.New)
		if err != nil {
			return res, fmt.Errorf("load new exposures: %w", err)
		}
		if m.alert != nil {
			for _, group := range groupByProduct(exposures) {
				m.alert(ctx, group)
			}
		}
	}
	return res, nil
}

// refreshCycle re-scans artifacts whose last scan is too old.
func (m *Monitor) refreshCycle(ctx context.Context) {
	if _, err := m.RefreshStaleScans(ctx); err != nil {
		slog.ErrorContext(ctx, "scan refresh failed", "component", "monitoring", "error", err)
	}
}

// refreshLoad compares how many artifacts can be scanned again within
// RefreshAfter with how many there are.
type refreshLoad struct {
	Capacity      int  // artifacts per RefreshAfter
	Behind        bool // not every artifact gets a scan in time
	ReleasedLate  bool // nor does every released one
	BatchRequired int  // the RefreshBatch that would be enough
}

func (c Config) refreshLoad(scanned, released int) refreshLoad {
	runs := float64(c.RefreshAfter) / float64(c.RefreshInterval)
	l := refreshLoad{Capacity: int(runs * float64(c.RefreshBatch)), BatchRequired: int(math.Ceil(float64(scanned) / runs))}
	l.Behind = scanned > l.Capacity
	l.ReleasedLate = l.Behind && released > int(runs*float64(c.RefreshBatch-othersShare(c.RefreshBatch)))
	return l
}

// RefreshStaleScans re-scans up to RefreshBatch artifacts not scanned for
// RefreshAfter, and warns when that is too few to keep up.
func (m *Monitor) RefreshStaleScans(ctx context.Context) (int, error) {
	at := m.now()
	stale, err := m.store.StaleArtifacts(ctx, at.Add(-m.cfg.RefreshAfter), m.cfg.RefreshBatch)
	if err != nil {
		_ = m.store.RecordRun(ctx, JobScanRefresh, at, nil, err)
		return 0, err
	}
	if load := m.cfg.refreshLoad(stale.Scanned, stale.Released); load.Behind {
		slog.WarnContext(ctx, "more artifacts than can be scanned again in time: raise SCAN_REFRESH_BATCH or lower SCAN_REFRESH_INTERVAL",
			"component", "monitoring", "artifacts", stale.Scanned, "possible", load.Capacity, "within", m.cfg.RefreshAfter,
			"waiting", stale.Waiting, "batch", m.cfg.RefreshBatch, "batch_required", load.BatchRequired,
			"released", stale.Released, "released_waiting", stale.WaitingReleased, "released_late", load.ReleasedLate)
	}
	done, failed := 0, 0
	for _, id := range stale.IDs {
		if ctx.Err() != nil {
			break
		}
		scanCtx, cancel := context.WithTimeout(ctx, m.refresh)
		if err := m.rescan(scanCtx, id); err != nil {
			failed++
			slog.WarnContext(ctx, "artifact re-scan failed", "component", "monitoring", "artifact_id", id, "error", err)
		} else {
			done++
		}
		cancel()
	}
	_ = m.store.RecordRun(ctx, JobScanRefresh, at, map[string]interface{}{
		"candidates": len(stale.IDs), "rescanned": done, "failed": failed,
		"waiting": stale.Waiting, "waiting_released": stale.WaitingReleased,
	}, nil)
	return done, nil
}
