package posture

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

// Source is what the service needs from Store (an interface for tests).
type Source interface {
	Gather(ctx context.Context, tenantID uuid.UUID) Facts
	SaveSnapshot(ctx context.Context, tenantID uuid.UUID, at time.Time, sum Summary, controls []Control) error
	History(ctx context.Context, tenantID uuid.UUID, days int) ([]DayPoint, error)
	ActiveTenants(ctx context.Context) ([]uuid.UUID, error)
}

// Overview is the dashboard's response.
type Overview struct {
	TenantID    uuid.UUID  `json:"tenant_id"`
	GeneratedAt time.Time  `json:"generated_at"`
	Scope       string     `json:"scope"`
	InScope     int        `json:"in_scope_artifacts"`
	Summary     Summary    `json:"summary"`
	Controls    []Control  `json:"controls"`
	History     []DayPoint `json:"history"`
	// HistoryUnavailable is set when the snapshots could not be read; the
	// controls are still current.
	HistoryUnavailable bool `json:"history_unavailable,omitempty"`
}

const (
	// DefaultTTL is how long a computed overview is served from memory.
	DefaultTTL = 60 * time.Second
	// MinRefresh is the youngest cached overview a refresh may replace, so
	// repeated refresh clicks cannot turn into a query storm.
	MinRefresh = 10 * time.Second
	// HistoryDays is how much history the overview carries.
	HistoryDays = 90
	// computeTimeout bounds one computation.
	computeTimeout = 20 * time.Second
)

type entry struct {
	ov *Overview
	at time.Time
}

type call struct {
	done chan struct{}
	ov   *Overview
	err  error
}

// Service computes overviews, caching each tenant's for a short while on
// this replica. Concurrent requests for the same tenant share one
// computation. Each computation also records the day's snapshot.
type Service struct {
	src             Source
	TTL             time.Duration
	CheckpointStale time.Duration
	// Reports counts reports to the authorities; nil without that feature.
	Reports func(ctx context.Context, tenantID uuid.UUID) (ReportDeadlines, error)
	now     func() time.Time

	mu       sync.Mutex
	cache    map[uuid.UUID]entry
	inflight map[uuid.UUID]*call
}

func NewService(src Source) *Service {
	return &Service{src: src, TTL: DefaultTTL, now: time.Now,
		cache: map[uuid.UUID]entry{}, inflight: map[uuid.UUID]*call{}}
}

// Overview returns the tenant's overview. refresh recomputes unless the
// cached one is younger than MinRefresh.
func (s *Service) Overview(ctx context.Context, tenantID uuid.UUID, refresh bool) (*Overview, error) {
	s.mu.Lock()
	if e, ok := s.cache[tenantID]; ok {
		age := s.now().Sub(e.at)
		if age < s.TTL && (!refresh || age < MinRefresh) {
			s.mu.Unlock()
			return e.ov, nil
		}
	}
	if c, ok := s.inflight[tenantID]; ok {
		s.mu.Unlock()
		select {
		case <-c.done:
			return c.ov, c.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c := &call{done: make(chan struct{})}
	s.inflight[tenantID] = c
	s.mu.Unlock()

	// The computation outlives a cancelled request so waiters still get it,
	// but keeps the tenant scope that row-level security relies on.
	cctx, cancel := context.WithTimeout(database.WithTenantScope(context.WithoutCancel(ctx), tenantID), computeTimeout)
	c.ov, c.err = s.compute(cctx, tenantID)
	cancel()

	s.mu.Lock()
	delete(s.inflight, tenantID)
	if c.err == nil {
		s.cache[tenantID] = entry{ov: c.ov, at: s.now()}
	}
	s.mu.Unlock()
	close(c.done)
	return c.ov, c.err
}

func (s *Service) compute(ctx context.Context, tenantID uuid.UUID) (*Overview, error) {
	now := s.now()
	f := s.src.Gather(ctx, tenantID)
	if s.Reports != nil {
		if r, err := s.Reports(ctx, tenantID); err == nil {
			f.Reports = &r
		} else {
			if f.Errors == nil {
				f.Errors = map[string]error{}
			}
			f.Errors[GroupCRA] = err
		}
	}
	for group, err := range f.Errors {
		slog.WarnContext(ctx, "compliance overview: fact group unavailable", "component", "compliance",
			"tenant_id", tenantID, "group", group, "error", err)
	}
	controls := Evaluate(f, Options{Now: now, CheckpointStale: s.CheckpointStale})
	sum := Summarize(controls)
	ov := &Overview{TenantID: tenantID, GeneratedAt: now.UTC(), Scope: f.Scope, InScope: f.InScope,
		Summary: sum, Controls: controls}

	if err := s.src.SaveSnapshot(ctx, tenantID, now, sum, controls); err != nil {
		slog.WarnContext(ctx, "compliance overview: snapshot not saved", "component", "compliance", "tenant_id", tenantID, "error", err)
	}
	hist, err := s.src.History(ctx, tenantID, HistoryDays)
	if err != nil {
		slog.WarnContext(ctx, "compliance overview: history unavailable", "component", "compliance", "tenant_id", tenantID, "error", err)
		ov.HistoryUnavailable = true
		hist = []DayPoint{}
	}
	ov.History = hist
	return ov, nil
}

// SnapshotAll computes and records every active tenant's overview. It is
// the daily job that keeps the history continuous for tenants nobody opened
// the dashboard of; one replica runs it at a time.
func (s *Service) SnapshotAll(ctx context.Context) (done int, failed int) {
	tenants, err := s.src.ActiveTenants(database.WithSystemScope(ctx))
	if err != nil {
		slog.ErrorContext(ctx, "compliance snapshot: list tenants failed", "component", "compliance", "error", err)
		return 0, 0
	}
	for _, id := range tenants {
		if ctx.Err() != nil {
			break
		}
		if _, err := s.Overview(ctx, id, true); err != nil {
			failed++
			continue
		}
		done++
	}
	return done, failed
}

// Run takes a snapshot of every tenant shortly after start and then every
// interval, until ctx ends.
func (s *Service) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		done, failed := s.SnapshotAll(ctx)
		slog.InfoContext(ctx, "compliance posture snapshots recorded", "component", "compliance", "tenants", done, "failed", failed)
		timer.Reset(interval)
	}
}
