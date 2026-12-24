package posture

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/findings"
)

var now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// healthy is a tenant where every control passes.
func healthy() Facts {
	cp := now.Add(-30 * time.Minute)
	return Facts{
		Scope: ScopeReleased, InScope: 10, Scanned: 10, WithSBOM: 10, WithProvenance: 10,
		Reports: &ReportDeadlines{}, Products: 2, PoliciesTotal: 3, PoliciesActive: 2,
		AuditHeadSeq: 100, AuditCheckpointSeq: 100, AuditCheckpointAt: &cp,
		Errors: map[string]error{},
	}
}

func byID(cs []Control) map[string]Control {
	m := map[string]Control{}
	for _, c := range cs {
		m[c.ID] = c
	}
	return m
}

func TestHealthyTenantPassesEverything(t *testing.T) {
	cs := Evaluate(healthy(), Options{Now: now})
	if len(cs) != 13 {
		t.Fatalf("controls = %d, want 13", len(cs))
	}
	for _, c := range cs {
		if c.Status != StatusPass {
			t.Errorf("%s = %s, want pass", c.ID, c.Status)
		}
		if c.Link == "" || c.Area == "" {
			t.Errorf("%s has no link or area", c.ID)
		}
	}
	if s := Summarize(cs); s.Overall != StatusPass || s.Passing != 13 || s.Applicable != 13 {
		t.Errorf("summary = %+v", s)
	}
}

func TestControlThresholds(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Facts)
		id     string
		want   Status
	}{
		{"critical finding fails", func(f *Facts) { f.Findings = findings.Summary{Critical: 1, High: 3} }, CtlOpenVulnerabilities, StatusFail},
		{"high finding warns", func(f *Facts) { f.Findings = findings.Summary{High: 1} }, CtlOpenVulnerabilities, StatusWarn},
		{"waived findings do not count", func(f *Facts) { f.Findings = findings.Summary{Waived: 4, Medium: 2} }, CtlOpenVulnerabilities, StatusPass},
		{"exploited exposure fails", func(f *Facts) { f.ExploitedOpen = 1 }, CtlExploited, StatusFail},
		{"scan coverage 90% warns", func(f *Facts) { f.Scanned = 9 }, CtlScanCoverage, StatusWarn},
		{"scan coverage 80% warns", func(f *Facts) { f.Scanned = 8 }, CtlScanCoverage, StatusWarn},
		{"scan coverage 70% fails", func(f *Facts) { f.Scanned = 7 }, CtlScanCoverage, StatusFail},
		{"no artifacts: coverage not applicable", func(f *Facts) { f.InScope, f.Scanned, f.WithSBOM, f.WithProvenance = 0, 0, 0, 0 }, CtlSBOMCoverage, StatusNotApplicable},
		{"sbom coverage 50% fails", func(f *Facts) { f.WithSBOM = 5 }, CtlSBOMCoverage, StatusFail},
		{"provenance is advisory: never fails", func(f *Facts) { f.WithProvenance = 0 }, CtlProvenance, StatusWarn},
		{"reports not in this build: not applicable", func(f *Facts) { f.Reports = nil }, CtlReportDeadlines, StatusNotApplicable},
		{"overdue CRA report fails", func(f *Facts) { f.Reports = &ReportDeadlines{Open: 2, Overdue: 1} }, CtlReportDeadlines, StatusFail},
		{"CRA deadline within 24h warns", func(f *Facts) { f.Reports = &ReportDeadlines{Open: 1, DueWithin24h: 1} }, CtlReportDeadlines, StatusWarn},
		{"exploited vuln without corrective measure warns", func(f *Facts) { f.Reports = &ReportDeadlines{Open: 1, AwaitingMeasure: 1} }, CtlReportDeadlines, StatusWarn},
		{"product without security contact fails", func(f *Facts) { f.ProductsNoContact = 1 }, CtlSecurityContact, StatusFail},
		{"no products: contact not applicable", func(f *Facts) { f.Products = 0 }, CtlSecurityContact, StatusNotApplicable},
		{"support ending soon warns", func(f *Facts) { f.ReleasesSupportEnding = 1 }, CtlSupportWindow, StatusWarn},
		{"support already ended passes", func(f *Facts) { f.ReleasesSupportEnded = 3 }, CtlSupportWindow, StatusPass},
		{"no active policy warns", func(f *Facts) { f.PoliciesActive = 0 }, CtlActivePolicies, StatusWarn},
		{"retention overdue warns", func(f *Facts) { f.RetentionOverdue = 2 }, CtlRetention, StatusWarn},
		{"stale pending hold warns", func(f *Facts) { f.HoldsPendingStale = 1 }, CtlLegalHolds, StatusWarn},
		{"hold past end date warns", func(f *Facts) { f.HoldsPastEndDate = 1 }, CtlLegalHolds, StatusWarn},
		{"active holds alone pass", func(f *Facts) { f.HoldsActive = 5 }, CtlLegalHolds, StatusPass},
		{"erasure past one month fails", func(f *Facts) { f.ErasureOpen, f.ErasureOverdue = 2, 1 }, CtlErasure, StatusFail},
		{"erasure due within a week warns", func(f *Facts) { f.ErasureOpen, f.ErasureDueSoon = 1, 1 }, CtlErasure, StatusWarn},
		{"empty audit chain not applicable", func(f *Facts) { f.AuditHeadSeq, f.AuditCheckpointSeq, f.AuditCheckpointAt = 0, 0, nil }, CtlAuditChain, StatusNotApplicable},
		{"recent checkpoint with tail passes", func(f *Facts) { f.AuditHeadSeq = 120 }, CtlAuditChain, StatusPass},
		{"stale checkpoint with tail warns", func(f *Facts) {
			old := now.Add(-4 * time.Hour)
			f.AuditHeadSeq, f.AuditCheckpointAt = 120, &old
		}, CtlAuditChain, StatusWarn},
		{"entries but never checkpointed warns", func(f *Facts) { f.AuditCheckpointSeq, f.AuditCheckpointAt = 0, nil }, CtlAuditChain, StatusWarn},
		{"unreadable group is unknown", func(f *Facts) { f.Errors[GroupErasure] = errors.New("boom"); f.ErasureOverdue = 9 }, CtlErasure, StatusUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := healthy()
			tc.mutate(&f)
			c := byID(Evaluate(f, Options{Now: now}))[tc.id]
			if c.Status != tc.want {
				t.Fatalf("%s = %s, want %s (value %d)", tc.id, c.Status, tc.want, c.Value)
			}
		})
	}
}

func TestUnknownHidesNumbers(t *testing.T) {
	f := healthy()
	f.Errors[GroupCoverage] = errors.New("timeout")
	for _, id := range []string{CtlScanCoverage, CtlSBOMCoverage, CtlProvenance} {
		c := byID(Evaluate(f, Options{Now: now}))[id]
		if c.Status != StatusUnknown || c.Value != 0 || c.Total != nil || c.Detail != nil {
			t.Errorf("%s: %+v, want unknown with no numbers", id, c)
		}
	}
}

func TestSummarizeOverall(t *testing.T) {
	cs := []Control{{Status: StatusPass}, {Status: StatusUnknown}, {Status: StatusNotApplicable}}
	if s := Summarize(cs); s.Overall != StatusUnknown || s.Applicable != 1 {
		t.Errorf("unknown must outrank pass: %+v", s)
	}
	cs = append(cs, Control{Status: StatusWarn})
	if s := Summarize(cs); s.Overall != StatusWarn {
		t.Errorf("want warn: %+v", s)
	}
	cs = append(cs, Control{Status: StatusFail})
	if s := Summarize(cs); s.Overall != StatusFail || s.Failing != 1 || s.Warning != 1 {
		t.Errorf("want fail: %+v", s)
	}
	if s := Summarize([]Control{{Status: StatusNotApplicable}}); s.Overall != StatusNotApplicable {
		t.Errorf("nothing applicable: %+v", s)
	}
}

// fakeSource counts gathers and can block them.
type fakeSource struct {
	gathers   atomic.Int32
	snapshots atomic.Int32
	release   chan struct{}
	histErr   error
}

func (f *fakeSource) Gather(ctx context.Context, _ uuid.UUID) Facts {
	f.gathers.Add(1)
	if f.release != nil {
		<-f.release
	}
	return healthy()
}
func (f *fakeSource) SaveSnapshot(context.Context, uuid.UUID, time.Time, Summary, []Control) error {
	f.snapshots.Add(1)
	return nil
}
func (f *fakeSource) History(context.Context, uuid.UUID, int) ([]DayPoint, error) {
	if f.histErr != nil {
		return nil, f.histErr
	}
	return []DayPoint{{Day: "2026-05-31", Passing: 13}}, nil
}
func (f *fakeSource) ActiveTenants(context.Context) ([]uuid.UUID, error) {
	return []uuid.UUID{uuid.New(), uuid.New()}, nil
}

func TestServiceCachesAndRefreshes(t *testing.T) {
	src := &fakeSource{}
	svc := NewService(src)
	clock := now
	svc.now = func() time.Time { return clock }
	tid := uuid.New()

	ov, err := svc.Overview(context.Background(), tid, false)
	if err != nil || ov.Summary.Overall != StatusPass || len(ov.History) != 1 {
		t.Fatalf("overview = %+v, %v", ov, err)
	}
	svc.Overview(context.Background(), tid, false)
	if src.gathers.Load() != 1 {
		t.Fatalf("second read should be cached; gathers = %d", src.gathers.Load())
	}
	// A refresh right away is absorbed by MinRefresh.
	svc.Overview(context.Background(), tid, true)
	if src.gathers.Load() != 1 {
		t.Fatalf("refresh within MinRefresh recomputed")
	}
	clock = clock.Add(MinRefresh + time.Second)
	svc.Overview(context.Background(), tid, true)
	if src.gathers.Load() != 2 {
		t.Fatalf("refresh after MinRefresh should recompute; gathers = %d", src.gathers.Load())
	}
	clock = clock.Add(DefaultTTL + time.Second)
	svc.Overview(context.Background(), tid, false)
	if src.gathers.Load() != 3 {
		t.Fatalf("expired entry should recompute; gathers = %d", src.gathers.Load())
	}
	if src.snapshots.Load() != 3 {
		t.Errorf("every computation should snapshot; got %d", src.snapshots.Load())
	}
	// Tenants are cached separately.
	svc.Overview(context.Background(), uuid.New(), false)
	if src.gathers.Load() != 4 {
		t.Errorf("other tenant served from the wrong cache entry")
	}
}

func TestServiceCoalescesConcurrentRequests(t *testing.T) {
	src := &fakeSource{release: make(chan struct{})}
	svc := NewService(src)
	tid := uuid.New()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.Overview(context.Background(), tid, false); err != nil {
				t.Error(err)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(src.release)
	wg.Wait()
	if n := src.gathers.Load(); n != 1 {
		t.Fatalf("20 concurrent requests ran %d computations, want 1", n)
	}
}

func TestServiceHistoryFailureKeepsControls(t *testing.T) {
	svc := NewService(&fakeSource{histErr: errors.New("no table")})
	ov, err := svc.Overview(context.Background(), uuid.New(), false)
	if err != nil || !ov.HistoryUnavailable || ov.History == nil || len(ov.Controls) == 0 {
		t.Fatalf("overview = %+v, %v", ov, err)
	}
}

func TestSnapshotAll(t *testing.T) {
	src := &fakeSource{}
	done, failed := NewService(src).SnapshotAll(context.Background())
	if done != 2 || failed != 0 || src.snapshots.Load() != 2 {
		t.Fatalf("done=%d failed=%d snapshots=%d", done, failed, src.snapshots.Load())
	}
}

// The reports to the authorities come from a paid module, if there is one.
func TestServiceAsksForReportDeadlines(t *testing.T) {
	status := func(reports func(context.Context, uuid.UUID) (ReportDeadlines, error)) Status {
		svc := NewService(&fakeSource{})
		svc.Reports = reports
		ov, err := svc.Overview(context.Background(), uuid.New(), false)
		if err != nil {
			t.Fatal(err)
		}
		return byID(ov.Controls)[CtlReportDeadlines].Status
	}
	if got := status(func(context.Context, uuid.UUID) (ReportDeadlines, error) {
		return ReportDeadlines{Open: 1, Overdue: 1}, nil
	}); got != StatusFail {
		t.Errorf("overdue: %s", got)
	}
	if got := status(func(context.Context, uuid.UUID) (ReportDeadlines, error) {
		return ReportDeadlines{}, errors.New("down")
	}); got != StatusUnknown {
		t.Errorf("unreadable: %s", got)
	}
}
