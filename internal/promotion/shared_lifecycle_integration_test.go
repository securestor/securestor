package promotion

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/builds"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/pipelinegate"
)

// fixture is a tenant whose projects share a lifecycle.
type fixture struct {
	t                 *testing.T
	db                *sql.DB
	ctx               context.Context
	tenant, dev, repo uuid.UUID
	store             *Store
	e                 *Engine
	mu                sync.Mutex
	checked           map[uuid.UUID]int // gate runs by artifact
}

func (f *fixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func newFixture(t *testing.T, stages ...StageInput) *fixture {
	t.Helper()
	f := &fixture{t: t, db: testDB(t), checked: map[uuid.UUID]int{}}
	slug := "shared-" + uuid.NewString()[:8]
	f.must(f.db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&f.tenant))
	t.Cleanup(func() { _, _ = f.db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, f.tenant) })
	f.must(f.db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2, $2::varchar || '@example.test') RETURNING user_id`,
		f.tenant, slug).Scan(&f.dev))
	f.must(f.db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`,
		f.tenant, slug).Scan(&f.repo))
	f.ctx = database.WithTenantScope(context.Background(), f.tenant)
	f.store = NewStore(f.db)
	f.e = NewEngine(f.store, func(_ context.Context, _, artifact uuid.UUID, _ pipelinegate.Requirements) (pipelinegate.Result, error) {
		f.mu.Lock()
		f.checked[artifact]++
		f.mu.Unlock()
		return pipelinegate.Result{Decision: pipelinegate.DecisionPass, Allowed: true}, nil
	})
	_, err := f.store.Create(f.ctx, f.tenant, f.dev, LifecycleInput{Name: "standard", Stages: stages})
	f.must(err)
	return f
}

// build reports a passed build of a project with one artifact.
func (f *fixture) build(project, number, file string) (build, artifact uuid.UUID) {
	f.t.Helper()
	f.must(f.db.QueryRow(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by)
		VALUES ($1, $2, $3, $4, 'generic', 1, $6, $5) RETURNING artifact_id`,
		f.tenant, f.repo, file, project+"-"+number, f.dev, fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(file+project+"-"+number)))).Scan(&artifact))
	bs, actor := builds.NewStore(f.db), builds.Actor{UserID: f.dev}
	b, _, err := bs.Start(f.ctx, f.tenant, actor, builds.StartInput{Name: project, Number: number, Lifecycle: "standard"})
	f.must(err)
	_, err = bs.Link(f.ctx, f.tenant, b.ID, actor, []uuid.UUID{artifact}, nil)
	f.must(err)
	_, err = bs.Finish(f.ctx, f.tenant, b.ID, actor, builds.FinishInput{Status: builds.StatusPassed})
	f.must(err)
	time.Sleep(5 * time.Millisecond) // distinct start times
	return b.ID, artifact
}

func (f *fixture) promote(build uuid.UUID, stage string) {
	f.t.Helper()
	p, _, err := f.e.Request(f.ctx, f.tenant, Actor{UserID: f.dev}, build, RequestInput{Stage: stage})
	f.must(err)
	if p.Status != StatusPromoted {
		f.t.Fatalf("%s #%s to %s: %+v", p.Build.Name, p.Build.Number, stage, p)
	}
}

func (f *fixture) rollback(stage string, in RollbackInput) (*Promotion, error) {
	in.Reason = "broken"
	return f.e.Rollback(f.ctx, f.tenant, Actor{UserID: f.dev, Manager: true}, "standard", stage, in)
}

// in lists "project#current<previous" of a stage, by project.
func (f *fixture) in(stage string) string {
	f.t.Helper()
	board, err := f.store.Board(f.ctx, f.tenant, "standard", "")
	f.must(err)
	return describe(f.t, board, stage)
}

func describe(t *testing.T, board *Board, stage string) string {
	t.Helper()
	for _, col := range board.Stages {
		if col.Stage.Name != stage {
			continue
		}
		var out []string
		for _, p := range col.Projects {
			s := p.Name + "#" + p.Current.Build.Number
			if p.Previous != nil {
				s += "<" + p.Previous.Build.Number
			}
			out = append(out, s)
		}
		// newest promotion first; sorted here
		for i := range out {
			for j := i + 1; j < len(out); j++ {
				if out[j] < out[i] {
					out[i], out[j] = out[j], out[i]
				}
			}
		}
		return strings.Join(out, " ")
	}
	t.Fatalf("no stage %s", stage)
	return ""
}

// Projects that share a lifecycle do not touch each other: each has its own current
// build, its own rollback, its own automatic promotions and its own stable address.
func TestProjectsShareALifecycle(t *testing.T) {
	f := newFixture(t, StageInput{Name: "dev", AutoPromote: true}, StageInput{Name: "release", Upstream: []string{"dev"}})
	pay1, payFile1 := f.build("payments", "1", "app.bin")
	portal1, portalFile1 := f.build("portal", "1", "app.bin")
	f.must(f.e.Tick(context.Background()))
	if got := f.in("dev"); got != "payments#1 portal#1" {
		t.Fatalf("both projects are promoted automatically: %s", got)
	}

	f.promote(pay1, "release")
	if _, err := f.store.CurrentArtifact(f.ctx, f.tenant, "standard", "release", "app.bin", ""); err != nil {
		t.Fatalf("one project has the file, so its name is not needed: %v", err)
	}
	f.promote(portal1, "release")
	if _, err := f.store.CurrentArtifact(f.ctx, f.tenant, "standard", "release", "app.bin", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("two projects have the file: %v", err)
	}
	for project, want := range map[string]uuid.UUID{"payments": payFile1, "portal": portalFile1} {
		if id, err := f.store.CurrentArtifact(f.ctx, f.tenant, "standard", "release", "app.bin", project); err != nil || id != want {
			t.Fatalf("file of %s: %v %v", project, id, err)
		}
	}

	// A rollback never crosses projects, and never guesses which one is meant.
	if p, err := f.rollback("release", RollbackInput{Build: "portal"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("portal has no earlier build: %+v %v", p, err)
	}
	if p, err := f.rollback("release", RollbackInput{}); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "2 projects") {
		t.Fatalf("rollback without a project: %+v %v", p, err)
	}
	if _, err := f.rollback("release", RollbackInput{Build: "portal", BuildID: &pay1}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a build of another project: %v", err)
	}

	portal2, _ := f.build("portal", "2", "app.bin")
	f.must(f.e.Tick(context.Background()))
	f.promote(portal2, "release")
	pay2, _ := f.build("payments", "2", "app.bin")
	f.must(f.e.Tick(context.Background()))
	f.promote(pay2, "release")
	if got := f.in("release"); got != "payments#2<1 portal#2<1" {
		t.Fatalf("before the rollback: %s", got)
	}
	p, err := f.rollback("release", RollbackInput{Build: "portal"})
	f.must(err)
	if p.Build.ID != portal1 || f.in("release") != "payments#2<1 portal#1" {
		t.Fatalf("rolling portal back: %s #%s, now %s", p.Build.Name, p.Build.Number, f.in("release"))
	}

	// Rolling back an earlier stage takes the build out of the later ones too.
	_, err = f.rollback("dev", RollbackInput{Build: "payments"})
	f.must(err)
	if dev, rel := f.in("dev"), f.in("release"); dev != "payments#1 portal#2<1" || rel != "payments#1 portal#1" {
		t.Fatalf("after rolling dev back: dev %s, release %s", dev, rel)
	}

	board, err := f.store.Board(f.ctx, f.tenant, "standard", "portal")
	f.must(err)
	if describe(t, board, "release") != "portal#1" || len(board.Builds) != 2 || strings.Join(board.Projects, " ") != "payments portal" {
		t.Fatalf("the board of one project: %+v", board)
	}
	for _, r := range board.Recent {
		if r.Build.Name != "portal" {
			t.Fatalf("history of another project: %+v", r)
		}
	}
}

// The migration works out the same rows from the history as the engine does.
func TestCurrentBuildsFromHistory(t *testing.T) {
	f := newFixture(t, StageInput{Name: "dev"}, StageInput{Name: "release", Upstream: []string{"dev"}})
	for _, project := range []string{"payments", "portal"} {
		for _, n := range []string{"1", "2", "3"} {
			b, _ := f.build(project, n, "app.bin")
			f.promote(b, "dev")
			f.promote(b, "release")
		}
	}
	_, err := f.rollback("release", RollbackInput{Build: "portal"})
	f.must(err)
	_, err = f.rollback("dev", RollbackInput{Build: "payments"})
	f.must(err)
	rows := func() string {
		var out string
		f.must(f.db.QueryRow(`SELECT string_agg(concat_ws(' ', stage_id, build_name, build_id, previous_build_id, promotion_id, since), E'\n'
			ORDER BY stage_id, build_name) FROM stage_current_builds WHERE tenant_id = $1`, f.tenant).Scan(&out))
		return out
	}
	want := rows()
	raw, err := os.ReadFile("../database/schema/0034_stage_current_builds.up.sql")
	f.must(err)
	insert := string(raw)[strings.Index(string(raw), "INSERT INTO stage_current_builds"):]
	insert = insert[:strings.Index(insert, ";")]
	_, err = f.db.Exec(`DELETE FROM stage_current_builds WHERE tenant_id = $1`, f.tenant)
	f.must(err)
	_, err = f.db.Exec(insert + ` AND r.tenant_id = '` + f.tenant.String() + `'`)
	f.must(err)
	if got := rows(); got != want || strings.Count(got, "\n") != 3 {
		t.Fatalf("from the history:\n%s\nby the engine:\n%s", got, want)
	}
}

// Promotions and rollbacks of a project at the same time take turns.
func TestConcurrentPromotionsOfAProject(t *testing.T) {
	f := newFixture(t, StageInput{Name: "dev"})
	const n = 12
	var ids []uuid.UUID
	for i := 0; i < n; i++ {
		b, _ := f.build("payments", fmt.Sprint(i), "app.bin")
		ids = append(ids, b)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2*n)
	for _, id := range ids {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _, err := f.e.Request(f.ctx, f.tenant, Actor{UserID: f.dev}, id, RequestInput{Stage: "dev"})
			errs <- err
		}()
		go func() {
			defer wg.Done()
			if _, err := f.rollback("dev", RollbackInput{}); err != nil && !errors.Is(err, ErrConflict) {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		f.must(err)
	}
	var current, latest uuid.UUID
	f.must(f.db.QueryRow(`SELECT build_id FROM stage_current_builds WHERE tenant_id = $1`, f.tenant).Scan(&current))
	f.must(f.db.QueryRow(`SELECT p.build_id FROM promotions p JOIN build_stages bs ON bs.build_id = p.build_id AND bs.stage_id = p.stage_id
		WHERE p.tenant_id = $1 AND p.status = 'promoted' ORDER BY p.decided_at DESC LIMIT 1`, f.tenant).Scan(&latest))
	if current != latest {
		t.Fatalf("current %s, latest promotion %s", current, latest)
	}
}

// A long queue of promotions that wait for people does not hold up one that is ready,
// and is not checked again at every tick.
func TestLongApprovalQueue(t *testing.T) {
	f := newFixture(t, StageInput{Name: "dev"}, StageInput{Name: "signed", Approvals: 1})
	_, shared := f.build("payments", "1", "app.bin")
	exec := func(q string, args ...any) {
		t.Helper()
		_, err := f.db.Exec(q, args...)
		f.must(err)
	}
	exec(`INSERT INTO builds (tenant_id, name, number, status, lifecycle_id, finished_at, created_by)
		SELECT $1, 'service-' || g, '1', 'passed', l.lifecycle_id, now(), $2 FROM lifecycles l, generate_series(1, 520) g WHERE l.tenant_id = $1`, f.tenant, f.dev)
	exec(`INSERT INTO build_artifacts (build_id, artifact_id, tenant_id, checksum)
		SELECT b.build_id, a.artifact_id, $1, a.checksum FROM builds b, artifacts a WHERE b.tenant_id = $1 AND b.name LIKE 'service-%' AND a.artifact_id = $2`, f.tenant, shared)
	exec(`INSERT INTO promotions (tenant_id, build_id, lifecycle_id, stage_id, kind, status, waiting_for, created_at, checked_at)
		SELECT $1, b.build_id, b.lifecycle_id, s.stage_id, 'promote', 'pending', '{approvals}', now() - interval '1 hour', now()
		FROM builds b JOIN lifecycle_stages s ON s.lifecycle_id = b.lifecycle_id AND s.name = 'signed'
		WHERE b.tenant_id = $1 AND b.name LIKE 'service-%'`, f.tenant)
	ready, _ := f.build("portal", "1", "app.bin")
	exec(`INSERT INTO promotions (tenant_id, build_id, lifecycle_id, stage_id, kind, status, waiting_for, checked_at)
		SELECT $1, $2, s.lifecycle_id, s.stage_id, 'promote', 'pending', '{checks}', now()
		FROM lifecycle_stages s WHERE s.tenant_id = $1 AND s.name = 'dev'`, f.tenant, ready)
	f.must(f.e.Tick(context.Background()))
	if got := f.in("dev"); got != "portal#1" {
		t.Fatalf("the ready promotion behind 520 waiting ones: %q", got)
	}
	if n := f.checked[shared]; n != 0 {
		t.Fatalf("%d gates ran for promotions that only wait for approvals", n)
	}
	// Without the approval rule they all complete, whatever their number.
	l, err := f.store.Get(f.ctx, f.tenant, "standard")
	f.must(err)
	_, err = f.store.Update(f.ctx, f.tenant, l.ID.String(), LifecycleInput{Name: "standard", Stages: []StageInput{{Name: "dev"}, {Name: "signed"}}})
	f.must(err)
	f.must(f.e.Tick(context.Background()))
	board, err := f.store.Board(f.ctx, f.tenant, "standard", "")
	f.must(err)
	if c := board.Stages[1]; c.PendingCount != 0 || c.ProjectCount != 520 || len(c.Projects) != maxBoardProjects {
		t.Fatalf("after dropping the approval: %d pending, %d projects, %d listed", c.PendingCount, c.ProjectCount, len(c.Projects))
	}
}

// A burst of requests for one project leaves database connections for the policy
// checks, which use their own.
func TestBurstLeavesConnections(t *testing.T) {
	f := newFixture(t, StageInput{Name: "dev"})
	const n = 40
	var ids []uuid.UUID
	for i := 0; i < n; i++ {
		b, _ := f.build("payments", fmt.Sprint(i), "app.bin")
		ids = append(ids, b)
	}
	f.e.Evaluate = func(ctx context.Context, _, _ uuid.UUID, _ pipelinegate.Requirements) (pipelinegate.Result, error) {
		_, err := f.db.ExecContext(ctx, `SELECT pg_sleep(0.02)`)
		return pipelinegate.Result{Decision: pipelinegate.DecisionPass, Allowed: true}, err
	}
	f.db.SetMaxOpenConns(25) // as the server
	ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := f.e.Request(ctx, f.tenant, Actor{UserID: f.dev}, id, RequestInput{Stage: "dev"})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		f.must(err)
	}
}

// The overview lists each project once, with its place in its own lifecycle.
func TestProjectsOverview(t *testing.T) {
	f := newFixture(t, StageInput{Name: "dev"}, StageInput{Name: "qa", Approvals: 1}, StageInput{Name: "release"})
	_, err := f.store.Create(f.ctx, f.tenant, f.dev, LifecycleInput{Name: "short", Stages: []StageInput{{Name: "live"}}})
	f.must(err)
	list := func(q ProjectQuery) (string, int) {
		t.Helper()
		page, err := f.store.Projects(f.ctx, f.tenant, q)
		f.must(err)
		var out []string
		for _, p := range page.Projects {
			s := p.Name + "@" + p.Lifecycle + ":"
			for _, st := range p.Stages {
				s += " " + st.Name
				if st.Current != nil {
					s += "#" + st.Current.Number
				}
				if st.Waiting > 0 {
					s += "!"
				}
			}
			out = append(out, s)
		}
		return strings.Join(out, " | "), page.Total
	}
	expect := func(q ProjectQuery, want string, total int) {
		t.Helper()
		if got, n := list(q); got != want || n != total {
			t.Fatalf("%+v:\n got %s (%d)\nwant %s (%d)", q, got, n, want, total)
		}
	}
	expect(ProjectQuery{}, "", 0)

	pay1, _ := f.build("payments", "1", "a.bin")
	f.promote(pay1, "dev")
	f.promote(pay1, "release")
	portal1, _ := f.build("Portal", "1", "a.bin")
	f.promote(portal1, "dev")
	_, _, err = f.e.Request(f.ctx, f.tenant, Actor{UserID: f.dev}, portal1, RequestInput{Stage: "qa"})
	f.must(err)
	// a project that moved to another lifecycle shows only the new one
	_, err = f.db.Exec(`INSERT INTO builds (tenant_id, name, number, status, finished_at, lifecycle_id) SELECT $1, n, x, 'passed', now(), l.lifecycle_id
		FROM (VALUES ('moved', '1', 'standard'), ('moved', '2', 'short')) v(n, x, l0) JOIN lifecycles l ON l.name = v.l0 AND l.tenant_id = $1`, f.tenant)
	f.must(err)
	_, err = f.db.Exec(`UPDATE builds SET started_at = now() - interval '1 day' * (3 - number::int) WHERE tenant_id = $1 AND name = 'moved'`, f.tenant)
	f.must(err)
	_, err = f.db.Exec(`INSERT INTO builds (tenant_id, name, number, status, finished_at) VALUES ($1, 'loose', '1', 'passed', now())`, f.tenant)
	f.must(err)

	const pay, portal, moved = "payments@standard: dev#1 qa release#1", "Portal@standard: dev#1 qa! release", "moved@short: live"
	expect(ProjectQuery{}, portal+" | "+pay+" | "+moved, 3)
	expect(ProjectQuery{Search: " PORT "}, portal, 1)
	expect(ProjectQuery{Search: "%"}, "", 0)
	expect(ProjectQuery{Lifecycle: "short"}, moved, 1)
	expect(ProjectQuery{Status: ProjectsWaiting}, portal, 1)
	expect(ProjectQuery{Status: ProjectsUnreleased}, portal, 1)
	expect(ProjectQuery{Limit: 1, Offset: 1}, pay, 3)
	expect(ProjectQuery{Offset: 10}, "", 3)
	if _, err := f.store.Projects(f.ctx, f.tenant, ProjectQuery{Status: "x"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown status: %v", err)
	}
	pay2, _ := f.build("payments", "2", "a.bin")
	f.promote(pay2, "dev")
	expect(ProjectQuery{Status: ProjectsUnreleased, Search: "pay"}, "payments@standard: dev#2 qa release#1", 1)
	other, err := f.store.Projects(database.WithTenantScope(context.Background(), uuid.New()), uuid.New(), ProjectQuery{})
	if err != nil || other.Total != 0 {
		t.Fatalf("another tenant: %+v %v", other, err)
	}

	// The history of one project pages back to its first promotion.
	var numbers []string
	filter := PromotionFilter{Build: "payments", Status: StatusDecided, Limit: 2}
	for {
		page, err := f.store.Promotions(f.ctx, f.tenant, filter)
		f.must(err)
		for _, p := range page {
			numbers = append(numbers, p.Build.Number+p.Stage)
		}
		if len(page) < filter.Limit {
			break
		}
		filter.Before = &page[len(page)-1].ID
	}
	if got := strings.Join(numbers, " "); got != "2dev 1release 1dev" {
		t.Fatalf("history: %s", got)
	}
}
