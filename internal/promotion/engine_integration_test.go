package promotion

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/securestor/securestor/internal/builds"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/pipelinegate"
	"github.com/securestor/securestor/internal/repository"
)

var migrateOnce sync.Once

func testDB(t *testing.T) *sql.DB {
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
	var merr error
	migrateOnce.Do(func() { merr = database.RunMigrations(db) })
	if merr != nil {
		t.Fatalf("migrations: %v", merr)
	}
	return db
}

func TestPromotionLifecycle(t *testing.T) {
	db := testDB(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	slug := "promo-" + uuid.NewString()[:8]
	var tenant, dev, qa, admin, group, repo, view uuid.UUID
	must(db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&tenant))
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	user := func(name string) uuid.UUID {
		var id uuid.UUID
		must(db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2, $2::varchar || '@example.test') RETURNING user_id`,
			tenant, slug+"-"+name).Scan(&id))
		return id
	}
	dev, qa, admin = user("dev"), user("qa"), user("admin")
	must(db.QueryRow(`INSERT INTO user_groups (tenant_id, display_name) VALUES ($1, 'qa') RETURNING group_id`, tenant).Scan(&group))
	_, err := db.Exec(`INSERT INTO user_group_members (group_id, user_id, tenant_id) VALUES ($1, $2, $3)`, group, qa, tenant)
	must(err)
	must(db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, tenant, slug).Scan(&repo))
	must(db.QueryRow(`INSERT INTO repositories (tenant_id, name, type, settings) VALUES ($1, $2, 'generic', '{"repository_type":"virtual"}')
		RETURNING repository_id`, tenant, slug+"-release").Scan(&view))

	ctx := database.WithTenantScope(context.Background(), tenant)
	failing := map[uuid.UUID]bool{}
	eval := func(_ context.Context, _, artifact uuid.UUID, _ pipelinegate.Requirements) (pipelinegate.Result, error) {
		if failing[artifact] {
			return pipelinegate.Result{Decision: pipelinegate.DecisionFail, Checks: []pipelinegate.Check{{Name: "vulnerabilities", Status: "fail", Detail: "2 critical"}}}, nil
		}
		return pipelinegate.Result{Decision: pipelinegate.DecisionPass, Allowed: true}, nil
	}
	store := NewStore(db)
	e := NewEngine(store, eval)
	l, err := store.Create(ctx, tenant, admin, LifecycleInput{Name: "firmware", Stages: []StageInput{
		{Name: "nightly", AutoPromote: true},
		{Name: "qa", Upstream: []string{"nightly"}, Approvals: 1, ApproverGroupID: &group},
		{Name: "release", Upstream: []string{"qa"}},
	}})
	must(err)
	must(store.SetView(ctx, tenant, view, "firmware", "qa"))

	bs := builds.NewStore(db)
	n := 0
	newBuild := func() (uuid.UUID, uuid.UUID) {
		n++
		var art uuid.UUID
		must(db.QueryRow(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by)
			VALUES ($1, $2, 'fw.bin', $3, 'generic', 1, 'sha256:' || $3::varchar, $4) RETURNING artifact_id`, tenant, repo, uuid.NewString()[:8], dev).Scan(&art))
		b, _, err := bs.Start(ctx, tenant, builds.Actor{UserID: dev}, builds.StartInput{Name: "fw", Number: uuid.NewString()[:6], Lifecycle: "firmware"})
		must(err)
		_, err = bs.Link(ctx, tenant, b.ID, builds.Actor{UserID: dev}, []uuid.UUID{art}, nil)
		must(err)
		_, err = bs.Finish(ctx, tenant, b.ID, builds.Actor{UserID: dev}, builds.FinishInput{Status: builds.StatusPassed})
		must(err)
		time.Sleep(10 * time.Millisecond) // distinct start times
		return b.ID, art
	}

	b1, a1 := newBuild()
	must(e.Tick(context.Background()))
	board, err := store.Board(ctx, tenant, "firmware", "")
	must(err)
	if board.Stages[0].Current == nil || board.Stages[0].Current.Build.ID != b1 || board.Stages[0].Current.Kind != KindAuto {
		t.Fatalf("nightly should promote automatically: %+v", board.Stages[0])
	}

	// qa waits for an approval from the qa group, never from whoever asked or built
	p, created, err := e.Request(ctx, tenant, Actor{UserID: dev}, b1, RequestInput{Stage: "qa", IdempotencyKey: "k1"})
	must(err)
	if !created || p.Status != StatusPending || p.DecidedAt != nil || !contains(p.WaitingFor, "approvals") {
		t.Fatalf("qa: %+v", p)
	}
	if again, created, _ := e.Request(ctx, tenant, Actor{UserID: dev}, b1, RequestInput{Stage: "qa", IdempotencyKey: "k1"}); created || again.ID != p.ID {
		t.Fatal("the same idempotency key returns the first request")
	}
	if _, err := e.Decide(ctx, tenant, Actor{UserID: dev}, p.ID, "approve", ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a non-member approving: %v", err)
	}
	_, err = db.Exec(`INSERT INTO user_group_members (group_id, user_id, tenant_id) VALUES ($1, $2, $3)`, group, dev, tenant)
	must(err)
	if _, err := e.Decide(ctx, tenant, Actor{UserID: dev}, p.ID, "approve", ""); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "asked for") {
		t.Fatalf("the requester approving: %v", err)
	}
	if aw, _, _ := e.AwaitingApproval(ctx, tenant, Actor{UserID: qa}, AwaitingQuery{}); len(aw) != 1 {
		t.Fatalf("qa should see one promotion to approve, got %d", len(aw))
	}
	p, err = e.Decide(ctx, tenant, Actor{UserID: qa}, p.ID, "approve", "HIL tests green")
	must(err)
	if p.Status != StatusPromoted || p.DecidedAt == nil || len(p.Approvals) != 1 {
		t.Fatalf("approved: %+v", p)
	}
	allowed, _, ok, err := store.ViewArtifacts(ctx, tenant, view)
	must(err)
	if !ok || !allowed[a1] {
		t.Fatalf("the qa view serves build 1: %v %v", ok, allowed)
	}

	// A decided promotion never changes and is never deleted.
	if _, err := db.Exec(`UPDATE promotions SET status = 'failed' WHERE promotion_id = $1`, p.ID); err == nil {
		t.Fatal("a decided promotion changed")
	}
	if _, err := db.Exec(`DELETE FROM promotions WHERE promotion_id = $1`, p.ID); err == nil {
		t.Fatal("a promotion was deleted")
	}

	// Build 2 follows; skipping qa is refused, overriding needs an admin and a reason.
	b2, a2 := newBuild()
	must(e.Tick(context.Background()))
	failed, created, err := e.Request(ctx, tenant, Actor{UserID: dev}, b2, RequestInput{Stage: "release"})
	must(err)
	if !created || failed.Status != StatusFailed || failed.DecidedAt == nil {
		t.Fatalf("release before qa: %+v", failed)
	}
	if _, _, err := e.Request(ctx, tenant, Actor{UserID: dev}, b2, RequestInput{Stage: "release", Override: true, Reason: "hotfix"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("override by a developer: %v", err)
	}
	p, _, err = e.Request(ctx, tenant, Actor{UserID: dev}, b2, RequestInput{Stage: "qa"})
	must(err)
	_, err = e.Decide(ctx, tenant, Actor{UserID: qa}, p.ID, "approve", "")
	must(err)

	// Build 1 is still in qa: promoting it again would be a rollback without its rules.
	for _, in := range []RequestInput{{Stage: "qa"}, {Stage: "qa", Override: true, Reason: "again"}} {
		if _, _, err := e.Request(ctx, tenant, Actor{UserID: admin, Admin: true}, b1, in); !errors.Is(err, ErrConflict) {
			t.Fatalf("promoting a build into a stage it is in: %v", err)
		}
	}

	// Roll qa back: build 1 is current again, build 2 leaves the view.
	if _, err := e.Rollback(ctx, tenant, Actor{UserID: dev}, "firmware", "qa", RollbackInput{Reason: "boot loop"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("rollback by a developer outside the promoter group: %v", err)
	}
	rb, err := e.Rollback(ctx, tenant, Actor{UserID: admin, Manager: true}, "firmware", "qa", RollbackInput{Reason: "boot loop on rev B boards"})
	must(err)
	if rb.Build.ID != b1 || rb.Kind != KindRollback {
		t.Fatalf("rollback: %+v", rb)
	}
	allowed, _, _, err = store.ViewArtifacts(ctx, tenant, view)
	must(err)
	if !allowed[a1] || allowed[a2] {
		t.Fatalf("after the rollback the view serves build 1 only: %v", allowed)
	}
	if id, err := store.CurrentArtifact(ctx, tenant, "firmware", "qa", "fw.bin", ""); err != nil || id != a1 {
		t.Fatalf("current qa firmware: %v %v", id, err)
	}
	// Build 2 was withdrawn, so it may ask to enter qa again.
	if p, created, err := e.Request(ctx, tenant, Actor{UserID: dev}, b2, RequestInput{Stage: "qa"}); err != nil || !created || p.Status != StatusPending {
		t.Fatalf("a withdrawn build asking again: %+v %v", p, err)
	}

	// A failing policy check fails the promotion with its reason.
	b3, a3 := newBuild()
	failing[a3] = true
	must(e.Tick(context.Background()))
	list, err := store.Promotions(ctx, tenant, PromotionFilter{BuildID: &b3})
	must(err)
	if len(list) != 1 || list[0].Status != StatusFailed || !strings.Contains(list[0].Checks[len(list[0].Checks)-1].Detail, "2 critical") {
		t.Fatalf("auto promotion of a failing build: %+v", list)
	}

	// A stage with promotions cannot be removed.
	_, err = store.Update(ctx, tenant, l.ID.String(), LifecycleInput{Name: "firmware", Stages: []StageInput{{Name: "nightly"}}})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("removing used stages: %v", err)
	}
}

// What was approved is what is served: a promoted artifact cannot be replaced, and
// a build whose artifact was replaced before cannot be promoted, even by override.
func TestPromotedContentCannotChange(t *testing.T) {
	db := testDB(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	slug := "content-" + uuid.NewString()[:8]
	var tenant, dev, repo uuid.UUID
	must(db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&tenant))
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	must(db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2, $2::varchar || '@example.test') RETURNING user_id`,
		tenant, slug).Scan(&dev))
	must(db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, tenant, slug).Scan(&repo))
	ctx := database.WithTenantScope(context.Background(), tenant)
	store, bs := NewStore(db), builds.NewStore(db)
	e := NewEngine(store, func(context.Context, uuid.UUID, uuid.UUID, pipelinegate.Requirements) (pipelinegate.Result, error) {
		return pipelinegate.Result{Decision: pipelinegate.DecisionPass, Allowed: true}, nil
	})
	_, err := store.Create(ctx, tenant, dev, LifecycleInput{Name: "fw", Stages: []StageInput{{Name: "qa"}}})
	must(err)

	artifacts := repository.NewArtifactRepository(db)
	upload := func(version, checksum string) (uuid.UUID, error) {
		by := dev.String()
		a := &models.Artifact{TenantID: tenant, RepositoryID: repo, Name: "fw.bin", Version: version, Type: "generic",
			Size: int64(len(checksum)), Checksum: checksum, UploadedBy: &by, Metadata: map[string]interface{}{}}
		err := artifacts.Create(a)
		return a.ID, err
	}
	actor := builds.Actor{UserID: dev}
	build := func(number string, artifact uuid.UUID) uuid.UUID {
		b, _, err := bs.Start(ctx, tenant, actor, builds.StartInput{Name: "fw", Number: number, Lifecycle: "fw"})
		must(err)
		_, err = bs.Link(ctx, tenant, b.ID, actor, []uuid.UUID{artifact}, nil)
		must(err)
		_, err = bs.Finish(ctx, tenant, b.ID, actor, builds.FinishInput{Status: builds.StatusPassed})
		must(err)
		return b.ID
	}
	admin := Actor{UserID: dev, Admin: true, Manager: true}

	a1, err := upload("1", "sha256:one")
	must(err)
	b1 := build("1", a1)
	p, _, err := e.Request(ctx, tenant, admin, b1, RequestInput{Stage: "qa"})
	must(err)
	if p.Status != StatusPromoted {
		t.Fatalf("promotion: %+v", p)
	}
	if _, err := upload("1", "sha256:two"); !errors.Is(err, repository.ErrPromoted) {
		t.Fatalf("replacing a promoted artifact: %v", err)
	}
	if id, err := upload("1", "sha256:one"); err != nil || id != a1 {
		t.Fatalf("uploading the same content again: %v %v", id, err)
	}

	// Replaced after the build finished, before the promotion.
	a2, err := upload("2", "sha256:one")
	must(err)
	b2 := build("2", a2)
	_, err = upload("2", "sha256:two")
	must(err)
	for _, in := range []RequestInput{{Stage: "qa"}, {Stage: "qa", Override: true, Reason: "hotfix"}} {
		p, _, err := e.Request(ctx, tenant, admin, b2, in)
		must(err)
		if last := p.Checks[len(p.Checks)-1]; p.Status != StatusFailed || last.Name != "content: fw.bin 2" || last.Status != CheckFail {
			t.Fatalf("promoting replaced content: %+v", p)
		}
	}
	d, err := bs.Detail(ctx, tenant, b2, nil)
	must(err)
	if a := d.Artifacts[0]; !a.Replaced || a.Checksum != "sha256:one" {
		t.Fatalf("the build shows what it produced: %+v", a)
	}
	// Uploading the original content again repairs the build.
	_, err = upload("2", "sha256:one")
	must(err)
	if p, _, err := e.Request(ctx, tenant, admin, b2, RequestInput{Stage: "qa"}); err != nil || p.Status != StatusPromoted {
		t.Fatalf("promoting the restored content: %+v %v", p, err)
	}

	// An upload racing with the promotion: never both.
	for i := 0; i < 20; i++ {
		v := "race-" + strconv.Itoa(i)
		a, err := upload(v, "sha256:one")
		must(err)
		b := build(v, a)
		var wg sync.WaitGroup
		var status string
		var uerr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			if p, _, err := e.Request(ctx, tenant, admin, b, RequestInput{Stage: "qa"}); err == nil {
				status = p.Status
			}
		}()
		go func() { defer wg.Done(); _, uerr = upload(v, "sha256:two") }()
		wg.Wait()
		if (status == StatusPromoted) == (uerr == nil) {
			t.Fatalf("race %d: promotion %q, upload %v", i, status, uerr)
		}
	}
}

// A soak time longer than the expiry of pending promotions completes, and a build
// that soaked for long still goes on to the next automatic stage.
func TestLongSoakCompletes(t *testing.T) {
	db := testDB(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	slug := "soak-" + uuid.NewString()[:8]
	var tenant, dev, repo, art uuid.UUID
	must(db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&tenant))
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	must(db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2, $2::varchar || '@example.test') RETURNING user_id`,
		tenant, slug).Scan(&dev))
	must(db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, tenant, slug).Scan(&repo))
	must(db.QueryRow(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by)
		VALUES ($1, $2, 'fw.bin', '1', 'generic', 1, 'sha256:x', $3) RETURNING artifact_id`, tenant, repo, dev).Scan(&art))
	ctx := database.WithTenantScope(context.Background(), tenant)
	store, bs := NewStore(db), builds.NewStore(db)
	e := NewEngine(store, func(context.Context, uuid.UUID, uuid.UUID, pipelinegate.Requirements) (pipelinegate.Result, error) {
		return pipelinegate.Result{Decision: pipelinegate.DecisionPass, Allowed: true}, nil
	})
	const day = 24 * time.Hour
	_, err := store.Create(ctx, tenant, dev, LifecycleInput{Name: "fw", Stages: []StageInput{
		{Name: "beta", AutoPromote: true, MinSoakSeconds: int(60 * day / time.Second)},
		{Name: "stable", Upstream: []string{"beta"}, AutoPromote: true},
		{Name: "signed", Upstream: []string{"beta"}, Approvals: 1},
	}})
	must(err)
	actor := builds.Actor{UserID: dev}
	b, _, err := bs.Start(ctx, tenant, actor, builds.StartInput{Name: "fw", Number: "1", Lifecycle: "fw"})
	must(err)
	_, err = bs.Link(ctx, tenant, b.ID, actor, []uuid.UUID{art}, nil)
	must(err)
	_, err = bs.Finish(ctx, tenant, b.ID, actor, builds.FinishInput{Status: builds.StatusPassed})
	must(err)
	statuses := func() map[string]string {
		t.Helper()
		must(e.Tick(context.Background()))
		list, err := store.Promotions(ctx, tenant, PromotionFilter{BuildID: &b.ID})
		must(err)
		out := map[string]string{}
		for _, p := range list {
			out[p.Stage] = p.Status
		}
		return out
	}
	if s := statuses(); s["beta"] != StatusPending {
		t.Fatalf("soaking: %v", s)
	}
	e.Now = func() time.Time { return time.Now().Add(20 * day) }
	if s := statuses(); s["beta"] != StatusPending {
		t.Fatalf("after 20 of 60 days: %v", s)
	}
	// 61 days later; the database's own clock decides on candidates, so age the build.
	e.Now = time.Now
	_, err = db.Exec(`UPDATE builds SET started_at = started_at - interval '61 days', finished_at = finished_at - interval '61 days' WHERE build_id = $1`, b.ID)
	must(err)
	_, err = db.Exec(`ALTER TABLE promotions DISABLE TRIGGER promotions_append_only`)
	must(err)
	_, err = db.Exec(`UPDATE promotions SET created_at = created_at - interval '61 days' WHERE build_id = $1`, b.ID)
	must(err)
	_, err = db.Exec(`ALTER TABLE promotions ENABLE TRIGGER promotions_append_only`)
	must(err)
	if s := statuses(); s["beta"] != StatusPromoted || s["stable"] != StatusPromoted {
		t.Fatalf("after 61 days: %v", s)
	}
	// Without a soak time, waiting for an approval still ends after 14 days.
	_, _, err = e.Request(ctx, tenant, actorOf(dev), b.ID, RequestInput{Stage: "signed"})
	must(err)
	e.Now = func() time.Time { return time.Now().Add(15 * day) }
	if s := statuses(); s["signed"] != StatusCancelled {
		t.Fatalf("expiry: %v", s)
	}
}

func actorOf(id uuid.UUID) Actor { return Actor{UserID: id} }

// Automatic promotion takes the newest build whose gate passes: a refused one does not
// block the build before it, a waiting one goes first, and a rollback revives nothing.
func TestAutoPromotionFallsBack(t *testing.T) {
	db := testDB(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	slug := "auto-" + uuid.NewString()[:8]
	var tenant, dev, repo uuid.UUID
	must(db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&tenant))
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	must(db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2, $2::varchar || '@example.test') RETURNING user_id`,
		tenant, slug).Scan(&dev))
	must(db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, tenant, slug).Scan(&repo))

	ctx := database.WithTenantScope(context.Background(), tenant)
	decision := map[uuid.UUID]pipelinegate.Result{}
	pass := pipelinegate.Result{Decision: pipelinegate.DecisionPass, Allowed: true}
	fail := pipelinegate.Result{Decision: pipelinegate.DecisionFail, Checks: []pipelinegate.Check{{Name: "vulnerabilities", Status: "fail"}}}
	wait := pipelinegate.Result{Decision: pipelinegate.DecisionPending, Checks: []pipelinegate.Check{{Name: "scan", Status: "pending"}}}
	store := NewStore(db)
	e := NewEngine(store, func(_ context.Context, _, artifact uuid.UUID, _ pipelinegate.Requirements) (pipelinegate.Result, error) {
		return decision[artifact], nil
	})
	_, err := store.Create(ctx, tenant, dev, LifecycleInput{Name: "fw", Stages: []StageInput{{Name: "nightly", AutoPromote: true}}})
	must(err)

	bs, actor := builds.NewStore(db), builds.Actor{UserID: dev}
	newBuild := func(number string, res pipelinegate.Result) (build, artifact uuid.UUID) {
		t.Helper()
		must(db.QueryRow(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by)
			VALUES ($1, $2, 'fw.bin', $3, 'generic', 1, 'sha256:x', $4) RETURNING artifact_id`, tenant, repo, number, dev).Scan(&artifact))
		decision[artifact] = res
		b, _, err := bs.Start(ctx, tenant, actor, builds.StartInput{Name: "fw", Number: number, Lifecycle: "fw"})
		must(err)
		_, err = bs.Link(ctx, tenant, b.ID, actor, []uuid.UUID{artifact}, nil)
		must(err)
		_, err = bs.Finish(ctx, tenant, b.ID, actor, builds.FinishInput{Status: builds.StatusPassed})
		must(err)
		time.Sleep(10 * time.Millisecond) // distinct start times
		return b.ID, artifact
	}
	tick := func(want string) {
		t.Helper()
		must(e.Tick(context.Background()))
		board, err := store.Board(ctx, tenant, "fw", "")
		must(err)
		got := "none"
		if c := board.Stages[0].Current; c != nil {
			got = c.Build.Number
		}
		if got != want {
			t.Fatalf("nightly has build %s, want %s", got, want)
		}
	}
	tries := func(build uuid.UUID, want int) {
		t.Helper()
		list, err := store.Promotions(ctx, tenant, PromotionFilter{BuildID: &build})
		must(err)
		if len(list) != want {
			t.Fatalf("build has %d promotions, want %d: %+v", len(list), want, list)
		}
	}

	newBuild("1", pass)
	tick("1")

	// Two refused builds on top of a good one: the good one enters, in the same tick.
	newBuild("2", pass)
	b3, _ := newBuild("3", fail)
	newBuild("4", fail)
	tick("2")
	tick("2")
	tries(b3, 1) // a refused build is not tried again

	// Build 6 waits for its scan: build 5 stays out until 6 is refused.
	b5, _ := newBuild("5", pass)
	_, a6 := newBuild("6", wait)
	tick("2")
	tries(b5, 0)
	decision[a6] = fail
	tick("5")

	// Build 7 is passed over for 8. Rolling 8 back returns to 5 and does not bring 7 in.
	b7, _ := newBuild("7", pass)
	newBuild("8", pass)
	tick("8")
	_, err = e.Rollback(ctx, tenant, Actor{UserID: dev, Admin: true, Manager: true}, "fw", "nightly", RollbackInput{Reason: "boot loop"})
	must(err)
	tick("5")
	tries(b7, 0)
	newBuild("9", pass)
	tick("9")
}
