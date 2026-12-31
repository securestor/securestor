package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/builds"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/pipelinegate"
	"github.com/securestor/securestor/internal/products"
	"github.com/securestor/securestor/internal/promotion"
)

type releaseFixture struct {
	t                  *testing.T
	db                 *sql.DB
	ctx                context.Context
	tenant, user, repo uuid.UUID
	products           *products.Store
	devices            *embedded.Service
	e                  *promotion.Engine
}

func (f *releaseFixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *releaseFixture) id(q string, args ...any) (id uuid.UUID) {
	f.t.Helper()
	f.must(f.db.QueryRow(q, args...).Scan(&id))
	return id
}

func newReleaseFixture(t *testing.T) *releaseFixture {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	db, err := database.Open(url) // as the server does: times are in UTC
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	f := &releaseFixture{t: t, db: db}
	slug := "rel-" + uuid.NewString()[:8]
	f.tenant = f.id(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, f.tenant) })
	f.user = f.id(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2, $2::varchar || '@example.test') RETURNING user_id`, f.tenant, slug)
	f.repo = f.newRepo(slug)
	f.ctx = database.WithTenantScope(context.Background(), f.tenant)
	f.products, f.devices = products.NewStore(db), embedded.NewService(db, nil)
	f.e = promotion.NewEngine(promotion.NewStore(db), func(context.Context, uuid.UUID, uuid.UUID, pipelinegate.Requirements) (pipelinegate.Result, error) {
		return pipelinegate.Result{Decision: pipelinegate.DecisionPass, Allowed: true}, nil
	})
	f.e.Products, f.e.Rollouts = productReleases(f.products), deviceUpdates(f.devices)
	_, err = f.e.Store.Create(f.ctx, f.tenant, f.user, promotion.LifecycleInput{Name: "fw", Stages: []promotion.StageInput{
		{Name: "dev"},
		{Name: "beta", Upstream: []string{"dev"}, OTAChannel: "beta", OTAStartPercentage: 10},
		{Name: "release", Upstream: []string{"beta"}, ProductRelease: true, OTAChannel: "stable"},
	}})
	f.must(err)
	return f
}

func (f *releaseFixture) newRepo(name string) uuid.UUID {
	f.t.Helper()
	return f.id(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'firmware') RETURNING repository_id`, f.tenant, name)
}

// build reports a passed build; files are "name" or "name@hardware".
func (f *releaseFixture) build(project, number, version string, repo uuid.UUID, files ...string) uuid.UUID {
	f.t.Helper()
	bs, actor := builds.NewStore(f.db), builds.Actor{UserID: f.user}
	b, _, err := bs.Start(f.ctx, f.tenant, actor, builds.StartInput{Name: project, Number: number, Version: version, Lifecycle: "fw"})
	f.must(err)
	var ids []uuid.UUID
	for _, file := range files {
		name, hw, _ := strings.Cut(file, "@")
		a := f.id(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum) VALUES ($1, $2, $3, $4, $5, 1, $6) RETURNING artifact_id`,
			f.tenant, repo, name, version, map[bool]string{true: "generic", false: "firmware"}[strings.HasSuffix(name, ".txt")], "sha256:"+uuid.NewString())
		if hw != "" {
			_, err := f.db.Exec(`INSERT INTO embedded_artifact_metadata (artifact_id, tenant_id, repository_id, artifact_type, hw_target) VALUES ($1, $2, $3, 'firmware', $4)`,
				a, f.tenant, repo, hw)
			f.must(err)
		}
		ids = append(ids, a)
	}
	_, err = bs.Link(f.ctx, f.tenant, b.ID, actor, ids, nil)
	f.must(err)
	_, err = bs.Finish(f.ctx, f.tenant, b.ID, actor, builds.FinishInput{Status: builds.StatusPassed})
	f.must(err)
	return b.ID
}

func (f *releaseFixture) promote(b uuid.UUID, stages ...string) {
	f.t.Helper()
	for _, s := range stages {
		p, _, err := f.e.Request(f.ctx, f.tenant, promotion.Actor{UserID: f.user}, b, promotion.RequestInput{Stage: s})
		f.must(err)
		if p.Status != promotion.StatusPromoted {
			f.t.Fatalf("to %s: %+v", s, p)
		}
		f.publish()
	}
}

func (f *releaseFixture) publish() {
	f.t.Helper()
	f.must(f.e.Publish(context.Background()))
}

// rollouts lists the rollouts of a channel, by version and file.
func (f *releaseFixture) rollouts(channel string) string {
	f.t.Helper()
	var s string
	f.must(f.db.QueryRow(`SELECT COALESCE(string_agg(o.version || ' ' || a.name || ' ' || o.status || ' ' || o.rollout_pct, ', ' ORDER BY o.version, a.name, o.created_at), '')
		FROM ota_releases o JOIN artifacts a ON a.artifact_id = o.artifact_id WHERE o.tenant_id = $1 AND o.channel = $2`, f.tenant, channel).Scan(&s))
	return s
}

func (f *releaseFixture) publication(stage, project, kind string) promotion.Publication {
	f.t.Helper()
	list, err := f.e.Store.Publications(f.ctx, f.tenant, "fw", stage, nil)
	f.must(err)
	for _, p := range list {
		if p.Project == project && p.Kind == kind {
			return p
		}
	}
	return promotion.Publication{}
}

func (f *releaseFixture) want(what, got, want string) {
	f.t.Helper()
	if got != want {
		f.t.Fatalf("%s:\n got %s\nwant %s", what, got, want)
	}
}

func (f *releaseFixture) rollout(action, channel string, pct int) {
	f.t.Helper()
	rows, err := f.db.Query(`SELECT release_id FROM ota_releases WHERE tenant_id = $1 AND channel = $2 AND status IN ('draft', 'rolling_out', 'paused')`, f.tenant, channel)
	f.must(err)
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		f.must(rows.Scan(&id))
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		_, err := f.devices.UpdateRollout(f.ctx, f.tenant, id, &embedded.RolloutAction{Action: action, Percentage: pct})
		f.must(err)
	}
}

func (f *releaseFixture) offered(channel, hw, version string) string {
	f.t.Helper()
	o, reason, err := f.devices.CheckForUpdate(f.ctx, f.tenant, f.repo, channel, &embedded.DeviceCheck{DeviceID: uuid.NewString(), CurrentVersion: version, HWTarget: hw})
	f.must(err)
	if o == nil {
		return reason
	}
	return o.Version
}

// The whole way: a build reaches some devices, then the product and all devices; a
// later one is rolled back.
func TestBuildsReachProductsAndDevices(t *testing.T) {
	f := newReleaseFixture(t)
	b1 := f.build("headset", "1", "1.0.0", f.repo, "left.bin@left", "right.bin@right", "notes.txt")
	f.promote(b1, "dev", "beta")
	f.want("each hardware has its rollout", f.rollouts("beta"), "1.0.0 left.bin rolling_out 10, 1.0.0 right.bin rolling_out 10")

	// The next gate looks at the devices that have it.
	gate := func() string {
		c, err := f.e.Check(f.ctx, f.tenant, b1, "release")
		f.must(err)
		for _, ch := range c.Checks {
			if ch.Name == "rollout: beta" {
				return ch.Status + ": " + ch.Detail
			}
		}
		return "none"
	}
	f.want("running", gate(), "pass: 0 devices installed it, 0 failed")
	f.rollout("pause", "beta", 0)
	f.want("paused", gate(), "pending: the rollout is paused; 0 devices installed it, 0 failed")
	f.rollout("resume", "beta", 0)
	f.rollout("complete", "beta", 0)
	f.want("device, left", f.offered("beta", "left", "0.9.0"), "1.0.0")
	f.want("device, other hardware", f.offered("beta", "center", "0.9.0"), "up to date")

	// Without a product there is nothing to release, until the project joins one.
	f.promote(b1, "release")
	if p := f.publication("release", "headset", promotion.PublishProduct); p.Status != promotion.PublicationSkipped {
		t.Fatalf("%+v", p)
	}
	f.want("an administrator starts it", f.rollouts("stable"), "1.0.0 left.bin draft 0, 1.0.0 right.bin draft 0")
	prod, err := f.products.CreateProduct(f.ctx, f.tenant, products.ProductInput{Name: "Headset"}, "me")
	f.must(err)
	names, err := f.products.SetProjects(f.ctx, f.tenant, prod.ID, []string{"headset", " headset "}, nil)
	f.must(err)
	f.want("projects", strings.Join(names, ","), "headset")
	f.publish()
	p := f.publication("release", "headset", promotion.PublishProduct)
	if p.Status != promotion.PublicationDone || p.Detail != "Release Headset 1.0.0" || len(p.Products) != 1 {
		t.Fatalf("%+v", p)
	}
	rel, err := f.products.GetRelease(f.ctx, f.tenant, prod.ID, p.Products[0].ReleaseID)
	f.must(err)
	if rel.Status != products.ReleaseReleased || rel.ReleasedAt == nil || rel.SupportUntil == nil || len(rel.Artifacts) != 3 {
		t.Fatalf("%+v", rel)
	}

	// A planned release is completed; its later support date stays.
	_, err = f.products.CreateRelease(f.ctx, f.tenant, prod.ID, products.ReleaseInput{Version: "1.1.0", Status: "planned", SupportUntil: "2099-01-01", Notes: "plan"}, "me")
	f.must(err)
	b2 := f.build("headset", "2", "1.1.0", f.repo, "left.bin@left", "right.bin@right")
	f.promote(b2, "dev", "beta")
	f.want("the newer one takes over", f.rollouts("beta"),
		"1.0.0 left.bin superseded 100, 1.0.0 right.bin superseded 100, 1.1.0 left.bin rolling_out 10, 1.1.0 right.bin rolling_out 10")
	f.promote(b2, "release")
	var plan string
	f.must(f.db.QueryRow(`SELECT status || ' ' || support_until || ' ' || notes || ' ' || (released_at = CURRENT_DATE) FROM product_releases WHERE product_id = $1 AND version = '1.1.0'`, prod.ID).Scan(&plan))
	f.want("planned release", plan, "released 2099-01-01 plan true")

	// Rolled back in beta: it leaves release too, and no device gets it any more.
	_, err = f.e.Rollback(f.ctx, f.tenant, promotion.Actor{UserID: f.user, Manager: true}, "fw", "beta", promotion.RollbackInput{Reason: "boot loop"})
	f.must(err)
	f.publish()
	f.want("beta goes back", f.rollouts("beta"),
		"1.0.0 left.bin completed 100, 1.0.0 right.bin completed 100, 1.1.0 left.bin rolled_back 0, 1.1.0 right.bin rolled_back 0")
	f.want("stable: never started, so nothing goes back", f.rollouts("stable"),
		"1.0.0 left.bin draft 0, 1.0.0 right.bin draft 0, 1.1.0 left.bin rolled_back 0, 1.1.0 right.bin rolled_back 0")
	f.want("devices", f.offered("beta", "left", "0.9.0"), "1.0.0")
	out, err := f.e.Store.Releases(f.ctx, f.tenant, []uuid.UUID{b2}, nil)
	f.must(err)
	if r := out[b2]; len(r.Products) != 1 || r.Products[0].Status != "released" || len(r.Rollouts) != 4 {
		t.Fatalf("the release stays on record: %+v", r)
	}
	if out, _ = f.e.Store.Releases(f.ctx, f.tenant, []uuid.UUID{b2}, map[uuid.UUID]bool{f.repo: true}); len(out[b2].Rollouts) != 0 {
		t.Fatalf("a hidden repository's files: %+v", out[b2])
	}

	// The same build passes again: a new rollout, with reports of its own.
	f.promote(b2, "beta")
	f.want("again", f.rollouts("beta"), "1.0.0 left.bin superseded 100, 1.0.0 right.bin superseded 100, "+
		"1.1.0 left.bin rolled_back 0, 1.1.0 left.bin rolling_out 10, 1.1.0 right.bin rolled_back 0, 1.1.0 right.bin rolling_out 10")

	// Doing everything again, on several servers at once, changes nothing.
	before := f.rollouts("beta") + f.rollouts("stable")
	_, err = f.db.Exec(`UPDATE stage_publications SET status = 'pending', next_try_at = now() WHERE tenant_id = $1`, f.tenant)
	f.must(err)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = f.e.Publish(context.Background()) }()
	}
	wg.Wait()
	f.publish()
	f.want("idempotent", f.rollouts("beta")+f.rollouts("stable"), before)
	var open int
	f.must(f.db.QueryRow(`SELECT count(*) FROM stage_publications WHERE tenant_id = $1 AND status <> 'done'`, f.tenant).Scan(&open))
	if open != 0 {
		t.Fatalf("%d left", open)
	}
}

func TestReleasesThatAreRefused(t *testing.T) {
	f := newReleaseFixture(t)
	prod, err := f.products.CreateProduct(f.ctx, f.tenant, products.ProductInput{Name: "Headset"}, "me")
	f.must(err)
	_, err = f.products.SetProjects(f.ctx, f.tenant, prod.ID, []string{"headset", "case"}, nil)
	f.must(err)
	refused := func(stage, project, kind, part string) {
		t.Helper()
		if p := f.publication(stage, project, kind); p.Status != promotion.PublicationFailed || !strings.Contains(p.Detail, part) {
			t.Fatalf("%s: %+v", part, p)
		}
	}

	// two files a device cannot tell apart
	b := f.build("headset", "1", "1.0.0", f.newRepo("one-"+uuid.NewString()[:6]), "a.bin@x", "b.bin")
	f.promote(b, "dev", "beta")
	refused("beta", "headset", promotion.PublishRollout, "for the same devices")
	c, err := f.e.Check(f.ctx, f.tenant, b, "release")
	f.must(err)
	if c.Status != promotion.StatusFailed {
		t.Fatalf("the next stage says so: %+v", c)
	}

	// a signature is required, and arrives later
	signed := f.newRepo("signed-" + uuid.NewString()[:6])
	_, err = f.db.Exec(`INSERT INTO embedded_trust_policies (repository_id, tenant_id, require_signature, cosign_public_key) VALUES ($1, $2, true, 'k')`, signed, f.tenant)
	f.must(err)
	b = f.build("dock", "1", "1.0.0", signed, "dock.bin@dock")
	f.promote(b, "dev", "beta")
	refused("beta", "dock", promotion.PublishRollout, "verified signature")
	_, err = f.db.Exec(`UPDATE embedded_artifact_metadata SET signature_status = 'verified' WHERE repository_id = $1`, signed)
	f.must(err)
	f.publish()
	refused("beta", "dock", promotion.PublishRollout, "verified signature") // not due yet
	f.must(f.e.RetryPublication(f.ctx, f.tenant, "fw", "beta", "dock"))
	f.publish()
	if p := f.publication("beta", "dock", promotion.PublishRollout); p.Status != promotion.PublicationDone || len(p.Rollouts) != 1 || p.Rollouts[0].Status != "rolling_out" {
		t.Fatalf("%+v", p)
	}
	if err := f.e.RetryPublication(f.ctx, f.tenant, "fw", "beta", "dock"); !errors.Is(err, promotion.ErrConflict) {
		t.Fatal(err)
	}

	// two projects must not update each other's devices
	f.promote(f.build("case", "1", "2.0.0", f.repo, "case.bin"), "dev", "beta")
	f.promote(f.build("strap", "1", "3.0.0", f.repo, "strap.bin@strap"), "dev", "beta")
	refused("beta", "strap", promotion.PublishRollout, "for project case")

	// an older version, and a build with nothing for devices
	f.promote(f.build("case", "2", "1.0.0", f.repo, "case.bin"), "dev", "beta")
	refused("beta", "case", promotion.PublishRollout, "anti-downgrade")
	f.promote(f.build("docs", "1", "1.0.0", f.repo, "docs.txt"), "dev", "beta", "release")
	if p := f.publication("beta", "docs", promotion.PublishRollout); p.Status != promotion.PublicationSkipped {
		t.Fatalf("%+v", p)
	}

	// one release, two projects; but never two builds of one project
	put := func(project, number, version string) (string, error) {
		id := f.build(project, number, version, f.newRepo(fmt.Sprintf("%s-%s-%s", project, number, uuid.NewString()[:6])), project+".txt")
		return f.products.PublishBuild(f.ctx, f.tenant, products.Build{ID: id, Project: project, Number: number, Version: version, Promotion: f.id(`SELECT promotion_id FROM promotions WHERE tenant_id = $1 LIMIT 1`, f.tenant)})
	}
	for _, c := range []struct{ project, number, version, want string }{
		{"headset", "11", "5.0.0", "Release Headset 5.0.0"}, {"case", "11", "5.0.0", "Release Headset 5.0.0"},
		{"headset", "12", "5.0.0", "made from headset #11"}, {"headset", "13", "", "Release Headset 13"},
	} {
		detail, err := put(c.project, c.number, c.version)
		if got := detail + fmt.Sprint(err); !strings.Contains(got, c.want) {
			t.Errorf("%+v: %s", c, got)
		}
	}
	_, err = f.db.Exec(`UPDATE product_releases SET status = 'withdrawn' WHERE product_id = $1 AND version = '5.0.0'`, prod.ID)
	f.must(err)
	if _, err := put("case", "14", "5.0.0"); !errors.Is(err, products.ErrInvalid) || !strings.Contains(err.Error(), "withdrawn") {
		t.Error(err)
	}

	// A fault is tried again, and its text stays in the log.
	f.e.Rollouts = func(context.Context, uuid.UUID, promotion.StageContent) (string, error) {
		return "", errors.New("db password=x")
	}
	f.promote(f.build("strap", "2", "4.0.0", f.repo, "strap.bin@strap"), "dev", "beta")
	if p := f.publication("beta", "strap", promotion.PublishRollout); p.Status != promotion.PublicationPending || strings.Contains(p.Detail, "password") {
		t.Fatalf("%+v", p)
	}
}
