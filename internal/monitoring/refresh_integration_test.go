package monitoring

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

func TestReleasedArtifactsAreScannedFirst(t *testing.T) {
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
	id := func(q string, args ...any) (id uuid.UUID) {
		t.Helper()
		if err := db.QueryRow(q, args...).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	slug := "refresh-" + uuid.NewString()[:8]
	tenant := id(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	repo := id(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, tenant, slug)
	product := id(`INSERT INTO products (tenant_id, name, category, support_period_months) VALUES ($1, 'Gateway', 'default', 60) RETURNING product_id`, tenant)

	names := map[uuid.UUID]string{}
	scan := func(artifact uuid.UUID, status string, daysAgo int) {
		id(`INSERT INTO security_scans (tenant_id, artifact_id, status, scan_type, priority, started_at, created_at, completed_at)
			VALUES ($1, $2, $3, 'full', 'normal', now(), now() - make_interval(days => $4), now() - make_interval(days => $4)) RETURNING scan_id`,
			tenant, artifact, status, daysAgo)
	}
	// artifact stores one whose last scan is daysAgo old (0: never scanned)
	artifact := func(name, version, metadata string, daysAgo int) uuid.UUID {
		a := id(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, metadata)
			VALUES ($1, $2, $3, $4, 'generic', 1, $4, $5) RETURNING artifact_id`, tenant, repo, name, version, metadata)
		names[a] = version
		if daysAgo > 0 {
			scan(a, "completed", daysAgo)
		}
		return a
	}
	release := func(version, status string, supportUntil any, artifacts ...uuid.UUID) {
		r := id(`INSERT INTO product_releases (tenant_id, product_id, version, status, released_at, support_until)
			VALUES ($1, $2, $3, $4, '2020-01-01', $5) RETURNING release_id`, tenant, product, version, status, supportUntil)
		for _, a := range artifacts {
			id(`INSERT INTO product_release_artifacts (tenant_id, release_id, artifact_id) VALUES ($1, $2, $3) RETURNING artifact_id`, tenant, r, a)
		}
	}
	artifact("test", "old1", "{}", 90)
	artifact("test", "old2", "{}", 80)
	artifact("test", "old3", "{}", 70)
	planned, ended := artifact("fw", "planned", "{}", 60), artifact("fw", "ended", "{}", 50)
	supported, noEnd := artifact("fw", "supported", "{}", 9), artifact("fw", "no-end", "{}", 10)
	index := artifact("img", "index", `{"child_digests": ["platform"]}`, 12)
	artifact("img", "platform", `{"manifest_digest": "platform"}`, 11)
	artifact("other", "platform", `{"manifest_digest": "platform"}`, 40) // the same content, but another image
	fresh, running := artifact("fw", "fresh", "{}", 1), artifact("fw", "running", "{}", 30)
	scan(running, "running", 0)
	release("1", "planned", nil, planned)
	release("2", "released", "2021-01-01", ended)
	release("3", "released", time.Now().UTC().Format("2006-01-02"), supported, fresh, running, artifact("fw", "never", "{}", 0))
	release("4", "released", nil, noEnd, index, supported) // in two releases, counted once

	ctx := context.Background()
	m := New(db, DefaultConfig())
	pick := func(batch int) StaleScans {
		t.Helper()
		st, err := m.store.StaleArtifacts(ctx, time.Now().Add(-m.cfg.RefreshAfter), batch)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	for _, c := range []struct {
		batch int
		want  string
	}{
		{1, "index"},
		{2, "index old1"},
		{4, "index platform no-end old1"},
		// four released ones wait: the places they leave free go to the others
		{8, "index platform no-end supported old1 old2 old3 planned"},
		{20, "index platform no-end supported old1 old2 old3 planned ended platform"},
	} {
		st := pick(c.batch)
		var got []string
		for _, a := range st.IDs {
			got = append(got, names[a])
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("batch of %d: %v, want %s", c.batch, got, c.want)
		}
		if st.Scanned != 12 || st.Released != 6 || st.Waiting != 10 || st.WaitingReleased != 4 {
			t.Errorf("counts: %+v", st)
		}
	}

	// Run after run, the older ones are not forgotten
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	var order []string
	m.cfg.RefreshBatch = 4
	m.SetRescanner(func(_ context.Context, a uuid.UUID) error {
		order = append(order, names[a])
		scan(a, "completed", 0)
		return nil
	})
	for range 3 {
		if _, err := m.RefreshStaleScans(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if want := "index platform no-end old1 supported old2 old3 planned ended platform"; strings.Join(order, " ") != want {
		t.Errorf("order: %v", order)
	}
	if log.Len() > 0 {
		t.Errorf("4 every hour is enough for 12 artifacts: %s", log.String())
	}

	// 1 a day is too few for 12 artifacts in 7 days
	m.cfg.RefreshBatch, m.cfg.RefreshInterval = 1, 24*time.Hour
	if _, err := m.RefreshStaleScans(ctx); err != nil {
		t.Fatal(err)
	}
	if s := log.String(); !strings.Contains(s, "SCAN_REFRESH_BATCH") || !strings.Contains(s, "batch_required=2") || !strings.Contains(s, "released_late=false") {
		t.Errorf("warning: %s", s)
	}
	if !slices.Equal(pick(4).IDs, nil) {
		t.Error("all were scanned")
	}
}

func TestRefreshLoad(t *testing.T) {
	c := DefaultConfig() // 20 every hour: 3,360 in 7 days, 2,520 of them released
	for _, tc := range []struct {
		scanned, released int
		want              refreshLoad
	}{
		{0, 0, refreshLoad{Capacity: 3360}},
		{3360, 3360, refreshLoad{Capacity: 3360, BatchRequired: 20}}, // enough for all
		{3361, 2520, refreshLoad{Capacity: 3360, BatchRequired: 21, Behind: true}},
		{10000, 2521, refreshLoad{Capacity: 3360, BatchRequired: 60, Behind: true, ReleasedLate: true}},
	} {
		if got := c.refreshLoad(tc.scanned, tc.released); got != tc.want {
			t.Errorf("%d artifacts, %d released: %+v", tc.scanned, tc.released, got)
		}
	}
	for batch, want := range map[int]int{1: 0, 2: 1, 7: 1, 8: 2, 20: 5} {
		if got := othersShare(batch); got != want {
			t.Errorf("share of %d: %d", batch, got)
		}
	}
}
