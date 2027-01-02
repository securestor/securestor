package monitoring

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/scanner"
)

func TestRecheckSBOMs(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	db, err := database.Open(url)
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
	slug := "recheck-" + uuid.NewString()[:8]
	tenant := id(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	repo := id(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, tenant, slug)
	scan := func(a uuid.UUID, status, kind string, hoursAgo int) {
		id(`INSERT INTO security_scans (tenant_id, artifact_id, status, scan_type, priority, started_at, created_at, completed_at)
			VALUES ($1, $2, $3, $4, 'normal', now(), now() - make_interval(hours => $5), now() - make_interval(hours => $5)) RETURNING scan_id`,
			tenant, a, status, kind, hoursAgo)
	}
	names := map[uuid.UUID]string{}
	artifact := func(name string, sbom bool, statuses ...string) uuid.UUID {
		a := id(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum)
			VALUES ($1, $2, $3, '1', 'generic', 1, $3) RETURNING artifact_id`, tenant, repo, name)
		names[a] = name
		for i, status := range statuses {
			scan(a, status, "full", 1000-i)
		}
		if sbom {
			id(`INSERT INTO artifact_sboms (tenant_id, artifact_id, format, spec_version, source, sha256, size_bytes, component_count, document)
				VALUES ($1, $2, 'spdx', '2.3', 'generated', repeat('a', 64), 1, 1, 'x') RETURNING sbom_id`, tenant, a)
		}
		return a
	}
	artifact("plain", true, "failed", "completed")
	released := artifact("released", true, "completed")
	artifact("no-sbom", false, "completed")
	// Syft lists nothing in a published package: its scan has what the manifest declares
	manifest := artifact("manifest", false, "completed")
	if _, err := db.Exec(`UPDATE security_scans SET metadata = '{"declared_sbom": "{}"}' WHERE artifact_id = $1`, manifest); err != nil {
		t.Fatal(err)
	}
	artifact("failed", true, "completed", "failed")
	artifact("running", true, "completed", "running")
	artifact("replaced", true, "superseded")
	product := id(`INSERT INTO products (tenant_id, name, category, support_period_months) VALUES ($1, 'P', 'default', 60) RETURNING product_id`, tenant)
	release := id(`INSERT INTO product_releases (tenant_id, product_id, version, status, released_at) VALUES ($1, $2, '1', 'released', '2020-01-01') RETURNING release_id`, tenant, product)
	id(`INSERT INTO product_release_artifacts (tenant_id, release_id, artifact_id) VALUES ($1, $2, $3) RETURNING artifact_id`, tenant, release, released)

	m := New(db, DefaultConfig())
	built, ready := time.Now(), false
	var got []string
	var fail error
	m.SetSBOMRechecker(func() (time.Time, bool) { return built, ready }, func(_ context.Context, a uuid.UUID, _ time.Time) (int, error) {
		got = append(got, names[a])
		return 1, fail // records nothing, so each one stays due
	})
	run := func(want ...string) {
		t.Helper()
		got = nil
		n, err := m.RecheckSBOMs(context.Background())
		if len(got) > 1 {
			slices.Sort(got[1:]) // the released one comes first, the others in any order
		}
		if err != nil || n != len(want) || len(got) != len(want) {
			t.Fatalf("checked %v, %v; want %v", got, err, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("checked %v; want %v", got, want)
			}
		}
	}
	run() // no data yet
	ready = true
	run("released", "manifest", "plain") // each once, though still due

	for i := 0; i < 2*sbomRecheckMaxFailures; i++ {
		artifact("more"+string(rune('a'+i)), true, "completed")
	}
	got, fail = nil, errors.New("grype is broken")
	if _, err := m.RecheckSBOMs(context.Background()); err == nil || len(got) != sbomRecheckMaxFailures {
		t.Errorf("tried %v, %v; it should give up after %d", got, err, sbomRecheckMaxFailures)
	}

	// Those that no worker may have do not keep the others from their check
	got, fail = nil, scanner.ErrMatchNotAllowed
	if n, err := m.RecheckSBOMs(context.Background()); err != nil || n != 0 || len(got) != 3+2*sbomRecheckMaxFailures {
		t.Errorf("tried %v, %v; want all", got, err)
	}

	// Many at once: only those with news are checked alone
	fail = nil
	var screened int
	m.SetSBOMScreener(func(_ context.Context, ids []uuid.UUID, _ time.Time) []uuid.UUID {
		screened = len(ids)
		return slices.DeleteFunc(slices.Clone(ids), func(a uuid.UUID) bool { return a != released })
	})
	got = nil
	if n, err := m.RecheckSBOMs(context.Background()); err != nil || n != screened || screened < 3 || len(got) != 1 || got[0] != "released" {
		t.Errorf("checked %d, %v; %d at once, alone: %v", n, err, screened, got)
	}

	// A re-check is no reason to put off the next full scan
	scan(released, "completed", "sbom_recheck", 0)
	st, err := m.store.StaleArtifacts(context.Background(), time.Now().Add(-m.cfg.RefreshAfter), 1)
	if err != nil || len(st.IDs) != 1 || st.IDs[0] != released {
		t.Errorf("stale: %+v, %v", st, err)
	}
}
