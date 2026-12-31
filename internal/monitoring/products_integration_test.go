package monitoring

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

func TestWarningsNameTheProducts(t *testing.T) {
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
	ctx := context.Background()
	const cve, otherCVE = "CVE-2031-1001", "CVE-2031-1002" // on no real list
	m := New(db, DefaultConfig())
	if _, err := m.store.ReplaceKEV(ctx, []KEVEntry{{CVEID: cve, Sources: []string{SourceCISA}}, {CVEID: otherCVE, Sources: []string{SourceCISA}}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM kev_catalog WHERE cve_id IN ($1, $2)`, cve, otherCVE) })

	slug := "prod-" + uuid.NewString()[:8]
	tenant := id(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	repo := id(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, tenant, slug)
	artifact := func(name, checksum, metadata string, found ...string) uuid.UUID {
		a := id(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, metadata)
			VALUES ($1, $2, $3, $4, 'generic', 1, $4, $5) RETURNING artifact_id`, tenant, repo, name, checksum, metadata)
		if len(found) > 0 {
			scan := id(`INSERT INTO security_scans (tenant_id, artifact_id, status, scan_type, priority, started_at, completed_at)
				VALUES ($1, $2, 'completed', 'full', 'normal', now(), now()) RETURNING scan_id`, tenant, a)
			if _, err := db.Exec(`INSERT INTO scan_results (scan_id, tenant_id, overall_score, risk_level, summary, vulnerability_results)
				VALUES ($1, $2, 0, 'high', '', $3)`, scan, tenant, `{"vulnerabilities": [{"cve": "`+strings.Join(found, `"}, {"cve": "`)+`"}]}`); err != nil {
				t.Fatal(err)
			}
		}
		return a
	}
	product := func(name string) uuid.UUID {
		return id(`INSERT INTO products (tenant_id, name, category, support_period_months) VALUES ($1, $2, 'default', 60) RETURNING product_id`, tenant, name)
	}
	release := func(product uuid.UUID, version, status string, released, support any, artifacts ...uuid.UUID) {
		r := id(`INSERT INTO product_releases (tenant_id, product_id, version, status, released_at, support_until)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING release_id`, tenant, product, version, status, released, support)
		for _, a := range artifacts {
			id(`INSERT INTO product_release_artifacts (tenant_id, release_id, artifact_id) VALUES ($1, $2, $3) RETURNING artifact_id`, tenant, r, a)
		}
	}

	shared, second := artifact("a-shared", "1", "{}", cve, otherCVE), artifact("b-second", "1", "{}", cve)
	artifact("c-none", "1", "{}", cve)
	planned := artifact("d-planned", "1", "{}", cve)
	index := artifact("img", "sha256:index", `{"manifest_digest": "sha256:index", "child_digests": ["sha256:arm"]}`)
	artifact("img", "sha256:arm", `{"manifest_digest": "sha256:arm"}`, cve)
	artifact("other", "sha256:arm", `{"manifest_digest": "sha256:arm"}`, cve) // the same content, but another image

	gateway, badge, camera := product("Gateway"), product("Badge"), product("Camera")
	release(gateway, "1.0", "withdrawn", "2015-01-01", "2016-01-01", shared) // support has ended
	release(gateway, "2.0", "released", "2026-01-01", nil, second)
	release(gateway, "3.0", "planned", nil, nil, second)
	release(badge, "7", "released", "2026-01-01", nil, shared)
	release(product("Later"), "1.0", "planned", nil, nil, planned)
	release(camera, "4", "released", "2026-01-01", nil, index)

	var got []string
	m.SetAlerter(func(_ context.Context, group []Exposure) {
		if group[0].TenantID != tenant {
			return
		}
		var names, releases []string
		for _, e := range group {
			if e.CVEID != group[0].CVEID {
				t.Errorf("two vulnerabilities in one warning: %+v", group)
			}
			names = append(names, e.ArtifactName)
		}
		for _, r := range ReleasesOf(group) {
			releases = append(releases, r.Name+" "+r.Version+" "+r.Status)
		}
		got = append(got, group[0].CVEID+" "+strings.Join(names, "+")+": "+strings.Join(releases, ", "))
	})
	if _, err := m.MatchKEV(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{
		cve + " a-shared+b-second: Badge 7 released, Gateway 1.0 withdrawn, Gateway 3.0 planned, Gateway 2.0 released",
		cve + " c-none: ",
		cve + " d-planned: Later 1.0 planned",
		cve + " img: Camera 4 released",
		cve + " other: ",
		otherCVE + " a-shared: Badge 7 released, Gateway 1.0 withdrawn",
	}
	if !slices.Equal(got, want) {
		t.Errorf("warnings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Nobody is warned twice, and the list for the page has the products too
	got = nil
	if _, err := m.MatchKEV(ctx); err != nil || len(got) > 0 {
		t.Errorf("second run: %v, %v", got, err)
	}
	open, err := m.store.ListExposures(ctx, tenant, "open", 0)
	if err != nil || len(open) != 7 {
		t.Fatalf("%d exposures, %v", len(open), err)
	}
	for _, e := range open {
		if e.Products == nil || (e.ArtifactName == "c-none") != (len(e.Products) == 0) && e.ArtifactName != "other" {
			t.Errorf("%s: %+v", e.ArtifactName, e.Products)
		}
	}
}

func TestGroupByProduct(t *testing.T) {
	tenant, a, b, c := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exposure := func(name string, tenant uuid.UUID, cve string, products ...uuid.UUID) Exposure {
		e := Exposure{ArtifactName: name, TenantID: tenant, CVEID: cve}
		for _, p := range products {
			e.Products = append(e.Products, ExposedRelease{ProductID: p})
		}
		return e
	}
	groups := groupByProduct([]Exposure{
		exposure("1", tenant, "X", a), exposure("2", tenant, "X", b), exposure("3", tenant, "X"), exposure("4", tenant, "X"),
		exposure("5", tenant, "X", c), exposure("6", tenant, "Y", a), exposure("7", uuid.New(), "X", a),
		exposure("8", tenant, "X", b, a), // joins 1 and 2
	})
	var got []string
	for _, g := range groups {
		s := ""
		for _, e := range g {
			s += e.ArtifactName
		}
		got = append(got, s)
	}
	if want := "128 3 4 5 6 7"; strings.Join(got, " ") != want {
		t.Errorf("groups: %v, want %s", got, want)
	}
	if groupByProduct(nil) != nil {
		t.Error("nothing to group")
	}
}
