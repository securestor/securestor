package vulndb

import (
	"archive/zip"
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/sbom"
)

// Runs only with TEST_DATABASE_URL, on a database whose name contains "test".
func testDB(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var name string
	if err := db.QueryRow(`SELECT current_database()`).Scan(&name); err != nil || !strings.Contains(name, "test") {
		t.Fatalf("refusing to run on database %q: %v", name, err)
	}
	if err := database.RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`TRUNCATE vulndb_advisories, vulndb_affected, vulndb_sources, vulndb_comparisons`); err != nil {
		t.Fatal(err)
	}
	return db
}

func osvRecord(id, modified, pkg, fixed string) string {
	return fmt.Sprintf(`{"id":%q,"modified":%q,"published":%q,"aliases":["CVE-%s"],"affected":[{"package":{"ecosystem":"npm","name":%q},
		"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`, id, modified, modified, id, pkg, fixed)
}

type export struct {
	t   *testing.T
	dir string
}

func (e export) file(name, text string) {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.dir, "npm", name), []byte(text), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e export) archive(records map[string]string) {
	e.t.Helper()
	f, err := os.Create(filepath.Join(e.dir, "npm", "all.zip"))
	if err != nil {
		e.t.Fatal(err)
	}
	defer f.Close()
	w := zip.NewWriter(f)
	for id, text := range records {
		entry, err := w.Create(id + ".json")
		if err == nil {
			_, err = entry.Write([]byte(text))
		}
		if err != nil {
			e.t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		e.t.Fatal(err)
	}
}

func TestSync(t *testing.T) {
	db, ctx := testDB(t), context.Background()
	e := export{t, t.TempDir()}
	if err := os.Mkdir(filepath.Join(e.dir, "npm"), 0o700); err != nil {
		t.Fatal(err)
	}
	d := New(db, Config{Enabled: true, SourceURL: e.dir, Ecosystems: []string{"npm"}, Interval: time.Hour})
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return now }
	found := func(version string) string {
		t.Helper()
		res, err := d.Match(ctx, []Package{{"npm", "a", version}})
		if err != nil {
			t.Fatal(err)
		}
		ids := []string{}
		for _, m := range res[0].Matches {
			ids = append(ids, m.AdvisoryID+"<"+m.FixedIn)
		}
		return fmt.Sprint(res[0].Checked, ids)
	}
	want := func(step, version, expected string) {
		t.Helper()
		if got := found(version); got != expected {
			t.Errorf("%s: %s, want %s", step, got, expected)
		}
	}

	want("before the first download", "1.0.0", "false []")
	if err := d.Sync(ctx, "npm"); err == nil {
		t.Error("a missing archive went unnoticed")
	}
	want("after a failed download", "1.0.0", "false []")

	records := map[string]string{"broken": "{"}
	for i := 1; i <= 6; i++ {
		id := fmt.Sprintf("G-%d", i)
		records[id] = osvRecord(id, "2026-05-01T00:00:00Z", fmt.Sprintf("p%d", i), "2.0.0")
	}
	records["G-1"] = osvRecord("G-1", "2026-05-01T00:00:00Z", "a", "2.0.0")
	e.archive(records)
	if err := d.Sync(ctx, "npm"); err != nil {
		t.Fatal(err)
	}
	want("first download", "1.0.0", "true [G-1<2.0.0]")
	want("fixed version", "2.0.0", "true []")

	// One changed, one new, one withdrawn, one gone from the source
	now = now.Add(time.Hour)
	e.file("modified_id.csv", "2026-06-01T00:30:00Z,G-1\n2026-06-01T00:20:00Z,G-7\n2026-06-01T00:10:00Z,G-2\n2026-06-01T00:05:00Z,G-3\n2026-04-01T00:00:00Z,G-4\n")
	e.file("G-1.json", osvRecord("G-1", "2026-06-01T00:30:00Z", "a", "3.0.0"))
	e.file("G-7.json", osvRecord("G-7", "2026-06-01T00:20:00Z", "a", "1.5.0"))
	e.file("G-2.json", strings.Replace(osvRecord("G-2", "2026-06-01T00:10:00Z", "p2", "2.0.0"), `"aliases"`, `"withdrawn":"2026-06-01T00:10:00Z","aliases"`, 1))
	if err := d.Sync(ctx, "npm"); err != nil {
		t.Fatal(err)
	}
	want("changes", "1.0.0", "true [G-1<3.0.0 G-7<1.5.0]")
	want("changes", "2.0.0", "true [G-1<3.0.0]")
	src, err := d.Sources(ctx)
	if err != nil || src[0].Advisories != 5 || src[0].LastError != "" { // 6 + G-7 - G-2 - G-3
		t.Errorf("%+v %v", src, err)
	}

	// A record that cannot be read keeps the old data and the old mark
	now = now.Add(time.Hour)
	e.file("modified_id.csv", "2026-06-01T01:30:00Z,G-1\n")
	e.file("G-1.json", "{")
	if err := d.Sync(ctx, "npm"); err == nil {
		t.Error("an unreadable change went unnoticed")
	}
	want("failed change", "2.0.0", "true [G-1<3.0.0]")
	e.file("G-1.json", osvRecord("G-1", "2026-06-01T01:30:00Z", "a", "2.0.0"))
	if err := d.Sync(ctx, "npm"); err != nil {
		t.Fatal(err)
	}
	want("retried change", "2.0.0", "true []")

	// The weekly archive replaces everything, but not with a stump
	now = now.Add(8 * 24 * time.Hour)
	e.archive(map[string]string{"G-1": records["G-1"]})
	if err := d.Sync(ctx, "npm"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("a shrunken archive was accepted: %v", err)
	}
	want("refused archive", "1.0.0", "true [G-1<2.0.0 G-7<1.5.0]")
	e.archive(map[string]string{"G-1": records["G-1"], "G-4": records["G-4"], "G-5": records["G-5"]})
	if err := d.Sync(ctx, "npm"); err != nil {
		t.Fatal(err)
	}
	want("weekly archive", "1.0.0", "true [G-1<2.0.0]")
	var orphans int
	if err := db.QueryRow(`SELECT count(*) FROM vulndb_advisories`).Scan(&orphans); err != nil || orphans != 3 {
		t.Errorf("%d advisories left, %v", orphans, err)
	}

	// Comparison is stored per artifact and read back per tenant
	var tenant, other, repo, artifact uuid.UUID
	for _, id := range []*uuid.UUID{&tenant, &other} {
		if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, "vulndb-"+uuid.NewString()).Scan(id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, *id) })
	}
	if err := db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, 'r', 'npm') RETURNING repository_id`, tenant).Scan(&repo); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum) VALUES ($1, $2, 'app', '1', 'npm', 1, 'x') RETURNING artifact_id`, tenant, repo).Scan(&artifact); err != nil {
		t.Fatal(err)
	}
	for range 2 { // a second scan replaces the first
		c, err := d.Compare(ctx, tenant, artifact, uuid.New(), []sbom.Component{{Name: "a", Version: "1.0.0", PURL: "pkg:npm/a@1.0.0"}, {Name: "x"}}, nil, time.Time{})
		if err != nil || c.DatabaseOnly != 1 || c.Packages != 1 {
			t.Fatalf("%+v %v", c, err)
		}
	}
	sum, err := d.Summary(ctx, tenant)
	if err != nil || sum.Artifacts != 1 || sum.DatabaseOnly != 1 || sum.Reasons[ReasonMissed] != 1 {
		t.Errorf("%+v %v", sum, err)
	}
	if list, err := d.Comparisons(ctx, tenant, 10); err != nil || len(list) != 1 || list[0].Differences[0].IDs[0] != "CVE-G-1" {
		t.Errorf("%+v %v", list, err)
	}
	if sum, err := d.Summary(ctx, other); err != nil || sum.Artifacts != 0 {
		t.Errorf("another tenant sees %+v %v", sum, err)
	}
}

// A malicious package in a stored artifact blocks its download.
func TestMaliciousPackageBlocksArtifact(t *testing.T) {
	db, ctx := testDB(t), context.Background()
	e := export{t, t.TempDir()}
	if err := os.Mkdir(filepath.Join(e.dir, "npm"), 0o700); err != nil {
		t.Fatal(err)
	}
	e.archive(map[string]string{
		"MAL-1": `{"id":"MAL-1","modified":"2026-06-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"evil"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
		"MAL-2": `{"id":"MAL-2","modified":"2026-06-01T00:00:00Z","aliases":["GHSA-x"],"affected":[{"package":{"ecosystem":"npm","name":"hijacked"},"versions":["1.3.0"]}]}`,
		"G-1":   osvRecord("G-1", "2026-06-01T00:00:00Z", "hijacked", "1.2.0"),
	})
	d := New(db, Config{Enabled: true, SourceURL: e.dir, Ecosystems: []string{"npm"}, Interval: time.Hour})
	if err := d.Sync(ctx, "npm"); err != nil {
		t.Fatal(err)
	}
	known, err := d.Known(ctx, EcosystemOf("npm"), "hijacked")
	if err != nil || known.Malicious("1.3.0") != "MAL-2" || known.Malicious("1.2.0") != "" || !known.Fixes("1.2.0") {
		t.Errorf("%+v %v", known, err)
	}
	if known, err := d.Known(ctx, EcosystemOf("docker"), "evil"); err != nil || known.Malicious("1.0.0") != "" {
		t.Errorf("another format: %+v %v", known, err)
	}

	var tenant, repo uuid.UUID
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, "vulndb-"+uuid.NewString()).Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	if err := db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, 'r', 'npm') RETURNING repository_id`, tenant).Scan(&repo); err != nil {
		t.Fatal(err)
	}
	add := func(name string, purls ...string) *models.Artifact {
		t.Helper()
		a := &models.Artifact{TenantID: tenant, Name: name, Version: "1", Type: "npm"}
		if err := db.QueryRow(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum) VALUES ($1, $2, $3, '1', 'npm', 1, 'x') RETURNING artifact_id`, tenant, repo, name).Scan(&a.ID); err != nil {
			t.Fatal(err)
		}
		var parts []sbom.Component
		for _, p := range purls {
			parts = append(parts, sbom.Component{PURL: p})
		}
		if _, err := d.Compare(ctx, tenant, a.ID, uuid.New(), parts, nil, time.Time{}); err != nil {
			t.Fatal(err)
		}
		return a
	}
	check := func(p downloadgate.Policy, a *models.Artifact) string {
		t.Helper()
		_, v, err := downloadgate.New(db, p).Assess(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		if blocked := downloadgate.New(db, p).CheckArtifact(ctx, a) != nil; blocked != v.Blocked {
			t.Errorf("CheckArtifact and Assess disagree on %s", a.Name)
		}
		return v.Reason
	}
	policy := downloadgate.DefaultPolicy()
	bad, app, clean := add("bad", "pkg:npm/evil@5.0.0"), add("app", "pkg:npm/ok@1.0.0", "pkg:npm/hijacked@1.3.0"), add("clean", "pkg:npm/hijacked@1.2.0")
	if got := check(policy, bad); got != "known malicious package: evil 5.0.0 (MAL-1)" {
		t.Error(got)
	}
	if got := check(policy, app); got != "known malicious package: hijacked 1.3.0 (MAL-2)" {
		t.Error(got)
	}
	if got := check(policy, clean); got != "" {
		t.Error(got)
	}
	off, except := policy, policy
	off.BlockMalicious, except.Exceptions = false, []string{"hijacked@1.3.0", "evil"}
	if got := check(off, bad); got != "" {
		t.Errorf("switched off: %s", got)
	}
	if got := check(except, app); got != "" {
		t.Errorf("exception: %s", got)
	}
	if check(except, bad) == "" {
		t.Error("a name without a version let malware through")
	}
	// The tenant's own packages have these names: someone else registered
	// "evil" in public, but version 1.3.0 of "hijacked" is named itself
	add("evil")
	add("hijacked")
	if got := check(policy, bad); got != "" {
		t.Errorf("own package: %s", got)
	}
	if check(policy, app) == "" {
		t.Error("a hijacked version passed because of the package's name")
	}
}
