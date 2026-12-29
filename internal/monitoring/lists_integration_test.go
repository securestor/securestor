package monitoring

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
)

func TestTwoListsWarnOnce(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(database.RunMigrations(db))
	id := func(q string, args ...any) (id uuid.UUID) {
		t.Helper()
		must(db.QueryRow(q, args...).Scan(&id))
		return id
	}
	slug := "kev-" + uuid.NewString()[:8]
	tenant := id(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	repo := id(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, tenant, slug)
	artifact := id(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum) VALUES ($1, $2, 'gw', '1', 'generic', 1, 'x') RETURNING artifact_id`, tenant, repo)
	scan := id(`INSERT INTO security_scans (tenant_id, artifact_id, status, scan_type, priority, started_at, completed_at) VALUES ($1, $2, 'completed', 'full', 'normal', now(), now()) RETURNING scan_id`, tenant, artifact)
	_, err = db.Exec(`INSERT INTO scan_results (scan_id, tenant_id, overall_score, risk_level, summary, vulnerability_results) VALUES ($1, $2, 0, 'high', '', $3)`, scan, tenant,
		`{"vulnerabilities": [{"cve": "CVE-2025-59719", "severity": "high"}, {"cve": "CVE-2024-3094", "severity": "critical"}, {"cve": "CVE-2020-0001"}]}`)
	must(err)

	ctx := context.Background()
	m := New(db, DefaultConfig())
	fetch := func(parse func() ([]KEVEntry, string, error)) FeedFetcher {
		return func(context.Context) ([]KEVEntry, string, error) { return parse() }
	}
	cisa := fetch(func() ([]KEVEntry, string, error) { return ParseKEV(strings.NewReader(sampleFeed)) })
	eu := fetch(func() ([]KEVEntry, string, error) { return ParseEU(strings.NewReader(sampleEUFeed)) })
	down := fetch(func() ([]KEVEntry, string, error) { return nil, "", errors.New("list is down") })
	warned := map[string]Exposure{}
	m.SetAlerter(func(_ context.Context, group []Exposure) {
		if len(group) != 1 {
			t.Errorf("two vulnerabilities in one warning: %+v", group)
		}
		e := group[0]
		if _, again := warned[e.CVEID]; again {
			t.Errorf("%s warned twice", e.CVEID)
		}
		warned[e.CVEID] = e
	})

	// CISA is down: the EU list alone warns about both, and says who reports them
	m.fetch, m.fetchEU = down, eu
	m.kevCycle(ctx)
	fortinet, xz := warned["CVE-2025-59719"], warned["CVE-2024-3094"]
	if len(warned) != 2 || !slices.Equal(fortinet.Sources, []string{SourceEU}) || !slices.Equal(xz.Sources, []string{SourceCISA, SourceEU}) {
		t.Fatalf("%+v", warned)
	}
	if fortinet.VulnerabilityName != "Fortinet Fortiweb" || fortinet.EUVDID != "EUVD-2025-202191" || !strings.HasPrefix(fortinet.ListedIn(), "the EU list") {
		t.Errorf("%+v", fortinet)
	}
	st, err := m.store.Status(ctx, tenant)
	must(err)
	if st.Jobs[JobKEVSync].LastError != "list is down" || st.Jobs[JobEUSync].LastError != "" || st.Jobs[JobEUSync].LastSuccessAt == nil {
		t.Errorf("each list has its own state: %+v", st.Jobs)
	}

	// CISA is back, the EU list is down: descriptions arrive, nothing disappears, no second warning
	m.now = func() time.Time { return time.Now().Add(13 * time.Hour) }
	m.fetch, m.fetchEU = cisa, down
	m.kevCycle(ctx)
	// ... and the EU list does not take them away again
	m.now = func() time.Time { return time.Now().Add(26 * time.Hour) }
	m.fetchEU = eu
	m.kevCycle(ctx)
	open, err := m.store.ListExposures(ctx, tenant, "open", 0)
	must(err)
	if len(open) != 2 || len(warned) != 2 {
		t.Fatalf("%d open, %d warned", len(open), len(warned))
	}
	for _, e := range open {
		if e.CVEID == "CVE-2024-3094" && (e.VulnerabilityName != "XZ Utils backdoor" || e.RequiredAction != "Downgrade." ||
			e.EUVDID != "EUVD-2024-1" || len(e.Sources) != 2 || e.KEVDateAdded.Format("2006-01-02") != "2024-04-01") {
			t.Errorf("%+v", e)
		}
	}
}
