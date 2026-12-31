package monitoring

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

// Only a full scan can show that an exploited vulnerability is gone.
func TestOnlyAFullScanResolves(t *testing.T) {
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
	ctx := context.Background()
	store := NewStore(db)
	const cve = "CVE-2024-3094"
	if _, err := store.ReplaceKEV(ctx, []KEVEntry{{CVEID: cve, VulnerabilityName: "xz", Sources: []string{SourceCISA}}}); err != nil {
		t.Fatal(err)
	}
	const (
		found   = `{"status": "completed", "total_found": 1, "vulnerabilities": [{"cve": "CVE-2024-3094", "severity": "critical"}]}`
		clean   = `{"status": "completed", "total_found": 0, "vulnerabilities": null}`
		partial = `{"status": "completed", "total_found": 0, "failed_engines": ["grype"], "vulnerabilities": []}`
		hit     = `{"status": "completed", "total_found": 1, "failed_engines": ["grype"], "vulnerabilities": [{"id": "CVE-2024-3094"}]}`
		ignored = `{"status": "completed", "total_found": 1, "failed_engines": ["grype"], "vulnerabilities": [{"id": "CVE-2024-3094", "status": "false_positive"}]}`
	)
	type scan struct{ status, results string }
	for name, c := range map[string]struct {
		scans []scan // oldest first; matching runs after each
		want  []string
	}{
		"failed scan":             {[]scan{{"completed", found}, {"failed", ""}, {"failed", ""}}, []string{"open", "open", "open"}},
		"failed engine":           {[]scan{{"completed", found}, {"completed", partial}}, []string{"open", "open"}},
		"results missing":         {[]scan{{"completed", found}, {"completed", ""}}, []string{"open", "open"}},
		"cancelled scan":          {[]scan{{"completed", found}, {"cancelled", ""}}, []string{"open", "open"}},
		"full scan":               {[]scan{{"completed", found}, {"failed", ""}, {"completed", clean}}, []string{"open", "open", "resolved"}},
		"failed after full":       {[]scan{{"completed", found}, {"completed", clean}, {"failed", ""}, {"completed", partial}}, []string{"open", "resolved", "resolved", "resolved"}},
		"back again":              {[]scan{{"completed", found}, {"completed", clean}, {"completed", found}}, []string{"open", "resolved", "open"}},
		"found by a partial scan": {[]scan{{"completed", clean}, {"completed", hit}, {"completed", partial}, {"completed", clean}}, []string{"", "open", "open", "resolved"}},
		"first scan was partial":  {[]scan{{"completed", hit}, {"completed", partial}}, []string{"open", "open"}},
		"judged a false positive": {[]scan{{"completed", found}, {"completed", ignored}}, []string{"open", "resolved"}},
		"replaced, not scanned":   {[]scan{{"completed", found}, {"replace", ""}, {"failed", ""}, {"completed", clean}}, []string{"open", "open", "open", "resolved"}},
	} {
		t.Run(name, func(t *testing.T) {
			id := func(q string, args ...any) (id uuid.UUID) {
				t.Helper()
				if err := db.QueryRow(q, args...).Scan(&id); err != nil {
					t.Fatal(err)
				}
				return id
			}
			slug := "match-" + uuid.NewString()[:8]
			tenant := id(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug)
			t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
			repo := id(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, tenant, slug)
			artifact := id(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum) VALUES ($1, $2, 'gw', '1', 'generic', 1, 'x') RETURNING artifact_id`, tenant, repo)
			start := time.Now().Add(-time.Hour)
			for i, sc := range c.scans {
				at := start.Add(time.Duration(i) * time.Minute)
				if sc.status == "replace" {
					if _, err := db.Exec(`UPDATE security_scans SET status = 'superseded' WHERE artifact_id = $1`, artifact); err != nil {
						t.Fatal(err)
					}
				} else {
					scanID := id(`INSERT INTO security_scans (tenant_id, artifact_id, status, scan_type, priority, started_at, completed_at)
						VALUES ($1, $2, $3, 'full', 'normal', $4, $4) RETURNING scan_id`, tenant, artifact, sc.status, at)
					if sc.results != "" {
						if _, err := db.Exec(`INSERT INTO scan_results (scan_id, tenant_id, overall_score, risk_level, summary, vulnerability_results)
							VALUES ($1, $2, 0, 'low', '', $3)`, scanID, tenant, sc.results); err != nil {
							t.Fatal(err)
						}
					}
				}
				if _, err := store.Match(ctx, at.Add(30*time.Second)); err != nil {
					t.Fatal(err)
				}
				all, err := store.ListExposures(ctx, tenant, "all", 0)
				if err != nil {
					t.Fatal(err)
				}
				got := ""
				if len(all) == 1 {
					got = "open"
					if all[0].ResolvedAt != nil {
						got = "resolved"
					}
				}
				if got != c.want[i] {
					t.Errorf("after scan %d (%s): %q, want %q", i+1, sc.status, got, c.want[i])
				}
			}
		})
	}
}
