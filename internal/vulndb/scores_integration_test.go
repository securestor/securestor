package vulndb

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestScores(t *testing.T) {
	db, ctx := testDB(t), context.Background()
	e := export{t, t.TempDir()}
	if err := os.Mkdir(filepath.Join(e.dir, "npm"), 0o700); err != nil {
		t.Fatal(err)
	}
	rec := func(id, severity string) string {
		return `{"id":"` + id + `","modified":"2026-06-01T00:00:00Z","aliases":["CVE-1"],"severity":[` + severity + `],
			"affected":[{"package":{"ecosystem":"npm","name":"a"},"versions":["1.0.0"]}]}`
	}
	const v3, v4 = `{"type":"CVSS_V3","score":"CVSS:3.1/AV:N"}`, `{"type":"CVSS_V4","score":"CVSS:4.0/AV:N"}`
	e.archive(map[string]string{
		"A-1": rec("A-1", `{"type":"CVSS_V3","score":"CVSS:3.1/AV:L"}`), "GHSA-2": rec("GHSA-2", v3+","+v4), "GHSA-3x": rec("GHSA-3x", v4), "GHSA-1": rec("GHSA-1", ""),
		"B-1": `{"id":"B-1","modified":"2026-06-01T00:00:00Z","aliases":["CVE-9"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			"affected":[{"package":{"ecosystem":"npm","name":"b"},"versions":["1.0.0"]}]}`,
	})
	d := New(db, Config{Enabled: true, SourceURL: e.dir, Ecosystems: []string{"npm"}, Interval: time.Hour})
	if err := d.Sync(ctx, "npm"); err != nil {
		t.Fatal(err)
	}
	ids := []string{"CVE-1", "A-1", "GHSA-1", "GHSA-3X", "CVE-2"}
	check := func(step string) {
		t.Helper()
		got, err := d.Scores(ctx, ids)
		if err != nil || len(got) != 3 || got["CVE-1"] != (Score{"GHSA-2", "CVSS:3.1/AV:N", "CVSS:4.0/AV:N"}) ||
			got["A-1"] != (Score{"A-1", "CVSS:3.1/AV:L", ""}) || got["GHSA-3X"] != (Score{"GHSA-3x", "", "CVSS:4.0/AV:N"}) {
			t.Errorf("%s: %+v %v", step, got, err)
		}
	}
	check("first download")
	// The vectors of CVE-1 are not complete
	if got, err := d.BaseScores(ctx, []string{"CVE-9", "CVE-1", "CVE-2"}); err != nil || len(got) != 1 || got["CVE-9"] != 9.8 {
		t.Errorf("base scores: %v %v", got, err)
	}

	// As migration 0051 leaves an older database: the next update fills it in,
	// although no record is newer
	if _, err := db.Exec(`UPDATE vulndb_advisories SET cvss_v3_vector = '' WHERE cvss_vector LIKE 'CVSS:4.%'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE vulndb_sources SET last_full_at = NULL`); err != nil {
		t.Fatal(err)
	}
	if err := d.Sync(ctx, "npm"); err != nil {
		t.Fatal(err)
	}
	check("after the migration")

	off := New(db, Config{SourceURL: e.dir})
	if got, err := off.Scores(ctx, ids); err != nil || len(got) != 0 {
		t.Errorf("switched off: %+v %v", got, err)
	}
}
