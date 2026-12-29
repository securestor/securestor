package repository

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCachedArtifactFilterNormalized(t *testing.T) {
	f := CachedArtifactFilter{Sort: "id; DROP TABLE x", Order: "sideways", Offset: -5}.Normalized()
	if f.Sort != "last_accessed" || f.Order != "desc" || f.Offset != 0 {
		t.Fatalf("got %+v", f)
	}
	f = CachedArtifactFilter{Sort: "size_bytes", Order: "asc"}.Normalized()
	if f.Sort != "size_bytes" || f.Order != "asc" {
		t.Fatalf("allowed values changed: %+v", f)
	}
}

func TestBuildCachedArtifactListQuery(t *testing.T) {
	tenant := uuid.New()

	list, count, args := buildCachedArtifactListQuery(tenant, CachedArtifactFilter{Type: "all"})
	if len(args) != 1 || args[0] != tenant {
		t.Fatalf("args = %v", args)
	}
	if strings.Contains(list, "artifact_type =") || !strings.Contains(list, "ORDER BY last_accessed desc LIMIT $2 OFFSET $3") {
		t.Fatalf("list = %s", list)
	}
	if !strings.HasSuffix(count, " WHERE tenant_id = $1") {
		t.Fatalf("count = %s", count)
	}

	list, count, args = buildCachedArtifactListQuery(tenant, CachedArtifactFilter{
		Type: "npm", Search: "lodash", Sort: "evil", Order: "asc",
	})
	if len(args) != 3 || args[1] != "npm" || args[2] != "%lodash%" {
		t.Fatalf("args = %v", args)
	}
	for _, want := range []string{
		"WHERE tenant_id = $1 AND artifact_type = $2 AND (artifact_path ILIKE $3 OR artifact_name ILIKE $3)",
		"ORDER BY last_accessed asc LIMIT $4 OFFSET $5",
	} {
		if !strings.Contains(list, want) {
			t.Fatalf("list missing %q:\n%s", want, list)
		}
	}
	if !strings.Contains(count, "artifact_type = $2 AND (artifact_path ILIKE $3") || strings.Contains(count, "LIMIT") {
		t.Fatalf("count = %s", count)
	}
}

func TestCacheRepositoryTenantScoping(t *testing.T) {
	db := complianceTestDB(t)
	ctx := context.Background()
	a, b := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	repo := NewCacheRepository(db)

	var itemID uuid.UUID
	if err := db.QueryRow(`
		INSERT INTO cached_artifacts (tenant_id, artifact_path, artifact_type, cache_level, cache_key, size_bytes,
		                              last_accessed, created_at, expiry_at)
		VALUES ($1, 'lodash/-/lodash-4.17.21.tgz', 'npm', 'L1', 'npm:lodash', 42,
		        NOW() - INTERVAL '90 days', NOW() - INTERVAL '90 days', NOW() - INTERVAL '1 day')
		RETURNING id`, a.tenant).Scan(&itemID); err != nil {
		t.Fatal(err)
	}

	// Tenant B sees nothing of A's item.
	if _, err := repo.GetScanTarget(ctx, b.tenant, itemID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetScanTarget(other tenant) = %v, want ErrNotFound", err)
	}
	if items, total, err := repo.List(ctx, b.tenant, CachedArtifactFilter{Limit: 10}); err != nil || total != 0 || len(items) != 0 {
		t.Fatalf("List(other tenant) = %v, %d, %v", items, total, err)
	}
	if s, err := repo.Stats(ctx, b.tenant); err != nil || s.TotalItems != 0 {
		t.Fatalf("Stats(other tenant) = %+v, %v", s, err)
	}
	if _, err := repo.QueueScan(ctx, CacheScanTarget{ID: itemID, TenantID: b.tenant, ArtifactPath: "x", ArtifactType: "npm"}, 75); !errors.Is(err, ErrNotFound) {
		t.Fatalf("QueueScan(other tenant) = %v, want ErrNotFound", err)
	}
	if _, err := repo.Delete(ctx, b.tenant, itemID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete(other tenant) = %v, want ErrNotFound", err)
	}

	// Tenant A: list with a NULL checksum, queue once, refuse a second scan.
	items, total, err := repo.List(ctx, a.tenant, CachedArtifactFilter{Type: "npm", Search: "lodash", Limit: 10})
	if err != nil || total != 1 || len(items) != 1 || items[0].Checksum != "" {
		t.Fatalf("List = %+v, %d, %v", items, total, err)
	}
	target, err := repo.GetScanTarget(ctx, a.tenant, itemID)
	if err != nil || target.CacheKey != "npm:lodash" || target.IsQuarantined {
		t.Fatalf("GetScanTarget = %+v, %v", target, err)
	}
	queueID, err := repo.QueueScan(ctx, target, 75)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.QueueScan(ctx, target, 75); !errors.Is(err, ErrCacheScanInProgress) {
		t.Fatalf("second QueueScan = %v, want ErrCacheScanInProgress", err)
	}

	// Another tenant cannot mark A's scan failed.
	if err := repo.MarkScanFailed(ctx, b.tenant, queueID, itemID); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := db.QueryRow(`SELECT scan_status FROM cached_artifacts WHERE id = $1`, itemID).Scan(&status); err != nil || status != "scanning" {
		t.Fatalf("status after other tenant's MarkScanFailed = %q, %v", status, err)
	}

	if err := repo.MarkScanProcessing(ctx, a.tenant, queueID); err != nil {
		t.Fatal(err)
	}
	resultID, err := repo.SaveScanOutcome(ctx, CacheScanOutcome{
		TenantID: a.tenant, QueueID: queueID, CachedArtifactID: itemID, ArtifactType: "npm",
		StartedAt: time.Now(), ScanMetadata: []byte(`{}`), OverallScore: 20, RiskLevel: "critical",
		Summary: "1 critical", VulnerabilityResults: []byte(`{}`), Critical: 1, Total: 1, Quarantine: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var quarantined bool
	var linked uuid.UUID
	if err := db.QueryRow(`SELECT is_quarantined, scan_results_id FROM cached_artifacts WHERE id = $1`, itemID).
		Scan(&quarantined, &linked); err != nil || !quarantined || linked != resultID {
		t.Fatalf("after SaveScanOutcome: quarantined=%v result=%v err=%v", quarantined, linked, err)
	}

	// Quarantine because of malware ends only with a scan that looked for malware
	isQuarantined := func() (q, checked bool) {
		t.Helper()
		if err := db.QueryRow(`SELECT is_quarantined, malware_scanned FROM cached_artifacts WHERE id = $1`, itemID).Scan(&q, &checked); err != nil {
			t.Fatal(err)
		}
		return q, checked
	}
	save := func(o CacheScanOutcome) {
		t.Helper()
		o.TenantID, o.QueueID, o.CachedArtifactID, o.ArtifactType, o.StartedAt = a.tenant, queueID, itemID, "npm", time.Now()
		o.ScanMetadata, o.VulnerabilityResults, o.RiskLevel = []byte(`{}`), []byte(`{}`), "low"
		if _, err := repo.SaveScanOutcome(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	save(CacheScanOutcome{})
	if q, checked := isQuarantined(); q || checked {
		t.Fatalf("clean vulnerability scan: quarantined %v, checked for malware %v", q, checked)
	}
	for _, clean := range []func(malwareScanned bool){
		func(m bool) { save(CacheScanOutcome{MalwareScanned: m}) },
		func(m bool) {
			if err := repo.MarkScanClean(ctx, a.tenant, queueID, itemID, m); err != nil {
				t.Fatal(err)
			}
		},
	} {
		save(CacheScanOutcome{Quarantine: true, MalwareScanned: true, QuarantineReason: "malware detected: Eicar (1 detection(s))"})
		clean(false)
		if q, _ := isQuarantined(); !q {
			t.Fatal("a scan without malware lifted the quarantine")
		}
		clean(true)
		if q, checked := isQuarantined(); q || !checked {
			t.Fatalf("clean malware scan: quarantined %v, checked %v", q, checked)
		}
	}
	save(CacheScanOutcome{Quarantine: true})

	// A quarantined item's record survives deletion, so the block outlives a re-fetch.
	if deleted, err := repo.Delete(ctx, a.tenant, itemID); err != nil || deleted {
		t.Fatalf("Delete(quarantined) = %v, %v", deleted, err)
	}
	if _, err := db.Exec(`UPDATE cached_artifacts SET is_quarantined = false WHERE id = $1`, itemID); err != nil {
		t.Fatal(err)
	}
	if deleted, err := repo.Delete(ctx, a.tenant, itemID); err != nil || !deleted {
		t.Fatalf("Delete = %v, %v", deleted, err)
	}
	if _, err := repo.GetScanTarget(ctx, a.tenant, itemID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetScanTarget after Delete = %v, want ErrNotFound", err)
	}
}
