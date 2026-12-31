package repository

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestRemoteProxyRepositoryTenantScope checks that remote repositories are
// only visible to their own tenant, and that cached artifact rows and the
// cache write log are accepted by the schema.
func TestRemoteProxyRepositoryTenantScope(t *testing.T) {
	db := complianceTestDB(t)
	ctx := context.Background()
	owner, other := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	repo := NewRemoteProxyRepository(db)

	if tid, err := repo.TenantIDForUser(ctx, owner.user); err != nil || tid != owner.tenant {
		t.Errorf("TenantIDForUser = %v, %v; want %v", tid, err, owner.tenant)
	}

	id, err := repo.UpsertCachedArtifact(ctx, RemoteProxyCachedArtifact{
		TenantID: owner.tenant, ArtifactPath: "left-pad/-/left-pad-1.0.0.tgz", ArtifactType: "npm",
		ArtifactName: "left-pad", CacheKey: "npm:left-pad-" + uuid.NewString(), SizeBytes: 42,
		Checksum: "abc", OriginURL: "https://registry.npmjs.org/left-pad", OriginRepository: "npm-proxy",
		ExpiryAt: time.Now().Add(time.Hour), MetadataJSON: "{}",
	})
	if err != nil {
		t.Fatalf("UpsertCachedArtifact: %v", err)
	}
	if err := repo.LogCacheWrite(ctx, owner.tenant, id); err != nil {
		t.Errorf("LogCacheWrite: %v", err)
	}

	var remoteID uuid.UUID
	if err := db.QueryRow(`INSERT INTO remote_repositories (tenant_id, name, type, remote_url)
		VALUES ($1, 'npmjs', 'npm', 'https://registry.npmjs.org') RETURNING id`, owner.tenant).Scan(&remoteID); err != nil {
		t.Fatal(err)
	}
	if repos, err := repo.ListActiveRepositories(ctx, owner.tenant); err != nil || len(repos) != 1 || repos[0].LastHealthCheck != nil {
		t.Errorf("owner ListActiveRepositories = %+v, %v", repos, err)
	}
	if repos, err := repo.ListActiveRepositories(ctx, other.tenant); err != nil || len(repos) != 0 {
		t.Errorf("other tenant ListActiveRepositories = %d, %v", len(repos), err)
	}
}

func TestCopyCachedScan(t *testing.T) {
	db := complianceTestDB(t)
	ctx := context.Background()
	owner, other := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	repo := NewRemoteProxyRepository(db)
	put := func(tenant uuid.UUID, ref, kind, status, checksum string) string {
		t.Helper()
		path := "v2/library/app/manifests/" + ref
		if _, err := repo.UpsertCachedArtifact(ctx, RemoteProxyCachedArtifact{
			TenantID: tenant, ArtifactPath: path, ArtifactType: "docker", ArtifactName: "app", CacheKey: "docker:" + path,
			Checksum: checksum, ExpiryAt: time.Now().Add(time.Hour), MetadataJSON: "{}", ContentKind: kind, ScanStatus: status,
		}); err != nil {
			t.Fatal(err)
		}
		return "docker:" + path
	}
	status := func(tenant uuid.UUID, key string) (s string, critical int, quarantined bool) {
		t.Helper()
		if err := db.QueryRow(`SELECT scan_status, COALESCE(critical_vulnerabilities, 0), COALESCE(is_quarantined, false)
			FROM cached_artifacts WHERE tenant_id = $1 AND cache_key = $2`, tenant, key).Scan(&s, &critical, &quarantined); err != nil {
			t.Fatal(err)
		}
		return
	}

	// An image that an older version stored without scanning it
	image := put(owner.tenant, "sha256:aa", "metadata", "not_applicable", "aa")
	put(owner.tenant, "sha256:aa", "metadata", "pending", "aa")
	if s, _, _ := status(owner.tenant, image); s != "pending" {
		t.Errorf("status %q, want pending", s)
	}
	tag := put(owner.tenant, "1", "package", "not_applicable", "tag")
	foreign := put(other.tenant, "1", "package", "not_applicable", "tag")
	keys, err := repo.CachedImageTags(ctx, owner.tenant, "v2/library/app/manifests/")
	if err != nil || len(keys) != 1 || keys[0] != tag {
		t.Fatalf("tags = %v, %v", keys, err)
	}

	// Nothing to copy yet
	if err := repo.CopyCachedScan(ctx, owner.tenant, image, keys); err != nil {
		t.Fatal(err)
	}
	if s, _, _ := status(owner.tenant, tag); s != "not_applicable" {
		t.Errorf("copied a result that is not there: %q", s)
	}
	if _, err := db.Exec(`UPDATE cached_artifacts SET scan_status = 'quarantined', is_quarantined = true, critical_vulnerabilities = 3
		WHERE tenant_id = $1 AND cache_key = $2`, owner.tenant, image); err != nil {
		t.Fatal(err)
	}
	if err := repo.CopyCachedScan(ctx, owner.tenant, image, keys); err != nil {
		t.Fatal(err)
	}
	if s, n, q := status(owner.tenant, tag); s != "quarantined" || n != 3 || q {
		t.Errorf("tag has %q, %d critical, quarantined %v", s, n, q)
	}
	if s, _, _ := status(other.tenant, foreign); s != "not_applicable" {
		t.Errorf("the other tenant's tag changed to %q", s)
	}

	// The tag moves: the result was not for this image
	put(owner.tenant, "1", "package", "not_applicable", "new")
	if s, _, _ := status(owner.tenant, tag); s != "not_applicable" {
		t.Errorf("a moved tag kept the result %q", s)
	}
}
