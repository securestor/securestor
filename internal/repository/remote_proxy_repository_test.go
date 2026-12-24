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
