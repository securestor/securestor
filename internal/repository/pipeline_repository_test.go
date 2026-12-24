package repository

import (
	"context"
	"errors"
	"testing"
)

// TestPipelineAndDownloadGateRepositoryTenantScope checks that repository
// names and hosted images resolve only within their own tenant.
func TestPipelineAndDownloadGateRepositoryTenantScope(t *testing.T) {
	db := complianceTestDB(t)
	ctx := context.Background()
	owner, other := seedComplianceTenant(t, db), seedComplianceTenant(t, db)

	var name string
	if err := db.QueryRow(`SELECT name FROM repositories WHERE repository_id = $1`, owner.repo).Scan(&name); err != nil {
		t.Fatal(err)
	}
	pipeline := NewPipelineRepository(db)
	if id, err := pipeline.RepositoryIDByName(ctx, owner.tenant, name); err != nil || id != owner.repo {
		t.Errorf("owner RepositoryIDByName = %v, %v; want %v", id, err, owner.repo)
	}
	if _, err := pipeline.RepositoryIDByName(ctx, other.tenant, name); !errors.Is(err, ErrNotFound) {
		t.Errorf("other tenant RepositoryIDByName err = %v, want ErrNotFound", err)
	}

	const digest = "sha256:0123456789abcdef"
	if _, err := db.Exec(`
		INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum)
		VALUES ($1, $2, 'app', 'latest', 'docker', 1, $3)`, owner.tenant, owner.repo, digest); err != nil {
		t.Fatal(err)
	}
	gate := NewDownloadGateRepository(db)
	if a, err := gate.FindHostedDockerImage(ctx, owner.tenant, digest); err != nil || a.Name != "app" || a.Checksum != digest {
		t.Errorf("owner FindHostedDockerImage = %+v, %v", a, err)
	}
	if _, err := gate.FindHostedDockerImage(ctx, other.tenant, digest); !errors.Is(err, ErrNotFound) {
		t.Errorf("other tenant FindHostedDockerImage err = %v, want ErrNotFound", err)
	}
}
