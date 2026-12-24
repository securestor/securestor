package repository

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Tenant scoping of the repositories behind the setup, workflow, VEX /
// technical file and super admin handlers. Needs
// TEST_DATABASE_URL; see complianceTestDB.

func TestSetupRepositoryCountsOnlyTheTenantsRepositories(t *testing.T) {
	db := complianceTestDB(t)
	a, b := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	if _, err := db.Exec(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic')`,
		b.tenant, "extra-"+uuid.NewString()[:8]); err != nil {
		t.Fatal(err)
	}
	repo := NewSetupRepository(db)
	ctx := context.Background()
	if n, err := repo.CountRepositories(ctx, a.tenant); err != nil || n != 1 {
		t.Fatalf("tenant a: n=%d err=%v, want 1", n, err)
	}
	if n, err := repo.CountRepositories(ctx, b.tenant); err != nil || n != 2 {
		t.Fatalf("tenant b: n=%d err=%v, want 2", n, err)
	}

	var username string
	if err := db.QueryRow(`SELECT username FROM users WHERE user_id = $1`, a.user).Scan(&username); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.PasswordStateByUsername(ctx, a.tenant, username); err != nil {
		t.Fatalf("own tenant username: %v", err)
	}
	if _, err := repo.PasswordStateByUsername(ctx, b.tenant, username); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other tenant username: err=%v, want ErrNotFound", err)
	}
	if _, err := repo.PasswordStateByUserID(ctx, a.user); err != nil {
		t.Fatalf("by user id: %v", err)
	}
}

func TestWorkflowRepositoryRunStatsAreTenantScoped(t *testing.T) {
	db := complianceTestDB(t)
	a, b := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	wf := "wf-" + uuid.NewString()[:8]
	for _, f := range []complianceFixture{a, a, b} {
		if _, err := db.Exec(`
			INSERT INTO security_scans (tenant_id, status, scan_type, priority, started_at, completed_at, duration, metadata)
			VALUES ($1, 'completed', 'full', 'normal', NOW(), NOW(), 5, jsonb_build_object('workflow_id', $2::text))`,
			f.tenant, wf); err != nil {
			t.Fatal(err)
		}
	}
	repo := NewWorkflowRepository(db)
	since := time.Now().Add(-time.Hour)
	s, err := repo.RunStats(context.Background(), a.tenant, wf, since)
	if err != nil || s.TotalRuns != 2 || s.CompletedRuns != 2 {
		t.Fatalf("tenant a: %+v err=%v, want 2 runs", s, err)
	}
	s, err = repo.RunStats(context.Background(), b.tenant, wf, since)
	if err != nil || s.TotalRuns != 1 {
		t.Fatalf("tenant b: %+v err=%v, want 1 run", s, err)
	}
}

func TestVEXRepositoryTenantName(t *testing.T) {
	db := complianceTestDB(t)
	a := seedComplianceTenant(t, db)
	repo := NewVEXRepository(db)
	ctx := context.Background()
	if _, err := repo.TenantName(ctx, a.tenant); err != nil {
		t.Fatalf("tenant name: %v", err)
	}
	if _, err := repo.TenantName(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown tenant: err=%v, want ErrNotFound", err)
	}
}
