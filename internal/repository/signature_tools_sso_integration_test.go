package repository

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/models"
)

// Tenant scoping of the security tools, metrics and SSO
// repositories. Needs TEST_DATABASE_URL (see complianceTestDB).

func TestScannerUsageCountsTheTenantsScans(t *testing.T) {
	db := complianceTestDB(t)
	ctx := context.Background()
	own, other := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	artifact := seedArtifact(t, db, own, "lib", 1)
	now := time.Now().UTC().Truncate(time.Second)
	const both = `{"workflow_id": "system:npm", "workflow_steps": [{"scanner": "Syft/Grype", "outcome": "run"}, {"scanner": "Bandit", "outcome": "skipped"}]}`
	for _, s := range []struct {
		status, metadata string
		age              time.Duration
		duration         int
	}{
		{"completed", both, time.Hour, 10},
		{"failed", both, 48 * time.Hour, 90},
		{"running", both, time.Minute, 0},                                            // not finished
		{"completed", both, 40 * 24 * time.Hour, 500},                                // too old
		{"completed", `{}`, time.Hour, 20},                                           // recorded before workflows
		{"completed", `{"workflow_id": "x", "workflow_steps": null}`, time.Hour, 30}, // no plan
	} {
		if _, err := db.Exec(`INSERT INTO security_scans (tenant_id, artifact_id, status, scan_type, priority, started_at, duration, metadata)
			VALUES ($1, $2, $3, 'full', 'normal', $4, $5, $6)`, own.tenant, artifact, s.status, now.Add(-s.age), s.duration, s.metadata); err != nil {
			t.Fatal(err)
		}
	}

	repo := NewSecurityToolsRepository(db)
	since := now.AddDate(0, 0, -30)
	usage, err := repo.ScannerUsageSince(ctx, own.tenant, since, now)
	if err != nil {
		t.Fatal(err)
	}
	if got := usage["Syft/Grype"]; len(usage) != 1 || got.Scans != 2 || got.ScansDay != 1 || !got.LastUsage.Equal(now.Add(-time.Hour)) {
		t.Fatalf("usage: %+v", usage)
	}
	totals, err := repo.ScanTotalsSince(ctx, own.tenant, since, now)
	if err != nil || totals.Scans != 4 || totals.ScansDay != 3 || totals.AvgDurationSeconds.Float64 != 20 {
		t.Fatalf("totals: %+v %v", totals, err)
	}

	if usage, err := repo.ScannerUsageSince(ctx, other.tenant, since, now); err != nil || len(usage) != 0 {
		t.Fatalf("other tenant usage: %+v %v", usage, err)
	}
	if totals, err := repo.ScanTotalsSince(ctx, other.tenant, since, now); err != nil || totals.Scans != 0 || totals.AvgDurationSeconds.Valid {
		t.Fatalf("other tenant totals: %+v %v", totals, err)
	}
}

func TestMetricsRepositoryHealthIsPerTenant(t *testing.T) {
	db := complianceTestDB(t)
	own, other := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	rows, err := NewMetricsRepository(db).RepositoryHealth(context.Background(), own.tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.ID == other.repo.String() {
			t.Fatal("repository health listed another tenant's repository")
		}
	}
	if len(rows) != 1 || rows[0].ID != own.repo.String() {
		t.Fatalf("own repositories: %+v", rows)
	}
}

func TestSSORepositoryTenantScoping(t *testing.T) {
	db := complianceTestDB(t)
	ctx := context.Background()
	own, other := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	repo := NewSSORepository(db)

	var slug string
	if err := db.QueryRow(`SELECT slug FROM tenants WHERE tenant_id = $1`, own.tenant).Scan(&slug); err != nil {
		t.Fatal(err)
	}
	if id, err := repo.ActiveTenantIDBySlug(ctx, slug); err != nil || id != own.tenant {
		t.Fatalf("tenant by slug: %v %v", id, err)
	}
	if _, err := repo.ActiveTenantIDBySlug(ctx, "no-such-"+uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown slug: %v", err)
	}

	var provider uuid.UUID
	if err := db.QueryRow(`INSERT INTO sso_providers (tenant_id, provider_name, provider_type, provider_slug)
		VALUES ($1, 'idp', 'oidc', 'idp') RETURNING provider_id`, own.tenant).Scan(&provider); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sso_user_mappings (tenant_id, provider_id, user_id, idp_user_id, idp_user_attributes, idp_groups)
		VALUES ($1, $2, $3, 'sub-1', '{"dept": "eng"}', '{admins}')`, own.tenant, provider, own.user); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sso_authentication_logs (tenant_id, provider_id, auth_method, auth_status)
		VALUES ($1, $2, 'oidc', 'success')`, own.tenant, provider); err != nil {
		t.Fatal(err)
	}

	m, err := repo.SSOUserMapping(ctx, own.tenant, own.user)
	if err != nil || m.IdPUserID != "sub-1" || m.IdPUserAttributes["dept"] != "eng" || len(m.IdPGroups) != 1 {
		t.Fatalf("own mapping: %+v %v", m, err)
	}
	if _, err := repo.SSOUserMapping(ctx, other.tenant, own.user); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other tenant mapping: %v", err)
	}

	var logs []models.SSOAuthenticationLog
	if logs, err = repo.SSOAuthenticationLogs(ctx, own.tenant, 10, 0); err != nil || len(logs) != 1 {
		t.Fatalf("own logs (nullable columns must not drop rows): %v %v", logs, err)
	}
	if logs, err = repo.SSOAuthenticationLogs(ctx, other.tenant, 10, 0); err != nil || len(logs) != 0 {
		t.Fatalf("other tenant logs: %v %v", logs, err)
	}
}

func TestServerMaintenanceCountsLicensedResources(t *testing.T) {
	db := complianceTestDB(t)
	repo := NewServerMaintenanceRepository(db)
	seedComplianceTenant(t, db)
	for _, r := range []string{"tenants", "repositories"} {
		if n, err := repo.CountLicensedResource(context.Background(), r); err != nil || n < 1 {
			t.Fatalf("%s: %d %v", r, n, err)
		}
	}
	if _, err := repo.CountLicensedResource(context.Background(), "users"); err == nil {
		t.Fatal("unknown resource must fail")
	}
}
