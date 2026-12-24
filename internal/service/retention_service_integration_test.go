package service

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
)

// These tests need a disposable PostgreSQL database whose name contains "test":
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_test?sslmode=disable go test ./internal/service/ -run Retention
var retentionMigrateOnce sync.Once

func retentionTestDB(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatalf("refusing to run: database name in TEST_DATABASE_URL must contain \"test\"")
	}
	db, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var migrateErr error
	retentionMigrateOnce.Do(func() { migrateErr = database.RunMigrations(db) })
	if migrateErr != nil {
		t.Fatalf("migrations: %v", migrateErr)
	}
	return db
}

type retentionFixture struct{ tenant, artifact, policy uuid.UUID }

// seedRetentionTenant creates a tenant with one artifact and one data
// retention policy.
func seedRetentionTenant(t *testing.T, db *sql.DB) retentionFixture {
	t.Helper()
	var f retentionFixture
	var user, repo uuid.UUID
	slug := "ret-" + uuid.NewString()[:8]
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&f.tenant))
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM retention_records WHERE tenant_id = $1`, f.tenant)
		_, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, f.tenant)
	})
	must(db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING user_id`,
		f.tenant, slug).Scan(&user))
	must(db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`,
		f.tenant, slug).Scan(&repo))
	must(db.QueryRow(`
		INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by)
		VALUES ($1, $2, $3, '1.0.0', 'generic', 42, 'sha256:test', $4) RETURNING artifact_id`,
		f.tenant, repo, slug, user).Scan(&f.artifact))
	must(db.QueryRow(`
		INSERT INTO compliance_policies (tenant_id, name, type, status, rules)
		VALUES ($1, $2, 'data_retention', 'active', '{"retention_days": 90, "grace_period_days": 30, "artifact_types": ["generic"]}')
		RETURNING policy_id`, f.tenant, slug+"-policy").Scan(&f.policy))
	return f
}

func newRetentionRecord(f retentionFixture, tenant uuid.UUID) *models.RetentionRecord {
	now := time.Now().UTC()
	return &models.RetentionRecord{
		TenantID:             tenant,
		ArtifactID:           f.artifact,
		PolicyID:             f.policy,
		RetentionDays:        90,
		ExpiresAt:            now.AddDate(0, 0, 90),
		GracePeriodDays:      30,
		GracePeriodExpiresAt: now.AddDate(0, 0, 120),
		Status:               "active",
	}
}

// TestRetentionServiceTenantScope checks that another tenant can neither read
// nor change a tenant's retention records and policy reports by ID, nor
// attach its own records to the tenant's artifacts or policies.
func TestRetentionServiceTenantScope(t *testing.T) {
	db := retentionTestDB(t)
	ctx := context.Background()
	owner, other := seedRetentionTenant(t, db), seedRetentionTenant(t, db)
	svc := NewRetentionService(db, nil)

	// Creating: only the tenant's own artifact and policy.
	foreignArtifact := newRetentionRecord(owner, other.tenant)
	foreignArtifact.PolicyID = other.policy
	if err := svc.CreateRetentionRecord(ctx, foreignArtifact); !errors.Is(err, ErrRetentionNotFound) {
		t.Errorf("record on another tenant's artifact: err = %v, want ErrRetentionNotFound", err)
	}
	foreignPolicy := newRetentionRecord(other, other.tenant)
	foreignPolicy.PolicyID = owner.policy
	if err := svc.CreateRetentionRecord(ctx, foreignPolicy); !errors.Is(err, ErrRetentionNotFound) {
		t.Errorf("record under another tenant's policy: err = %v, want ErrRetentionNotFound", err)
	}
	record := newRetentionRecord(owner, owner.tenant)
	if err := svc.CreateRetentionRecord(ctx, record); err != nil {
		t.Fatalf("owner CreateRetentionRecord: %v", err)
	}

	// Reading
	if got, err := svc.GetRetentionRecord(ctx, owner.tenant, record.ID); err != nil || got.ArtifactID != owner.artifact {
		t.Errorf("owner GetRetentionRecord = %+v, %v", got, err)
	}
	if _, err := svc.GetRetentionRecord(ctx, other.tenant, record.ID); !errors.Is(err, ErrRetentionNotFound) {
		t.Errorf("other tenant GetRetentionRecord err = %v, want ErrRetentionNotFound", err)
	}
	if recs, err := svc.GetRetentionRecordsByArtifact(ctx, owner.tenant, owner.artifact); err != nil || len(recs) != 1 {
		t.Errorf("owner GetRetentionRecordsByArtifact = %d records, %v; want 1", len(recs), err)
	}
	if recs, err := svc.GetRetentionRecordsByArtifact(ctx, other.tenant, owner.artifact); err != nil || len(recs) != 0 {
		t.Errorf("other tenant GetRetentionRecordsByArtifact = %d records, %v; want 0", len(recs), err)
	}

	// Policy report (also checks the columns scan into the right fields)
	report, err := svc.GetPolicyReport(ctx, owner.tenant, owner.policy)
	if err != nil {
		t.Fatalf("owner GetPolicyReport: %v", err)
	}
	if report.PolicyID != owner.policy || report.RetentionDays != 90 || report.GracePeriodDays != 30 ||
		report.Status != "active" || len(report.ArtifactTypes) != 1 || report.ArtifactTypes[0] != "generic" {
		t.Errorf("owner GetPolicyReport = %+v", report)
	}
	if _, err := svc.GetPolicyReport(ctx, other.tenant, owner.policy); !errors.Is(err, ErrRetentionNotFound) {
		t.Errorf("other tenant GetPolicyReport err = %v, want ErrRetentionNotFound", err)
	}

	// Changing: another tenant gets not-found and nothing changes.
	for name, op := range map[string]func() error{
		"UpdateRetentionStatus": func() error { return svc.UpdateRetentionStatus(ctx, other.tenant, record.ID, "grace_period") },
		"ExtendGracePeriod":     func() error { return svc.ExtendGracePeriod(ctx, other.tenant, record.ID, 30) },
		"CancelRetentionRecord": func() error { return svc.CancelRetentionRecord(ctx, other.tenant, record.ID, "x") },
	} {
		if err := op(); !errors.Is(err, ErrRetentionNotFound) {
			t.Errorf("other tenant %s err = %v, want ErrRetentionNotFound", name, err)
		}
	}
	if got, err := svc.GetRetentionRecord(ctx, owner.tenant, record.ID); err != nil || got.Status != "active" {
		t.Fatalf("after other tenant's attempts: record = %+v, %v; want it still active", got, err)
	}

	// The owner: grace can only be extended once the record is in grace.
	if err := svc.ExtendGracePeriod(ctx, owner.tenant, record.ID, 30); !errors.Is(err, ErrRetentionState) {
		t.Errorf("owner ExtendGracePeriod on an active record err = %v, want ErrRetentionState", err)
	}
	if err := svc.UpdateRetentionStatus(ctx, owner.tenant, record.ID, "grace_period"); err != nil {
		t.Errorf("owner UpdateRetentionStatus: %v", err)
	}
	if err := svc.ExtendGracePeriod(ctx, owner.tenant, record.ID, 30); err != nil {
		t.Errorf("owner ExtendGracePeriod: %v", err)
	}
	if err := svc.CancelRetentionRecord(ctx, owner.tenant, record.ID, "kept"); err != nil {
		t.Errorf("owner CancelRetentionRecord: %v", err)
	}
	if err := svc.CancelRetentionRecord(ctx, owner.tenant, record.ID, "again"); !errors.Is(err, ErrRetentionState) {
		t.Errorf("owner cancelling twice err = %v, want ErrRetentionState", err)
	}
	if err := svc.UpdateRetentionStatus(ctx, owner.tenant, uuid.New(), "active"); !errors.Is(err, ErrRetentionNotFound) {
		t.Errorf("unknown record UpdateRetentionStatus err = %v, want ErrRetentionNotFound", err)
	}
}
