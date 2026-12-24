package posture

// Runs against PostgreSQL when TEST_DATABASE_URL is set (the database name
// must contain "test"); skipped otherwise:
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_test?sslmode=disable go test ./internal/posture/

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
)

var migrateOnce sync.Once

func testDB(t *testing.T) *sql.DB {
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
	var merr error
	migrateOnce.Do(func() { merr = database.RunMigrations(db) })
	if merr != nil {
		t.Fatalf("migrations: %v", merr)
	}
	return db
}

func exec(t *testing.T, db *sql.DB, what, q string, args ...interface{}) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("seed %s: %v", what, err)
	}
}

// TestGatherAgainstSchema runs every fact query against the real schema (so
// a renamed column fails here, not silently on the dashboard) and checks the
// counts on a small seeded tenant.
func TestGatherAgainstSchema(t *testing.T) {
	db := testDB(t)
	slug := "posture-" + uuid.NewString()[:8]
	var tenant, user uuid.UUID
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	if err := db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING user_id`,
		tenant, slug).Scan(&user); err != nil {
		t.Fatal(err)
	}

	exec(t, db, "product without contact", `INSERT INTO products (tenant_id, name) VALUES ($1, 'Widget')`, tenant)
	exec(t, db, "product with contact", `INSERT INTO products (tenant_id, name, security_contact) VALUES ($1, 'Gadget', 'psirt@example.test')`, tenant)
	exec(t, db, "active policy", `INSERT INTO compliance_policies (tenant_id, name, type, status) VALUES ($1, 'keep 1y', 'retention', 'active')`, tenant)
	exec(t, db, "draft policy", `INSERT INTO compliance_policies (tenant_id, name, type) VALUES ($1, 'draft', 'retention')`, tenant)
	exec(t, db, "overdue erasure", `INSERT INTO data_erasure_requests (tenant_id, request_type, scope_type, user_id, created_by, reason, created_at)
		VALUES ($1, 'gdpr_right_to_erasure', 'user', $2, $2, 'test', NOW() - INTERVAL '40 days')`, tenant, user)
	exec(t, db, "erasure due soon", `INSERT INTO data_erasure_requests (tenant_id, request_type, scope_type, user_id, created_by, reason, created_at)
		VALUES ($1, 'gdpr_right_to_erasure', 'user', $2, $2, 'test', NOW() - INTERVAL '25 days')`, tenant, user)
	exec(t, db, "completed erasure", `INSERT INTO data_erasure_requests (tenant_id, request_type, scope_type, user_id, created_by, reason, status, created_at)
		VALUES ($1, 'manual', 'user', $2, $2, 'test', 'completed', NOW() - INTERVAL '90 days')`, tenant, user)
	exec(t, db, "stale pending hold", `INSERT INTO legal_holds (tenant_id, case_number, case_name, reason, scope_type, creator_id, created_at)
		VALUES ($1, 'C-1', 'Case', 'test', 'tenant', $2, NOW() - INTERVAL '10 days')`, tenant, user)

	store := NewStore(db)
	ctx := database.WithTenantScope(context.Background(), tenant)
	f := store.Gather(ctx, tenant)
	for group, err := range f.Errors {
		t.Errorf("fact group %s failed: %v", group, err)
	}
	if t.Failed() {
		t.FailNow()
	}

	if f.Scope != ScopeAll || f.InScope != 0 {
		t.Errorf("scope = %s/%d, want all/0", f.Scope, f.InScope)
	}
	if f.Products != 2 || f.ProductsNoContact != 1 {
		t.Errorf("products = %d, no contact = %d", f.Products, f.ProductsNoContact)
	}
	if f.PoliciesTotal != 2 || f.PoliciesActive != 1 {
		t.Errorf("policies = %d/%d", f.PoliciesActive, f.PoliciesTotal)
	}
	if f.ErasureOpen != 2 || f.ErasureOverdue != 1 || f.ErasureDueSoon != 1 {
		t.Errorf("erasure open=%d overdue=%d soon=%d", f.ErasureOpen, f.ErasureOverdue, f.ErasureDueSoon)
	}
	if f.HoldsPendingStale != 1 || f.HoldsActive != 0 {
		t.Errorf("holds pending=%d active=%d", f.HoldsPendingStale, f.HoldsActive)
	}

	controls := Evaluate(f, Options{Now: time.Now()})
	got := byID(controls)
	for id, want := range map[string]Status{
		CtlSecurityContact: StatusFail,
		CtlErasure:         StatusFail,
		CtlLegalHolds:      StatusWarn,
		CtlActivePolicies:  StatusPass,
		CtlSBOMCoverage:    StatusNotApplicable,
	} {
		if got[id].Status != want {
			t.Errorf("%s = %s, want %s", id, got[id].Status, want)
		}
	}

	// Snapshots: a second save the same day replaces the first.
	sum := Summarize(controls)
	if err := store.SaveSnapshot(ctx, tenant, time.Now(), sum, controls); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSnapshot(ctx, tenant, time.Now(), Summary{Passing: 1}, controls[:1]); err != nil {
		t.Fatal(err)
	}
	hist, err := store.History(ctx, tenant, 30)
	if err != nil || len(hist) != 1 || hist[0].Passing != 1 {
		t.Fatalf("history = %+v, %v", hist, err)
	}

	ids, err := store.ActiveTenants(database.WithSystemScope(context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range ids {
		found = found || id == tenant
	}
	if !found {
		t.Errorf("active tenants do not include the new tenant")
	}
}
