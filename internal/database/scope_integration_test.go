package database

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// Needs a disposable PostgreSQL database whose name contains "test":
//
//	TEST_DATABASE_URL=postgres://postgres@localhost:5432/securestor_rls_test?sslmode=disable go test ./internal/database/ -run Integration
//
// It runs the migrations as the given user, then connects again as the
// least-privilege role securestor_app, the way production does.
func TestIntegrationRequestScopeIsolatesTenants(t *testing.T) {
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatal(`refusing to run: database name in TEST_DATABASE_URL must contain "test"`)
	}
	ctx := context.Background()

	owner, err := NewPostgresDB(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	_ = SetRLSStrict(ctx, owner, false)
	if err := RunMigrations(owner); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	// A tenant-owned table with the same policy every real one gets
	for _, q := range []string{
		`DROP TABLE IF EXISTS rls_probe`,
		`CREATE TABLE rls_probe (tenant_id uuid, v text)`,
		`ALTER TABLE rls_probe ENABLE ROW LEVEL SECURITY`,
		`ALTER TABLE rls_probe FORCE ROW LEVEL SECURITY`,
		`CREATE POLICY tenant_isolation ON rls_probe USING (app_rls_allows(tenant_id)) WITH CHECK (app_rls_allows(tenant_id))`,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON rls_probe TO securestor_app`,
	} {
		if _, err := owner.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() {
		_, _ = owner.Exec(`DROP TABLE IF EXISTS rls_probe`)
		_ = SetRLSStrict(context.Background(), owner, false)
	})

	q := u.Query()
	q.Set("options", "-c role=securestor_app")
	u.RawQuery = q.Encode()
	app, err := NewPostgresDB(u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	app.SetMaxOpenConns(2) // force connection reuse across tenants

	a, b := uuid.New(), uuid.New()
	ctxA, ctxB := WithTenantScope(ctx, a), WithTenantScope(ctx, b)
	sys := WithSystemScope(ctx)

	mustInsert := func(c context.Context, tenant uuid.UUID, v string) {
		t.Helper()
		if _, err := app.ExecContext(c, `INSERT INTO rls_probe VALUES ($1, $2)`, tenant, v); err != nil {
			t.Fatalf("insert %s: %v", v, err)
		}
	}
	mustInsert(ctxA, a, "a1")
	mustInsert(ctxB, b, "b1")

	// Writing another tenant's row is refused by WITH CHECK
	if _, err := app.ExecContext(ctxA, `INSERT INTO rls_probe VALUES ($1, 'forged')`, b); err == nil {
		t.Fatal("tenant A wrote a row for tenant B")
	}

	count := func(c context.Context) int {
		t.Helper()
		var n int
		// No tenant condition: the database must supply it
		if err := app.QueryRowContext(c, `SELECT count(*) FROM rls_probe`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for i := 0; i < 5; i++ { // alternate across pooled connections
		if n := count(ctxA); n != 1 {
			t.Fatalf("tenant A sees %d rows, want 1", n)
		}
		if n := count(ctxB); n != 1 {
			t.Fatalf("tenant B sees %d rows, want 1", n)
		}
	}
	if n := count(sys); n != 2 {
		t.Fatalf("system scope sees %d rows, want 2", n)
	}

	// A rolled-back transaction must not leave its scope behind
	tx, err := app.BeginTx(ctxA, nil)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := tx.QueryRowContext(ctxA, `SELECT count(*) FROM rls_probe`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("in transaction: %d %v", n, err)
	}
	_ = tx.Rollback()
	if n := count(ctxB); n != 1 {
		t.Fatalf("after rollback tenant B sees %d rows", n)
	}

	// Strict mode: unscoped statements see nothing
	if n := count(ctx); n != 2 {
		t.Fatalf("unscoped in rollout mode sees %d rows, want 2", n)
	}
	if err := SetRLSStrict(ctx, owner, true); err != nil {
		t.Fatal(err)
	}
	if n := count(ctx); n != 0 {
		t.Fatalf("unscoped in strict mode sees %d rows, want 0", n)
	}
	if n := count(ctxA); n != 1 {
		t.Fatalf("tenant A in strict mode sees %d rows, want 1", n)
	}
}
