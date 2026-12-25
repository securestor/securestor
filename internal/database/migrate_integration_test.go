package database

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

// migrationTestDB opens TEST_DATABASE_URL with a fresh, empty schema first on
// the search path, so the baseline and test versions land there and not in
// the shared schema other packages' tests migrate at the same time.
func migrationTestDB(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatalf("refusing to run: database name in TEST_DATABASE_URL must contain \"test\"")
	}
	admin, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	// Not in the schema below, which goes away: the other tests need the functions too
	if _, err := admin.Exec(`CREATE EXTENSION IF NOT EXISTS "uuid-ossp" SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	schema := "migtest_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`); err != nil {
			t.Errorf("schema %s stays behind: %v", schema, err)
		}
	})

	q := u.Query()
	q.Set("search_path", schema+",public")
	u.RawQuery = q.Encode()
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func quietMigrator(db *sql.DB, files fstest.MapFS) *Migrator {
	return &Migrator{DB: db, Source: files}
}

func tableExists(t *testing.T, db *sql.DB, name string) bool {
	t.Helper()
	var ok bool
	if err := db.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, name).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestMigratorUpDownUp(t *testing.T) {
	ctx := context.Background()
	db := migrationTestDB(t)
	files := fstest.MapFS{
		"0002_widgets.up.sql": {Data: []byte(`
			CREATE TABLE widgets (id UUID PRIMARY KEY, tenant_id UUID NOT NULL);
			CREATE INDEX idx_widgets_tenant ON widgets(tenant_id);`)},
		"0002_widgets.down.sql": {Data: []byte(`DROP TABLE widgets;`)},
	}
	m := quietMigrator(db, files)

	pending, err := m.Pending(ctx)
	if err != nil || len(pending) != 2 || pending[0] != BaselineVersion || pending[1] != 2 {
		t.Fatalf("pending on an empty schema: %v err %v", pending, err)
	}

	done, err := m.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(done) != 2 || !tableExists(t, db, "widgets") {
		t.Fatalf("first run applied %v", done)
	}
	// Tables added by versioned migrations get tenant isolation too.
	var rls bool
	if err := db.QueryRow(`SELECT relrowsecurity FROM pg_class WHERE oid = to_regclass('widgets')`).Scan(&rls); err != nil || !rls {
		t.Fatalf("widgets row-level security: %v err %v", rls, err)
	}

	if done, err := m.Up(ctx); err != nil || len(done) != 0 {
		t.Fatalf("second run must apply nothing: %v err %v", done, err)
	}

	if done, err := m.Down(ctx, 1); err != nil || len(done) != 1 || tableExists(t, db, "widgets") {
		t.Fatalf("down: %v err %v", done, err)
	}
	if _, err := m.Down(ctx, 1); err == nil {
		t.Fatal("rolling back the baseline must be refused")
	}
	if done, err := m.Up(ctx); err != nil || len(done) != 1 || !tableExists(t, db, "widgets") {
		t.Fatalf("up after down: %v err %v", done, err)
	}

	// Editing an applied migration stops the next run.
	files["0002_widgets.up.sql"] = &fstest.MapFile{Data: []byte(`CREATE TABLE widgets (id UUID);`)}
	if _, err := m.Up(ctx); err == nil {
		t.Fatal("an edited applied migration must be refused")
	}

	status, err := m.Status(ctx)
	if err != nil || len(status) != 2 || !status[1].Changed {
		t.Fatalf("status: %+v err %v", status, err)
	}
}

func TestMigratorRollsBackAFailedVersion(t *testing.T) {
	ctx := context.Background()
	db := migrationTestDB(t)
	m := quietMigrator(db, fstest.MapFS{
		"0002_half.up.sql": {Data: []byte(`CREATE TABLE half_done (id int); SELECT no_such_column FROM half_done;`)},
	})
	if _, err := m.Up(ctx); err == nil {
		t.Fatal("a failing migration must return an error")
	}
	if tableExists(t, db, "half_done") {
		t.Fatal("a failed migration must leave nothing behind")
	}
	pending, err := m.Pending(ctx)
	if err != nil || len(pending) != 1 || pending[0] != 2 {
		t.Fatalf("the failed version must stay pending: %v err %v", pending, err)
	}
}

// Every shipped down script must undo its up script.
func TestShippedMigrationsRoundTrip(t *testing.T) {
	ctx := context.Background()
	db := migrationTestDB(t)
	m := NewMigrator(db)
	migs, err := m.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if len(migs) == 0 {
		return
	}
	if _, err := m.Down(ctx, len(migs)); err != nil {
		t.Fatalf("down: %v", err)
	}
	if done, err := m.Up(ctx); err != nil || len(done) != len(migs) {
		t.Fatalf("up again: %v err %v", done, err)
	}
}
