package database

import (
	"context"
	"database/sql"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// lockTestDB is a migrated schema with one tenant and one repository.
func lockTestDB(t *testing.T) (db *sql.DB, tenant, repo string) {
	t.Helper()
	db = migrationTestDB(t)
	if err := RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	tenant, repo = uuid.NewString(), uuid.NewString()
	if _, err := db.Exec(`INSERT INTO tenants (tenant_id, name, slug, contact_email) VALUES ($1, 'locks', 'locks', 'locks@example.test')`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO repositories (repository_id, tenant_id, name, type) VALUES ($1, $2, 'locks', 'generic')`, repo, tenant); err != nil {
		t.Fatal(err)
	}
	return db, tenant, repo
}

// A server that starts must not disturb the ones that are running: with
// nothing to change it finishes even though a table is in use all the time.
func TestStartTakesNoTableLocks(t *testing.T) {
	db, _, _ := lockTestDB(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`LOCK TABLE artifacts, audit_logs, users IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := NewMigrator(db).Up(ctx); err != nil {
		t.Fatalf("the start waited for a table in use: %v", err)
	}
}

func TestStartsDuringUploads(t *testing.T) {
	db, tenant, repo := lockTestDB(t)
	var stop atomic.Bool
	var writes atomic.Int64
	var wg sync.WaitGroup
	artifact := func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum) VALUES ($1, $2, $3, '1', 'generic', 1, 'x')`, tenant, repo, uuid.NewString())
		return err
	}
	audit := func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO audit_logs (tenant_id, event_type, resource_type, resource_id, action) VALUES ($1, 'upload', 'artifact', $2, 'create')`, tenant, uuid.NewString())
		return err
	}
	for i := range 6 {
		steps := []func(*sql.Tx) error{artifact, audit}
		if i%2 == 1 {
			slices.Reverse(steps)
		}
		wg.Go(func() {
			for !stop.Load() {
				tx, err := db.Begin()
				for _, step := range steps {
					if err == nil {
						err = step(tx)
						time.Sleep(time.Millisecond)
					}
				}
				if err == nil {
					err = tx.Commit()
				}
				if err != nil {
					t.Errorf("a write failed during a start: %v", err)
					if tx != nil {
						_ = tx.Rollback()
					}
					return
				}
				writes.Add(1)
			}
		})
	}
	for i := range 15 {
		if err := RunMigrations(db); err != nil {
			t.Errorf("start %d: %v", i, err)
			break
		}
	}
	stop.Store(true)
	wg.Wait()
	if writes.Load() == 0 {
		t.Error("nothing was written")
	}
}

// Whatever is missing or was weakened is put back, also when the table is busy.
func TestStartRepairsTenantIsolation(t *testing.T) {
	db, _, _ := lockTestDB(t)
	broken := map[string]string{
		"artifacts":         `ALTER TABLE artifacts DISABLE ROW LEVEL SECURITY`,
		"repositories":      `ALTER TABLE repositories NO FORCE ROW LEVEL SECURITY`,
		"users":             `DROP POLICY tenant_isolation ON users`,
		"audit_logs":        `ALTER POLICY tenant_isolation ON audit_logs USING (true)`,
		"audit_chain_heads": `ALTER POLICY tenant_isolation ON audit_chain_heads WITH CHECK (true)`,
		"scan_jobs":         `ALTER POLICY tenant_isolation ON scan_jobs TO CURRENT_USER`,
		"roles":             `DROP POLICY tenant_isolation ON roles; CREATE POLICY tenant_isolation ON roles FOR SELECT USING (app_rls_allows(tenant_id))`,
		"new_table":         `CREATE TABLE new_table (tenant_id UUID)`,
	}
	for table, stmt := range broken {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`LOCK TABLE artifacts IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(3*time.Second, func() { _ = tx.Rollback() })
	if err := RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	for table := range broken {
		var ok bool
		if err := db.QueryRow(`
			SELECT c.relrowsecurity AND c.relforcerowsecurity AND p.polcmd = '*' AND p.polpermissive AND p.polroles = '{0}'
			   AND pg_get_expr(p.polqual, c.oid) = 'app_rls_allows(tenant_id)' AND pg_get_expr(p.polwithcheck, c.oid) = 'app_rls_allows(tenant_id)'
			FROM pg_class c JOIN pg_policy p ON p.polrelid = c.oid AND p.polname = 'tenant_isolation' WHERE c.oid = to_regclass($1)`, table).Scan(&ok); err != nil || !ok {
			t.Errorf("%s is not isolated again: %v %v", table, ok, err)
		}
	}
}
