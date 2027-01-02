package backup

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

// testDatabases returns the test database and a new empty one, or skips.
func testDatabases(t *testing.T) (source, target string, db *sql.DB) {
	t.Helper()
	source = os.Getenv("TEST_DATABASE_URL")
	if source == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(source)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatalf("refusing to run: database name in TEST_DATABASE_URL must contain \"test\"")
	}
	for _, tool := range []string{"pg_dump", "pg_restore", "psql"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	open := func(u string) *sql.DB {
		d, err := sql.Open("postgres", u)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		return d
	}
	db = open(source)
	if err := database.RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	name := "securestor_test_restore_" + strings.ReplaceAll(uuid.NewString()[:13], "-", "")
	mustExec(t, db, `CREATE DATABASE `+name)
	t.Cleanup(func() { _, _ = db.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`) })
	u.Path = "/" + name
	return source, u.String(), db
}

func mustExec(t *testing.T, db *sql.DB, q string, args ...interface{}) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func pgEngine(t *testing.T, dbURL string) *Engine {
	t.Helper()
	e, err := New(Config{DatabaseURL: dbURL, Dir: t.TempDir(), KMS: newTestKMS(t), KEKID: "k"})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// A backup made by a schema owner bound by row-level security holds every
// tenant's rows, and restores into an empty database and over a used one.
func TestBackupAndRestoreWithPostgres(t *testing.T) {
	source, target, db := testDatabases(t)
	ctx := context.Background()
	role := "backup_test_" + strings.ReplaceAll(uuid.NewString()[:13], "-", "")
	mustExec(t, db, `CREATE ROLE `+role+` LOGIN PASSWORD 'pw'`)
	t.Cleanup(func() {
		_, _ = db.Exec(`DROP OWNED BY ` + role)
		_, _ = db.Exec(`DROP ROLE ` + role)
	})
	mustExec(t, db, `GRANT SELECT ON ALL TABLES IN SCHEMA public TO `+role)
	mustExec(t, db, `GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO `+role)
	// The server sets these for its own role; the target need not know the owner
	mustExec(t, db, `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO securestor_app`)
	for _, n := range []string{"a", "b"} {
		var tenant uuid.UUID
		if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, role+n).Scan(&tenant); err != nil {
			t.Fatal(err)
		}
		mustExec(t, db, `INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic')`, tenant, role)
	}
	// As an installation that denies unscoped reads
	mustExec(t, db, `UPDATE tenant_rls_config SET strict = true`)
	defer mustExec(t, db, `UPDATE tenant_rls_config SET strict = false`)

	u, _ := url.Parse(source)
	u.User = url.UserPassword(role, "pw")
	if bound, err := boundByRLS(ctx, u.String()); err != nil || !bound {
		t.Fatalf("bound: %v %v", bound, err)
	}
	e := pgEngine(t, u.String())
	m, err := e.Create(ctx)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := sql.Open("postgres", target)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	for _, into := range []string{"an empty database", "a used database"} {
		if err := e.Restore(ctx, m.ID, RestoreOptions{DatabaseURL: target}); err != nil {
			t.Fatalf("into %s: %v", into, err)
		}
		var rows, versions int
		if err := restored.QueryRow(`SELECT count(*), (SELECT count(*) FROM schema_migrations) FROM repositories WHERE name = $1`, role).Scan(&rows, &versions); err != nil || rows != 2 || versions < 33 {
			t.Fatalf("into %s: %d rows, %d versions, %v", into, rows, versions, err)
		}
		mustExec(t, restored, `DELETE FROM repositories`) // the second restore brings them back
	}

	// A policy that could hide rows without anyone noticing
	mustExec(t, db, `CREATE POLICY other ON repositories AS RESTRICTIVE USING (name <> 'x')`)
	defer mustExec(t, db, `DROP POLICY other ON repositories`)
	if _, err := e.Create(ctx); err == nil || !strings.Contains(err.Error(), "BYPASSRLS") {
		t.Errorf("with another policy: %v", err)
	}
}

func TestRunsOneAtATime(t *testing.T) {
	source, _, db := testDatabases(t)
	ctx := context.Background()
	s := NewScheduler(pgEngine(t, source), db, time.Hour)
	state := func() *State {
		t.Helper()
		st, err := s.State(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	wait := func() *State {
		t.Helper()
		for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if st := state(); st.Running == nil {
				return st
			}
		}
		t.Fatal("still running")
		return nil
	}

	// A server that stopped in the middle leaves no run running
	mustExec(t, db, `INSERT INTO backup_runs (run_id, started_at, status) VALUES (gen_random_uuid(), NOW() - interval '1 day', 'running')`)
	if st := state(); st.Running != nil || st.LastBackup == nil || st.LastBackup.Status != RunFailed || st.LastBackup.Error != interrupted {
		t.Fatalf("after a crash: %+v", st)
	}

	reqCtx, endRequest := context.WithCancel(ctx)
	run, err := s.StartBackup(reqCtx)
	endRequest() // the browser is gone; the backup goes on
	if err != nil {
		t.Fatal(err)
	}
	if st := state(); st.Running == nil || st.Running.ID != run || st.Running.Kind != KindBackup {
		t.Fatalf("while it runs: %+v", st.Running)
	}
	if _, err := s.StartBackup(ctx); !errors.Is(err, ErrBusy) {
		t.Errorf("a second backup: %v", err)
	}
	st := wait()
	if st.LastBackup == nil || st.LastBackup.ID != run || st.LastBackup.Status != RunSucceeded || st.LastSuccess == nil {
		t.Fatalf("after it: %+v", st.LastBackup)
	}
	if err := s.RunOnce(ctx); err != nil { // not due: one succeeded just now
		t.Fatal(err)
	}
	all, err := s.Engine.List()
	if err != nil || len(all) != 1 {
		t.Fatalf("%d backups, %v", len(all), err)
	}
	id := all[0].ID

	if _, err := s.StartCheck(ctx, id); err != nil {
		t.Fatal(err)
	}
	if c := wait().Checks[id]; c == nil || c.Status != RunSucceeded || c.DBObjects < 100 {
		t.Fatalf("check: %+v", c)
	}
	// Damage is found, and does not count as a failed backup
	file := all[0].dir + "/database.pgdump.enc"
	raw, _ := os.ReadFile(file)
	raw[len(raw)/2] ^= 1
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartCheck(ctx, id); err != nil {
		t.Fatal(err)
	}
	st = wait()
	if c := st.Checks[id]; c == nil || c.Status != RunFailed || c.Error == "" || st.LastBackup.Status != RunSucceeded {
		t.Fatalf("damaged: %+v, last backup %+v", c, st.LastBackup)
	}
}

// The lock is also held for a moment when nothing runs: after a run was recorded as finished, and
// while the schedule looks whether a backup is due.
func TestRequestWaitsForLock(t *testing.T) {
	source, _, db := testDatabases(t)
	ctx := context.Background()
	mustExec(t, db, `DELETE FROM backup_runs`)
	s := NewScheduler(pgEngine(t, source), db, time.Hour)
	unlock, err := s.lock(s.ctx)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(200*time.Millisecond, unlock)
	free, err := s.lockForRequest(ctx)
	if err != nil {
		t.Fatalf("nothing runs: %v", err)
	}
	defer free()

	// With a recorded run, the answer comes at once
	if _, err := s.begin(ctx, KindBackup, nil); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := s.StartBackup(ctx); !errors.Is(err, ErrBusy) || time.Since(start) > lockWait/2 {
		t.Errorf("while one runs: %v after %s", err, time.Since(start))
	}
}

// Whoever reads the state while runs start and end sees no run as stopped, and no finished backup
// without the time of the last success.
func TestStateWhileRunsChange(t *testing.T) {
	source, _, db := testDatabases(t)
	ctx := context.Background()
	mustExec(t, db, `DELETE FROM backup_runs`)
	s := NewScheduler(pgEngine(t, source), db, time.Hour)
	done := make(chan error, 1)
	go func() {
		done <- func() error {
			for range 150 {
				unlock, err := s.lockForRequest(ctx)
				if err != nil {
					return err
				}
				run, err := s.begin(ctx, KindBackup, nil)
				if err == nil {
					err = s.finish(ctx, run, nil, 0, &VerifyReport{}, nil)
				}
				if err == nil { // so that the next one is the first success again
					_, err = db.Exec(`DELETE FROM backup_runs`)
				}
				unlock()
				if err != nil {
					return err
				}
			}
			return nil
		}()
	}()
	for reads := 0; ; reads++ {
		select {
		case err := <-done:
			if err != nil || reads == 0 {
				t.Fatalf("%d reads, %v", reads, err)
			}
			return
		default:
		}
		st, err := s.State(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if b := st.LastBackup; b != nil && (b.Status != RunSucceeded || st.LastSuccess == nil) {
			t.Fatalf("read %d: %+v, last success %v", reads, b, st.LastSuccess)
		}
	}
}
