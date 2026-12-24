package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Schema changes are versioned. Version 1 is the frozen baseline
// (baselineStatements); later versions are numbered SQL files in schema/,
// each NNNN_name.up.sql with an optional NNNN_name.down.sql. Every applied
// version is recorded in schema_migrations with a checksum, so each runs
// once, an edited migration is detected, and a version can be rolled back.
//
// After any run, the repeatable step re-applies row-level security to every
// tenant table and the application role's grants, so tables added by later
// versions are covered too.

//go:embed schema
var schemaFiles embed.FS

// BaselineVersion is the version number of the frozen baseline schema.
const BaselineVersion int64 = 1

// migrationLockID serializes migration runs across replicas and the migrate
// command (pg_advisory_lock).
const migrationLockID = 123456789

// noTransaction marks a migration that cannot run in a transaction (for
// example CREATE INDEX CONCURRENTLY). It must be the file's first line.
const noTransaction = "-- migrate:no-transaction"

var migrationFile = regexp.MustCompile(`^(\d{4,})_([a-z0-9_]+)\.(up|down)\.sql$`)

// Migration is one schema version.
type Migration struct {
	Version  int64
	Name     string
	Up       string
	Down     string
	NoTx     bool
	Checksum string
}

// MigrationStatus is a version as known to the code, the database or both.
type MigrationStatus struct {
	Version   int64
	Name      string
	Applied   bool
	AppliedAt *time.Time
	// Changed means the applied checksum differs from the code's.
	Changed bool
	// Unknown means the database has a version this build does not know,
	// as when a newer release has migrated it.
	Unknown bool
}

// Migrator applies and rolls back schema versions.
type Migrator struct {
	DB     *sql.DB
	Source fs.FS // directory of NNNN_name.up.sql / .down.sql files
}

// NewMigrator returns a migrator over the schema files built into the binary.
func NewMigrator(db *sql.DB) *Migrator {
	src, err := fs.Sub(schemaFiles, "schema")
	if err != nil {
		panic(err) // the directory is embedded at build time
	}
	return &Migrator{DB: db, Source: src}
}

// RunMigrations brings the schema up to date. The server calls it at start
// unless MIGRATE_ON_START=false; integration tests call it on their database.
func RunMigrations(db *sql.DB) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	_, err := NewMigrator(db).Up(ctx)
	return err
}

func checksum(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// splitBaseline separates the one-time baseline from the statements that are
// re-applied after every run: the RLS helper, the per-table policies and the
// application role's grants.
func splitBaseline() (baseline, repeatable []string) {
	all := baselineStatements()
	at := len(all)
	for i, s := range all {
		if strings.Contains(s, "CREATE OR REPLACE FUNCTION app_rls_allows") {
			at = i
			break
		}
	}
	repeatable = append(append([]string{}, all[at:]...), schemaMigrationsGrants)
	return all[:at], repeatable
}

// BaselineChecksum identifies the baseline's exact statements.
func BaselineChecksum() string {
	baseline, _ := splitBaseline()
	return checksum(baseline...)
}

// The application role may read the migration history, never change it.
const schemaMigrationsGrants = `DO $$
BEGIN
	IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securestor_app') THEN
		REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON schema_migrations FROM securestor_app;
	END IF;
EXCEPTION WHEN insufficient_privilege THEN
	RAISE NOTICE 'skipping schema_migrations grants: insufficient privileges';
END $$`

const createSchemaMigrations = `CREATE TABLE IF NOT EXISTS schema_migrations (
	version     BIGINT PRIMARY KEY,
	name        TEXT NOT NULL,
	checksum    TEXT NOT NULL,
	applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	duration_ms BIGINT NOT NULL DEFAULT 0
)`

// Load reads the versioned migrations (2 and up) from Source, in order.
func (m *Migrator) Load() ([]Migration, error) {
	byVersion := map[int64]*Migration{}
	err := fs.WalkDir(m.Source, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".sql") {
			return nil
		}
		parts := migrationFile.FindStringSubmatch(name)
		if parts == nil {
			return fmt.Errorf("schema/%s: name must be NNNN_name.up.sql or NNNN_name.down.sql (lowercase)", path)
		}
		version, _ := strconv.ParseInt(parts[1], 10, 64)
		if version <= BaselineVersion {
			return fmt.Errorf("schema/%s: versions start at %d; version %d is the baseline", path, BaselineVersion+1, BaselineVersion)
		}
		body, err := fs.ReadFile(m.Source, path)
		if err != nil {
			return err
		}
		mig := byVersion[version]
		if mig == nil {
			mig = &Migration{Version: version, Name: parts[2]}
			byVersion[version] = mig
		} else if mig.Name != parts[2] {
			return fmt.Errorf("schema: version %d is used by both %q and %q", version, mig.Name, parts[2])
		}
		if parts[3] == "up" {
			mig.Up = string(body)
		} else {
			mig.Down = string(body)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]Migration, 0, len(byVersion))
	for _, mig := range byVersion {
		if strings.TrimSpace(mig.Up) == "" {
			return nil, fmt.Errorf("schema: version %d (%s) has no up migration", mig.Version, mig.Name)
		}
		mig.NoTx = strings.HasPrefix(strings.TrimSpace(mig.Up), noTransaction)
		mig.Checksum = checksum(mig.Up)
		out = append(out, *mig)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

type appliedRow struct {
	name     string
	checksum string
	at       time.Time
}

func (m *Migrator) applied(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...interface{}) (*sql.Rows, error)
}) (map[int64]appliedRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT version, name, checksum, applied_at FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]appliedRow{}
	for rows.Next() {
		var v int64
		var r appliedRow
		if err := rows.Scan(&v, &r.name, &r.checksum, &r.at); err != nil {
			return nil, err
		}
		out[v] = r
	}
	return out, rows.Err()
}

// withLock runs fn on one connection holding the migration lock, with the
// history table in place.
func (m *Migrator) withLock(ctx context.Context, fn func(conn *sql.Conn) error) error {
	conn, err := m.DB.Conn(WithSystemScope(ctx))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx = WithSystemScope(ctx)
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, migrationLockID); err != nil {
		return fmt.Errorf("acquire migration lock: %w", err)
	}
	defer func() {
		// Unlock on the same connection that holds the lock.
		if _, err := conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, migrationLockID); err != nil {
			slog.WarnContext(ctx, "releasing migration lock failed", "component", "migrate", "error", err)
		}
	}()
	if _, err := conn.ExecContext(ctx, `CREATE EXTENSION IF NOT EXISTS "uuid-ossp"`); err != nil {
		slog.WarnContext(ctx, "uuid-ossp extension not created; continuing", "component", "migrate", "error", err)
	}
	if _, err := conn.ExecContext(ctx, createSchemaMigrations); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	return fn(conn)
}

func record(ctx context.Context, ex interface {
	ExecContext(context.Context, string, ...interface{}) (sql.Result, error)
}, version int64, name, sum string, took time.Duration) error {
	_, err := ex.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, name, checksum, duration_ms) VALUES ($1, $2, $3, $4)`,
		version, name, sum, took.Milliseconds())
	return err
}

// validate refuses to run against a history this build cannot trust: an
// applied migration whose file changed, or a pending version older than one
// already applied (it would run out of order).
func validate(applied map[int64]appliedRow, baselineSum string, migs []Migration) ([]Migration, error) {
	if r, ok := applied[BaselineVersion]; ok && r.checksum != baselineSum {
		return nil, errors.New("schema: the baseline (version 1) changed after it was applied; " +
			"revert the change to migrations.go and put it in a new file under internal/database/schema/")
	}
	var maxApplied int64
	for v := range applied {
		if v > maxApplied {
			maxApplied = v
		}
	}
	var pending []Migration
	for _, mig := range migs {
		r, ok := applied[mig.Version]
		switch {
		case ok && r.checksum != mig.Checksum:
			return nil, fmt.Errorf("schema: migration %04d_%s changed after it was applied; add a new migration instead of editing it",
				mig.Version, mig.Name)
		case ok:
		case mig.Version < maxApplied:
			return nil, fmt.Errorf("schema: migration %04d_%s is older than applied version %d; renumber it above %d",
				mig.Version, mig.Name, maxApplied, maxApplied)
		default:
			pending = append(pending, mig)
		}
	}
	return pending, nil
}

// Up applies the baseline if needed, then every pending version in order,
// then the repeatable step. It returns the versions it applied.
func (m *Migrator) Up(ctx context.Context) ([]int64, error) {
	migs, err := m.Load()
	if err != nil {
		return nil, err
	}
	baseline, repeatable := splitBaseline()
	baselineSum := checksum(baseline...)
	var done []int64

	err = m.withLock(ctx, func(conn *sql.Conn) error {
		ctx := WithSystemScope(ctx)
		applied, err := m.applied(ctx, conn)
		if err != nil {
			return err
		}
		pending, err := validate(applied, baselineSum, migs)
		if err != nil {
			return err
		}
		for v := range applied {
			if v != BaselineVersion && !known(migs, v) {
				slog.WarnContext(ctx, "database has a schema version this build does not know; a newer release migrated it", "component", "migrate", "version", v)
			}
		}

		if _, ok := applied[BaselineVersion]; !ok {
			slog.InfoContext(ctx, "applying schema baseline", "component", "migrate", "version", BaselineVersion, "statements", len(baseline))
			start := time.Now()
			for i, stmt := range baseline {
				if _, err := conn.ExecContext(ctx, stmt); err != nil {
					return fmt.Errorf("baseline statement %d failed: %w\nSQL: %s", i, err, stmt)
				}
			}
			if err := record(ctx, conn, BaselineVersion, "baseline", baselineSum, time.Since(start)); err != nil {
				return err
			}
			done = append(done, BaselineVersion)
		}

		for _, mig := range pending {
			slog.InfoContext(ctx, "applying schema version", "component", "migrate", "version", mig.Version, "name", mig.Name)
			start := time.Now()
			if err := m.run(ctx, conn, mig.NoTx, mig.Up, func(ex execer) error {
				return record(ctx, ex, mig.Version, mig.Name, mig.Checksum, time.Since(start))
			}); err != nil {
				return fmt.Errorf("migration %04d_%s: %w", mig.Version, mig.Name, err)
			}
			done = append(done, mig.Version)
		}

		for i, stmt := range repeatable {
			if _, err := conn.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("repeatable step %d failed: %w\nSQL: %s", i, err, stmt)
			}
		}
		return nil
	})
	if err == nil {
		if len(done) > 0 {
			slog.InfoContext(ctx, "schema migrated", "component", "migrate", "applied_versions", done)
		} else {
			slog.InfoContext(ctx, "schema is up to date", "component", "migrate")
		}
	}
	return done, err
}

type execer interface {
	ExecContext(context.Context, string, ...interface{}) (sql.Result, error)
}

// run executes a migration script and its bookkeeping, in one transaction
// unless the script opted out.
func (m *Migrator) run(ctx context.Context, conn *sql.Conn, noTx bool, script string, book func(execer) error) error {
	if noTx {
		if _, err := conn.ExecContext(ctx, script); err != nil {
			return err
		}
		return book(conn)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, script); err != nil {
		return err
	}
	if err := book(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func known(migs []Migration, v int64) bool {
	for _, mig := range migs {
		if mig.Version == v {
			return true
		}
	}
	return false
}

// Down rolls back the most recent steps versions, newest first, using their
// down scripts. The baseline cannot be rolled back. It returns the versions
// it removed.
func (m *Migrator) Down(ctx context.Context, steps int) ([]int64, error) {
	if steps < 1 {
		return nil, errors.New("steps must be at least 1")
	}
	migs, err := m.Load()
	if err != nil {
		return nil, err
	}
	byVersion := map[int64]Migration{}
	for _, mig := range migs {
		byVersion[mig.Version] = mig
	}
	_, repeatable := splitBaseline()
	var done []int64

	err = m.withLock(ctx, func(conn *sql.Conn) error {
		ctx := WithSystemScope(ctx)
		applied, err := m.applied(ctx, conn)
		if err != nil {
			return err
		}
		versions := make([]int64, 0, len(applied))
		for v := range applied {
			versions = append(versions, v)
		}
		sort.Slice(versions, func(i, j int) bool { return versions[i] > versions[j] })
		if steps > len(versions) {
			steps = len(versions)
		}
		for _, v := range versions[:steps] {
			if v == BaselineVersion {
				return errors.New("the baseline (version 1) cannot be rolled back; restore a backup instead")
			}
			mig, ok := byVersion[v]
			if !ok {
				return fmt.Errorf("version %d is not in this build; roll back with the release that applied it", v)
			}
			if mig.Checksum != applied[v].checksum {
				return fmt.Errorf("migration %04d_%s changed since it was applied; its down script may not match", v, mig.Name)
			}
			if strings.TrimSpace(mig.Down) == "" {
				return fmt.Errorf("migration %04d_%s has no down script", v, mig.Name)
			}
			slog.InfoContext(ctx, "rolling back schema version", "component", "migrate", "version", v, "name", mig.Name)
			noTx := strings.HasPrefix(strings.TrimSpace(mig.Down), noTransaction)
			if err := m.run(ctx, conn, noTx, mig.Down, func(ex execer) error {
				_, err := ex.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = $1`, v)
				return err
			}); err != nil {
				return fmt.Errorf("roll back %04d_%s: %w", v, mig.Name, err)
			}
			done = append(done, v)
		}
		for i, stmt := range repeatable {
			if _, err := conn.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("repeatable step %d failed: %w", i, err)
			}
		}
		return nil
	})
	return done, err
}

// history reads schema_migrations without creating it, so it needs no DDL
// privilege; a database that has never been migrated has an empty history.
func (m *Migrator) history(ctx context.Context) (map[int64]appliedRow, error) {
	var exists bool
	if err := m.DB.QueryRowContext(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return map[int64]appliedRow{}, nil
	}
	return m.applied(ctx, m.DB)
}

// Status lists the baseline and every version in this build or the
// database, oldest first.
func (m *Migrator) Status(ctx context.Context) ([]MigrationStatus, error) {
	migs, err := m.Load()
	if err != nil {
		return nil, err
	}
	ctx = WithSystemScope(ctx)
	applied, err := m.history(ctx)
	if err != nil {
		return nil, err
	}
	all := append([]Migration{{Version: BaselineVersion, Name: "baseline", Checksum: BaselineChecksum()}}, migs...)
	var out []MigrationStatus
	for _, mig := range all {
		st := MigrationStatus{Version: mig.Version, Name: mig.Name}
		if r, ok := applied[mig.Version]; ok {
			at := r.at
			st.Applied, st.AppliedAt, st.Changed = true, &at, r.checksum != mig.Checksum
		}
		out = append(out, st)
	}
	for v, r := range applied {
		if v != BaselineVersion && !known(migs, v) {
			at := r.at
			out = append(out, MigrationStatus{Version: v, Name: r.name, Applied: true, AppliedAt: &at, Unknown: true})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

// Pending reports the versions that Up would apply, or an error when the
// history cannot be trusted (see validate).
func (m *Migrator) Pending(ctx context.Context) ([]int64, error) {
	migs, err := m.Load()
	if err != nil {
		return nil, err
	}
	ctx = WithSystemScope(ctx)
	applied, err := m.history(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := validate(applied, BaselineChecksum(), migs)
	if err != nil {
		return nil, err
	}
	var out []int64
	if _, ok := applied[BaselineVersion]; !ok {
		out = append(out, BaselineVersion)
	}
	for _, mig := range pending {
		out = append(out, mig.Version)
	}
	return out, nil
}
