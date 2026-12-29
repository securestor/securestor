package vulndb

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/lib/pq"
)

const (
	fullEvery       = 7 * 24 * time.Hour // also catches records OSV removed
	maxChanges      = 2000               // more changes: the archive is quicker
	fetchAtOnce     = 8
	overlap         = 10 * time.Minute // changes published out of order
	maxArchiveBytes = 4 << 30
	syncTimeout     = 45 * time.Minute
	batchSize       = 2000
)

type state struct {
	until, attempt, full time.Time
	advisories           int
	failed               bool
}

func (d *DB) state(ctx context.Context, ecosystem string) (state, error) {
	var s state
	var until, attempt, full sql.NullTime
	err := d.db.QueryRowContext(ctx, `
		SELECT modified_until, last_attempt_at, last_full_at, advisories, last_error IS NOT NULL
		FROM vulndb_sources WHERE ecosystem = $1`, ecosystem).Scan(&until, &attempt, &full, &s.advisories, &s.failed)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	s.until, s.attempt, s.full = until.Time, attempt.Time, full.Time
	return s, err
}

// Sync brings one ecosystem up to date. Readers see the old data until the
// new data is complete, and keep it when the update fails.
func (d *DB) Sync(ctx context.Context, ecosystem string) error {
	started := d.now()
	runCtx, cancel := context.WithTimeout(ctx, syncTimeout)
	defer cancel()
	st, err := d.state(runCtx, ecosystem)
	if err != nil {
		return err
	}
	full := st.until.IsZero() || started.Sub(st.full) >= fullEvery
	var changed []string
	if !full {
		changed, err = d.changedSince(runCtx, ecosystem, st.until.Add(-overlap))
		if errors.Is(err, errNotFound) { // a mirror with archives only
			full = started.Sub(st.full) >= 24*time.Hour
			err = nil
		}
		full = full || len(changed) > maxChanges
	}
	if err == nil {
		if full {
			err = d.syncArchive(runCtx, ecosystem, st)
		} else {
			err = d.syncChanges(runCtx, ecosystem, changed)
		}
	}
	if err != nil {
		if ctx.Err() == nil { // not when the server is stopping
			_, _ = d.db.ExecContext(ctx, `
				INSERT INTO vulndb_sources (ecosystem, last_attempt_at, last_error) VALUES ($1, $2, $3)
				ON CONFLICT (ecosystem) DO UPDATE SET last_attempt_at = EXCLUDED.last_attempt_at, last_error = EXCLUDED.last_error`,
				ecosystem, started, clip(err.Error(), 500))
		}
		return err
	}
	slog.InfoContext(ctx, "vulnerability database updated", "component", "vulndb", "ecosystem", ecosystem,
		"full", full, "changes", len(changed), "duration", d.now().Sub(started).Round(time.Millisecond))
	return nil
}

func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "")
}

// changedSince reads modified_id.csv: "<time>,<id>" lines, newest first.
func (d *DB) changedSince(ctx context.Context, ecosystem string, since time.Time) ([]string, error) {
	f, err := d.source.open(ctx, ecosystem+"/modified_id.csv")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var ids []string
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		at, id, ok := strings.Cut(strings.TrimSpace(lines.Text()), ",")
		modified, err := time.Parse(time.RFC3339, at)
		if !ok || err != nil || !advisoryID.MatchString(id) {
			if len(ids) == 0 {
				return nil, fmt.Errorf("%s/modified_id.csv has an unexpected format", ecosystem)
			}
			continue
		}
		if modified.Before(since) {
			return ids, nil
		}
		if ids = append(ids, id); len(ids) > maxChanges {
			return ids, nil
		}
	}
	return ids, lines.Err()
}

// syncChanges fetches the changed records one by one.
func (d *DB) syncChanges(ctx context.Context, ecosystem string, ids []string) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	records := make([]*record, len(ids))
	slots := make(chan struct{}, fetchAtOnce)
	var wg sync.WaitGroup
	for i, id := range ids {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			if ctx.Err() != nil {
				return
			}
			rec, err := d.fetch(ctx, ecosystem, id)
			if err != nil {
				cancel(err)
				return
			}
			records[i] = rec
		}()
	}
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return err
	}
	return d.write(ctx, ecosystem, false, 0, func(add func(*record) error) error {
		for _, rec := range records {
			if err := add(rec); err != nil {
				return err
			}
		}
		return nil
	})
}

func (d *DB) fetch(ctx context.Context, ecosystem, id string) (*record, error) {
	f, err := d.source.open(ctx, ecosystem+"/"+id+".json")
	if errors.Is(err, errNotFound) { // removed since: as good as withdrawn
		gone := time.Unix(1, 0)
		return &record{ID: id, Modified: gone, Withdrawn: &gone}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rec, err := parseRecord(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", id, err)
	}
	if rec.ID != id {
		return nil, fmt.Errorf("%s holds the record %s", id, rec.ID)
	}
	return rec, nil
}

// syncArchive replaces the ecosystem with the content of its archive.
func (d *DB) syncArchive(ctx context.Context, ecosystem string, st state) error {
	tmp, err := os.CreateTemp("", "vulndb-*.zip")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	in, err := d.source.open(ctx, ecosystem+"/all.zip")
	if err != nil {
		return err
	}
	size, err := io.Copy(tmp, io.LimitReader(in, maxArchiveBytes+1))
	in.Close()
	if err != nil {
		return fmt.Errorf("download %s/all.zip: %w", ecosystem, err)
	}
	if size > maxArchiveBytes {
		return fmt.Errorf("%s/all.zip is larger than %d GiB", ecosystem, maxArchiveBytes>>30)
	}
	archive, err := zip.NewReader(tmp, size)
	if err != nil {
		return fmt.Errorf("%s/all.zip: %w", ecosystem, err)
	}
	return d.write(ctx, ecosystem, true, st.advisories, func(add func(*record) error) error {
		read, skipped := 0, 0
		for _, entry := range archive.File {
			if !strings.HasSuffix(entry.Name, ".json") {
				continue
			}
			f, err := entry.Open()
			if err != nil {
				return err
			}
			rec, err := parseRecord(f)
			f.Close()
			if errors.Is(err, zip.ErrChecksum) {
				return fmt.Errorf("%s/all.zip is damaged: %w", ecosystem, err)
			}
			if read++; err != nil {
				// One odd record must not stop the others
				if skipped++; skipped == 1 {
					slog.WarnContext(ctx, "vulnerability record skipped", "component", "vulndb", "file", clip(entry.Name, 200), "error", err)
				}
				continue
			}
			if err := add(rec); err != nil {
				return err
			}
		}
		if skipped > 10+read/100 {
			return fmt.Errorf("%d of %d records in %s/all.zip cannot be read", skipped, read, ecosystem)
		}
		return nil
	})
}

type affectedRow struct {
	packageKey
	id   string
	data string
}

// write stores the records that fill adds, in one transaction. A full write
// also removes what the ecosystem no longer has; had is its size before.
func (d *DB) write(ctx context.Context, ecosystem string, full bool, had int, fill func(add func(*record) error) error) error {
	started := d.now()
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
		CREATE TEMP TABLE new_advisories (advisory_id text, modified timestamptz, published timestamptz, aliases text[],
			summary text, severity text, cvss_vector text, cvss_v3_vector text) ON COMMIT DROP;
		CREATE TEMP TABLE new_affected (ecosystem text, package text, advisory_id text, affected jsonb) ON COMMIT DROP`); err != nil {
		return err
	}

	seen := map[string]bool{}
	var newest time.Time
	var records []*record
	var rows []affectedRow
	flush := func() error {
		if err := copyRows(ctx, tx, pq.CopyIn("new_advisories", "advisory_id", "modified", "published", "aliases", "summary", "severity", "cvss_vector", "cvss_v3_vector"),
			len(records), func(i int) []any {
				r := records[i]
				return []any{r.ID, r.Modified, r.Published, pq.Array(nonNil(r.Aliases)), clip(r.Summary, 500), r.severity(),
					clip(r.cvss(""), 300), clip(r.cvss("CVSS:3."), 300)}
			}); err != nil {
			return err
		}
		err := copyRows(ctx, tx, pq.CopyIn("new_affected", "ecosystem", "package", "advisory_id", "affected"),
			len(rows), func(i int) []any { return []any{rows[i].ecosystem, rows[i].name, rows[i].id, rows[i].data} })
		records, rows = records[:0], rows[:0]
		return err
	}
	err = fill(func(r *record) error {
		if r.Modified.After(newest) {
			newest = r.Modified
		}
		if seen[r.ID] {
			return nil
		}
		seen[r.ID] = true
		records = append(records, r)
		for key, list := range r.packages() {
			data, err := json.Marshal(list)
			if err != nil {
				return err
			}
			if bytes.Contains(data, []byte(`\u0000`)) { // Postgres stores no NUL characters
				continue
			}
			rows = append(rows, affectedRow{key, r.ID, string(data)})
		}
		if len(records) >= batchSize {
			return flush()
		}
		return nil
	})
	if err == nil {
		err = flush()
	}
	if err != nil {
		return err
	}

	// Without a version of its own the row is not needed: advisories left with
	// no affected package (withdrawn, or about other ecosystems) are not kept.
	stale := `f.ecosystem = $1`
	if !full {
		stale = `f.advisory_id IN (SELECT advisory_id FROM new_advisories) AND $1 <> ''`
	}
	for _, step := range []struct {
		query string
		args  []any
	}{
		{query: `ANALYZE new_advisories`},
		{query: `ANALYZE new_affected`},
		{query: `INSERT INTO vulndb_advisories AS a (advisory_id, modified, published, aliases, summary, severity, cvss_vector, cvss_v3_vector)
			SELECT n.* FROM new_advisories n WHERE EXISTS (SELECT 1 FROM new_affected f WHERE f.advisory_id = n.advisory_id)
			ON CONFLICT (advisory_id) DO UPDATE SET modified = EXCLUDED.modified, published = EXCLUDED.published, aliases = EXCLUDED.aliases,
				summary = EXCLUDED.summary, severity = EXCLUDED.severity, cvss_vector = EXCLUDED.cvss_vector,
				cvss_v3_vector = EXCLUDED.cvss_v3_vector
			WHERE (a.modified, a.cvss_v3_vector) IS DISTINCT FROM (EXCLUDED.modified, EXCLUDED.cvss_v3_vector)`},
		{query: `DELETE FROM vulndb_affected f WHERE ` + stale + ` AND NOT EXISTS (
				SELECT 1 FROM new_affected n WHERE n.ecosystem = f.ecosystem AND n.package = f.package AND n.advisory_id = f.advisory_id)`,
			args: []any{ecosystem}},
		{query: `INSERT INTO vulndb_affected AS f (ecosystem, package, advisory_id, affected) SELECT * FROM new_affected
			ON CONFLICT (ecosystem, package, advisory_id) DO UPDATE SET affected = EXCLUDED.affected
			WHERE f.affected IS DISTINCT FROM EXCLUDED.affected`},
		{query: `DELETE FROM vulndb_advisories a WHERE NOT EXISTS (SELECT 1 FROM vulndb_affected f WHERE f.advisory_id = a.advisory_id)`},
	} {
		if _, err := tx.ExecContext(ctx, step.query, step.args...); err != nil {
			return err
		}
	}
	var have int
	if err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT advisory_id) FROM vulndb_affected WHERE ecosystem = $1`, ecosystem).Scan(&have); err != nil {
		return err
	}
	if full && (have == 0 || have < had/2) {
		return fmt.Errorf("refused %s/all.zip: it has %d advisories, the current database %d", ecosystem, have, had)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO vulndb_sources AS s (ecosystem, modified_until, advisories, last_attempt_at, last_success_at, last_full_at)
		VALUES ($1, $2, $3, $4, $4, CASE WHEN $5 THEN $4::timestamptz END)
		ON CONFLICT (ecosystem) DO UPDATE SET modified_until = GREATEST(s.modified_until, EXCLUDED.modified_until),
			advisories = EXCLUDED.advisories, last_attempt_at = EXCLUDED.last_attempt_at, last_success_at = EXCLUDED.last_success_at,
			last_full_at = COALESCE(EXCLUDED.last_full_at, s.last_full_at), last_error = NULL`,
		ecosystem, sql.NullTime{Time: newest, Valid: !newest.IsZero()}, have, started, full); err != nil {
		return err
	}
	return tx.Commit()
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func copyRows(ctx context.Context, tx *sql.Tx, query string, n int, row func(i int) []any) error {
	if n == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for i := 0; i < n; i++ {
		if _, err := stmt.ExecContext(ctx, row(i)...); err != nil {
			return err
		}
	}
	_, err = stmt.ExecContext(ctx)
	return err
}
