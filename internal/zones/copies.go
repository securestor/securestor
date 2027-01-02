package zones

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"golang.org/x/sync/errgroup"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/storage"
)

// A zone can copy its files to other zones, its targets. blob_copies has a row
// for each copy that exists or has to be made.
//
//   - The rows are written in the transaction that writes the row of the file
//     (planCopies), so a server that stops loses no copy.
//   - A copy has the generation of the file it was made from. It counts only
//     while that is the generation in blob_locations; otherwise it is the copy
//     of an older version, which stays until the new one is there.
//   - Before a copy is written, its key is in blob_pending, and only then the
//     settings are read. So whoever turns copying off and looks at both tables
//     afterwards sees every copy there is or will be.
//   - There are no copies of copies.

const (
	copyWorkers = 4 // for each target, on each server
	copyLease   = time.Minute
	copyPause   = 5 * time.Minute // the longest time a target that failed is left alone
	copyRetry   = time.Hour       // the longest time between two attempts for one file
)

// copyAllowed is SQL: copies of a file may be made now in the zone z. Its
// arguments are SQL for the file and its zone.
func copyAllowed(tenant, repo, id, zone string) string {
	return `((z.all_tenants OR EXISTS (SELECT 1 FROM storage_zone_tenants a WHERE a.zone_id = z.zone_id AND a.tenant_id = ` + tenant + `))
		AND COALESCE((SELECT g.enable_replication_default FROM tenant_replication_config g WHERE g.tenant_id = ` + tenant + `), true)
		AND ` + id + ` NOT LIKE 'registry-uploads/%'
		AND COALESCE((SELECT cr.copy_policy <> 'never' AND COALESCE(cr.zone_id, '` + DefaultID.String() + `') = ` + zone + ` FROM repositories cr
			WHERE cr.tenant_id = ` + tenant + ` AND cr.repository_id = ` + repo + `), true))`
}

// copyTargets is SQL for the targets of the zone s: z. A confined zone copies
// only to confined ones, whatever the table says.
const copyTargets = ` storage_zone_targets t JOIN storage_zones s ON s.zone_id = t.zone_id
	JOIN storage_zones z ON z.zone_id = t.target_id AND (z.confined OR NOT s.confined) `

type copyRow struct {
	zone       uuid.UUID
	key        string
	generation uuid.NullUUID
	stored     bool
}

// setLocation writes the row of a file and plans its copies. was is the row
// before. It returns the old bytes if they are to be removed.
func (m *Manager) setLocation(ctx context.Context, tx *sql.Tx, f file, was *location, is location, behind bool) (*pending, error) {
	if err := upsert(ctx, tx, f, is); err != nil {
		return nil, err
	}
	kept, err := m.planCopies(ctx, tx, f, was, &is, behind)
	if err != nil || was == nil || kept || was.zone == is.zone && was.key == is.key {
		return nil, err
	}
	old := &pending{id: uuid.New(), f: f, zone: was.zone, key: was.key}
	return old, m.displace(ctx, tx, old)
}

// planCopies makes the rows of a file's copies fit its location is, which was
// was before; nil: there is no file. The caller holds the lock of the file.
// kept: the bytes at the old location are a copy now.
func (m *Manager) planCopies(ctx context.Context, tx *sql.Tx, f file, was, is *location, behind bool) (kept bool, err error) {
	have, err := copiesOf(ctx, tx, f)
	if err != nil {
		return false, err
	}
	target := map[uuid.UUID]bool{} // true: new copies may be made
	if is != nil {
		rows, err := tx.QueryContext(ctx, `SELECT z.zone_id, `+copyAllowed("$1", "$2", "$3", "$4")+` FROM `+copyTargets+` WHERE s.zone_id = $4`,
			f.tenant, f.repo, f.ArtifactID, is.zone)
		if err != nil {
			return false, fmt.Errorf("look up the targets of the storage zone: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var on bool
			if err := rows.Scan(&id, &on); err != nil {
				return false, err
			}
			target[id] = on
		}
		if err := rows.Err(); err != nil {
			return false, err
		}
		rows.Close()
	}
	if len(have) == 0 && len(target) == 0 {
		return false, nil
	}
	same := was != nil && is != nil && was.sha256 == is.sha256 && was.size == is.size
	where := ` WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4`
	drop := func(c copyRow) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM blob_copies`+where, f.tenant, f.repo, f.ArtifactID, c.zone); err != nil {
			return err
		}
		if c.key == "" || is != nil && is.zone == c.zone && is.key == c.key {
			return nil
		}
		return m.displace(ctx, tx, &pending{id: uuid.New(), f: f, zone: c.zone, key: c.key, copy: true})
	}
	if same && was.zone != is.zone && target[was.zone] {
		// Moved to a zone that copies to the former one
		for i, c := range have {
			if c.zone == was.zone {
				if err := drop(c); err != nil {
					return false, err
				}
				have = append(have[:i:i], have[i+1:]...)
				break
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO blob_copies (tenant_id, repository_id, storage_id, zone_id, object_key, generation, size, stored_at, state)
			VALUES ($1, $2, $3, $4, $5, $6, $7, now(), 'stored')`, f.tenant, f.repo, f.ArtifactID, was.zone, was.key, is.generation, is.size); err != nil {
			return false, err
		}
		kept = true
		delete(target, was.zone)
	}
	for _, c := range have {
		on, listed := target[c.zone]
		switch {
		case !listed || c.zone == is.zone:
			err = drop(c)
		case same && c.stored && c.generation.Valid && c.generation.UUID == was.generation:
			if was.generation != is.generation {
				_, err = tx.ExecContext(ctx, `UPDATE blob_copies SET generation = $5`+where, f.tenant, f.repo, f.ArtifactID, c.zone, is.generation)
			}
		case !on:
			err = drop(c)
		case c.stored:
			_, err = tx.ExecContext(ctx, `UPDATE blob_copies SET state = 'waiting', behind = $5, waiting_since = now(), attempts = 0, next_attempt_at = now(), lease_until = NULL, last_error = ''`+where,
				f.tenant, f.repo, f.ArtifactID, c.zone, behind)
		case was == nil || was.generation != is.generation:
			// It waited already, for an older version
			_, err = tx.ExecContext(ctx, `UPDATE blob_copies SET behind = behind AND $5, attempts = 0, next_attempt_at = now()`+where,
				f.tenant, f.repo, f.ArtifactID, c.zone, behind)
		}
		if err != nil {
			return false, err
		}
		delete(target, c.zone)
	}
	for id, on := range target {
		if !on || id == is.zone {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO blob_copies (tenant_id, repository_id, storage_id, zone_id, behind) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT DO NOTHING`, f.tenant, f.repo, f.ArtifactID, id, behind); err != nil {
			return false, err
		}
	}
	return kept, nil
}

func copiesOf(ctx context.Context, q execer, f file) ([]copyRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT zone_id, object_key, generation, state = 'stored' FROM blob_copies
		WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 ORDER BY zone_id`, f.tenant, f.repo, f.ArtifactID)
	if err != nil {
		return nil, fmt.Errorf("look up the copies of a file: %w", err)
	}
	defer rows.Close()
	var out []copyRow
	for rows.Next() {
		var c copyRow
		if err := rows.Scan(&c.zone, &c.key, &c.generation, &c.stored); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// settle makes the rows of a file's copies fit the settings of now.
func (m *Manager) settle(ctx context.Context, f file) error {
	return m.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockFile(ctx, tx, f); err != nil {
			return err
		}
		cur, err := locate(ctx, tx, f)
		if err != nil {
			return err
		}
		_, err = m.planCopies(ctx, tx, f, cur, cur, true)
		return err
	})
}

// pauses remembers what failed, so that not every file waits for it again.
type pauses struct {
	mu sync.Mutex
	of map[uuid.UUID]pause
}

type pause struct {
	until time.Time
	n     int
}

// failed leaves id alone for a while: first, doubled each time up to limit.
func (p *pauses) failed(id uuid.UUID, first, limit time.Duration) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	cur := p.of[id]
	if d := time.Until(cur.until); d > 0 {
		return d // several files failed at once
	}
	d := min(limit, first<<min(cur.n, 10))
	if p.of == nil {
		p.of = map[uuid.UUID]pause{}
	}
	p.of[id] = pause{time.Now().Add(d), cur.n + 1}
	return d
}

func (p *pauses) works(id uuid.UUID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.of, id)
}

func (p *pauses) paused(id uuid.UUID) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Now().Before(p.of[id].until)
}

func (p *pauses) list() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []string{}
	for id, v := range p.of {
		if time.Now().Before(v.until) {
			out = append(out, id.String())
		}
	}
	return out
}

// unreachable: the zone failed, not one file in it.
func unreachable(err error) bool {
	return errors.Is(err, storage.ErrUnavailable) || storage.StoreUnavailable(err)
}

// RunCopies makes the copies that are due. Each target has workers of its own,
// so that one that hangs does not hold up the others.
func (m *Manager) RunCopies(ctx context.Context) error {
	ctx = database.WithSystemScope(ctx)
	targets, err := m.ids(ctx, `SELECT zone_id FROM storage_zones z WHERE EXISTS (SELECT 1 FROM blob_copies c
		WHERE c.zone_id = z.zone_id AND c.state = 'waiting' AND c.next_attempt_at <= now())`)
	if err != nil {
		return err
	}
	var g errgroup.Group
	for _, id := range targets {
		if m.targetsDown.paused(id) {
			continue
		}
		if _, busy := m.copying.LoadOrStore(id, true); busy {
			continue
		}
		g.Go(func() error {
			defer m.copying.Delete(id)
			var w errgroup.Group
			for range copyWorkers {
				w.Go(func() error {
					for ctx.Err() == nil && !m.targetsDown.paused(id) {
						if more, err := m.copyNext(ctx, id); err != nil || !more {
							return err
						}
					}
					return nil
				})
			}
			return w.Wait()
		})
	}
	return g.Wait()
}

func (m *Manager) ids(ctx context.Context, query string, args ...any) ([]uuid.UUID, error) {
	rows, err := m.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// copyNext makes the next copy in a target, and reports whether there was one.
func (m *Manager) copyNext(ctx context.Context, target uuid.UUID) (bool, error) {
	var f file
	var attempts int
	// MATERIALIZED: a subquery in FROM may be run again for each row, and takes another copy each time
	err := m.DB.QueryRowContext(ctx, `
		WITH d AS MATERIALIZED (SELECT tenant_id, repository_id, storage_id FROM blob_copies c
			WHERE zone_id = $1 AND state = 'waiting' AND next_attempt_at <= now() AND (lease_until IS NULL OR lease_until < now())
			  AND (cardinality($3::uuid[]) = 0 OR NOT EXISTS (SELECT 1 FROM blob_locations l WHERE l.tenant_id = c.tenant_id AND l.repository_id = c.repository_id
				AND l.storage_id = c.storage_id AND l.zone_id = ANY ($3::uuid[])))
			ORDER BY behind, next_attempt_at LIMIT 1 FOR UPDATE SKIP LOCKED)
		UPDATE blob_copies u SET attempts = attempts + 1, lease_until = now() + $2 * interval '1 second' FROM d
		WHERE u.zone_id = $1 AND u.tenant_id = d.tenant_id AND u.repository_id = d.repository_id AND u.storage_id = d.storage_id
		RETURNING u.tenant_id, u.repository_id, u.storage_id, u.attempts`, target, copyLease.Seconds(), pq.Array(m.zonesDown.list())).
		Scan(&f.tenant, &f.repo, &f.ArtifactID, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look for copies to make: %w", err)
	}
	f.TenantID, f.RepositoryID = f.tenant.String(), f.repo.String()

	const which = ` WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND state = 'waiting'`
	wctx, cancel := context.WithTimeout(ctx, fileTimeout)
	go func() { // keep the lease
		t := time.NewTicker(copyLease / 4)
		defer t.Stop()
		for {
			select {
			case <-wctx.Done():
				return
			case <-t.C:
				if _, err := m.DB.ExecContext(wctx, `UPDATE blob_copies SET lease_until = now() + $5 * interval '1 second'`+which,
					f.tenant, f.repo, f.ArtifactID, target, copyLease.Seconds()); err != nil && wctx.Err() == nil {
					slog.WarnContext(wctx, "a running copy could not be recorded", "component", "storage", "error", err)
				}
			}
		}
	}()
	err = m.copyFile(wctx, f, target)
	cancel()
	if err == nil {
		m.targetsDown.works(target)
		return true, nil
	}
	var wait time.Duration
	var src *sourceFailed
	switch {
	case ctx.Err() != nil || errors.Is(err, errChanged):
		// At once, here or on another server
	case errors.As(err, &src):
		wait = min(copyRetry, 30*time.Second<<min(attempts-1, 10))
		if unreachable(err) {
			m.zonesDown.failed(src.zone, readPause, readPause)
		}
		slog.WarnContext(ctx, "a file could not be copied, will try again", "component", "storage", "zone_id", target, "storage_id", f.ArtifactID, "error", err)
	case unreachable(err):
		wait = m.targetsDown.failed(target, 10*time.Second, copyPause)
		slog.WarnContext(ctx, "the target of a storage zone cannot be used, will try again", "component", "storage", "zone_id", target, "after", wait, "error", err)
	default:
		wait = min(copyRetry, 30*time.Second<<min(attempts-1, 10))
		slog.WarnContext(ctx, "a copy failed, will try again", "component", "storage", "zone_id", target, "storage_id", f.ArtifactID, "error", err)
	}
	sctx, scancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer scancel()
	said := ""
	if wait > 0 {
		said = explain(err)
		if src != nil {
			if said = "The file is damaged or missing in its own zone."; unreachable(err) || storage.StoreAnswered(err) {
				said = "The file cannot be read in its own zone: " + explain(src.err)
			}
		}
	}
	_, serr := m.DB.ExecContext(sctx, `UPDATE blob_copies SET lease_until = NULL, last_error = left($5, 500), next_attempt_at = now() + $6 * interval '1 second'`+which,
		f.tenant, f.repo, f.ArtifactID, target, said, wait.Seconds())
	return true, serr
}

// sourceFailed: the file itself cannot be read.
type sourceFailed struct {
	zone uuid.UUID
	err  error
}

func (s *sourceFailed) Error() string { return "read the file: " + s.err.Error() }
func (s *sourceFailed) Unwrap() error { return s.err }

// mayCopy reads the settings: may a file of the zone from be copied to target?
func (m *Manager) mayCopy(ctx context.Context, f file, from, target uuid.UUID) (ok bool, err error) {
	err = m.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM `+copyTargets+` WHERE s.zone_id = $4 AND z.zone_id = $5 AND `+copyAllowed("$1", "$2", "$3", "$4")+`)`,
		f.tenant, f.repo, f.ArtifactID, from, target).Scan(&ok)
	return ok, err
}

// copyFile makes or renews one copy, or removes its row if it is not wanted.
func (m *Manager) copyFile(ctx context.Context, f file, target uuid.UUID) error {
	l, err := locate(ctx, m.DB, f)
	if err != nil {
		return err
	}
	if l == nil {
		return m.settle(ctx, f)
	}
	if ok, err := m.mayCopy(ctx, f, l.zone, target); err != nil {
		return err
	} else if !ok {
		return m.settle(ctx, f)
	}
	var revision int64
	if err := m.DB.QueryRowContext(ctx, `SELECT revision FROM storage_zones WHERE zone_id = $1`, target).Scan(&revision); err != nil {
		return err
	}
	to, err := m.zone(ctx, target, revision)
	if err != nil {
		return err
	}
	from, err := m.zone(ctx, l.zone, l.revision)
	if err != nil {
		return &sourceFailed{l.zone, err}
	}
	if ok, err := m.confirmCopy(ctx, f, l, to); err != nil || ok {
		return err
	}
	n := &pending{id: uuid.New(), f: f, zone: target, copy: true}
	if to.own == nil {
		r := randomHex(16)
		n.key = "files/" + r[:2] + "/" + r
	} else if to.kind == KindFolder {
		n.key = "f" + randomHex(16)
	} else {
		n.key = f.ArtifactID + "~z" + randomHex(8) // the usual key is for a file whose zone this is
	}
	if err := m.inTx(ctx, func(tx *sql.Tx) error { return insertPending(ctx, tx, n, "writing", m.writeLease()) }); err != nil {
		return err
	}
	// Only now the settings count, see above
	if ok, err := m.mayCopy(ctx, f, l.zone, target); err != nil || !ok {
		m.abandon(ctx, n)
		if err != nil {
			return err
		}
		return m.settle(ctx, f)
	}
	stop := m.keep(ctx, n)
	defer stop()
	if err := m.writeCopy(ctx, f, l, from, to, n); err != nil {
		stop()
		m.abandon(ctx, n)
		return err
	}
	return nil
}

func (m *Manager) writeCopy(ctx context.Context, f file, l *location, from, to *place, n *pending) error {
	obj, err := from.read(ctx, f, l)
	if err != nil {
		return m.orChanged(ctx, f, l, &sourceFailed{l.zone, err})
	}
	defer obj.Close()
	src := &sourceReader{r: obj}
	res, err := to.write(ctx, f, n.key, src)
	if src.err != nil {
		return m.orChanged(ctx, f, l, &sourceFailed{l.zone, src.err})
	}
	if err != nil {
		return err
	}
	if res.Size != l.size || res.SHA256 != l.sha256 {
		return m.orChanged(ctx, f, l, &sourceFailed{l.zone, errors.New("the file differs from what was uploaded")})
	}
	if err := to.check(ctx, f, n.key, l); err != nil {
		return fmt.Errorf("read the copy: %w", err)
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	return m.inTx(cctx, func(tx *sql.Tx) error {
		if err := lockFile(cctx, tx, f); err != nil {
			return err
		}
		done, err := tx.ExecContext(cctx, `DELETE FROM blob_pending WHERE pending_id = $1 AND state = 'writing'`, n.id)
		if err != nil {
			return err
		}
		if c, err := done.RowsAffected(); err != nil {
			return err
		} else if c == 0 {
			return errChanged // deleted, or this server was too slow
		}
		cur, err := locate(cctx, tx, f)
		if err != nil {
			return err
		}
		if cur == nil || cur.zone != l.zone || cur.sha256 != l.sha256 || cur.size != l.size {
			return errChanged
		}
		var old string
		err = tx.QueryRowContext(cctx, `SELECT object_key FROM blob_copies WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND state = 'waiting'`,
			f.tenant, f.repo, f.ArtifactID, n.zone).Scan(&old)
		if errors.Is(err, sql.ErrNoRows) {
			return errChanged // not wanted any more, or made by another server
		}
		if err != nil {
			return err
		}
		if old != "" {
			if err := m.displace(cctx, tx, &pending{id: uuid.New(), f: f, zone: n.zone, key: old, copy: true}); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(cctx, `UPDATE blob_copies SET state = 'stored', object_key = $5, generation = $6, size = $7, stored_at = now(), lease_until = NULL, last_error = ''
			WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4`, f.tenant, f.repo, f.ArtifactID, n.zone, n.key, cur.generation, cur.size)
		return err
	})
}

// orChanged returns errChanged instead of err if the file is not l any more.
func (m *Manager) orChanged(ctx context.Context, f file, l *location, err error) error {
	if now, lerr := locate(ctx, m.DB, f); lerr == nil && (now == nil || now.generation != l.generation) {
		return errChanged
	}
	return err
}

// check reads stored bytes back and compares them with the file l.
func (p *place) check(ctx context.Context, f file, key string, l *location) error {
	back, err := p.read(ctx, f, &location{key: key, size: l.size, sha256: l.sha256, storedAt: l.storedAt})
	if err != nil {
		return err
	}
	defer back.Close()
	if back.Size() != l.size || back.Checksum() != l.sha256 {
		return errors.New("the stored bytes are of another file")
	}
	_, err = io.Copy(io.Discard, back)
	return err
}

const syncBatch = 2000

// SyncCopies compares the files of the zones with the copies that should be
// there: after the settings have changed, and a few times a day.
func (m *Manager) SyncCopies(ctx context.Context) error {
	ctx = database.WithSystemScope(ctx)
	zones, err := m.ids(ctx, `SELECT zone_id FROM storage_zones z WHERE (copies_checked_at IS NULL OR copies_checked_at < now() - interval '6 hours')
		AND (EXISTS (SELECT 1 FROM storage_zone_targets t WHERE t.zone_id = z.zone_id OR t.target_id = z.zone_id) OR EXISTS (SELECT 1 FROM blob_copies))`)
	if err != nil {
		return err
	}
	if len(zones) == 0 {
		return nil
	}
	if hosts, err := m.serversWithoutCopies(ctx); err != nil || len(hosts) > 0 {
		return err
	}
	for _, zone := range zones {
		// What changes from here on counts for the next time
		if _, err := m.DB.ExecContext(ctx, `UPDATE storage_zones SET copies_checked_at = now() WHERE zone_id = $1`, zone); err != nil {
			return err
		}
		if err := m.syncZone(ctx, zone); err != nil {
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			_, rerr := m.DB.ExecContext(rctx, `UPDATE storage_zones SET copies_checked_at = NULL WHERE zone_id = $1`, zone)
			return errors.Join(err, rerr)
		}
	}
	return nil
}

func (m *Manager) syncZone(ctx context.Context, zone uuid.UUID) error {
	// Files without a row for a target. One target at a time, so that this
	// cannot block uploads that write rows for several targets
	targets, err := m.ids(ctx, `SELECT z.zone_id FROM `+copyTargets+` WHERE s.zone_id = $1`, zone)
	if err != nil {
		return err
	}
	for _, target := range targets {
		for {
			res, err := m.DB.ExecContext(ctx, `
				INSERT INTO blob_copies (tenant_id, repository_id, storage_id, zone_id, behind)
				SELECT l.tenant_id, l.repository_id, l.storage_id, z.zone_id, true FROM blob_locations l JOIN storage_zones z ON z.zone_id = $2
				WHERE l.zone_id = $1 AND `+copyAllowed("l.tenant_id", "l.repository_id", "l.storage_id", "l.zone_id")+`
				  AND NOT EXISTS (SELECT 1 FROM blob_copies c WHERE c.tenant_id = l.tenant_id AND c.repository_id = l.repository_id AND c.storage_id = l.storage_id AND c.zone_id = $2)
				LIMIT $3 ON CONFLICT DO NOTHING`, zone, target, syncBatch)
			if err != nil {
				return fmt.Errorf("plan copies: %w", err)
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n == 0 {
				break
			}
		}
	}
	// Copies in this zone that have no reason any more, or are of an older version
	var after file
	after.TenantID, after.RepositoryID = uuid.Nil.String(), uuid.Nil.String()
	for {
		files, err := m.files(ctx, `SELECT c.tenant_id, c.repository_id, c.storage_id FROM blob_copies c
			LEFT JOIN blob_locations l ON l.tenant_id = c.tenant_id AND l.repository_id = c.repository_id AND l.storage_id = c.storage_id
			WHERE c.zone_id = $1 AND (c.tenant_id, c.repository_id, c.storage_id) > ($2, $3, $4)
			  AND (l.zone_id IS NULL OR NOT EXISTS (SELECT 1 FROM `+copyTargets+` WHERE s.zone_id = l.zone_id AND z.zone_id = c.zone_id)
			    OR c.state = 'stored' AND c.generation IS DISTINCT FROM l.generation)
			ORDER BY c.tenant_id, c.repository_id, c.storage_id LIMIT $5`, zone, after.tenant, after.repo, after.ArtifactID, syncBatch)
		if err != nil {
			return fmt.Errorf("look for copies that are not needed: %w", err)
		}
		if len(files) == 0 {
			return nil
		}
		after = files[len(files)-1]
		g, gctx := errgroup.WithContext(ctx)
		g.SetLimit(deleteWorkers)
		for _, f := range files {
			g.Go(func() error { return m.settle(gctx, f) })
		}
		if err := g.Wait(); err != nil {
			return err
		}
	}
}

// files runs a query that returns the IDs of files.
func (m *Manager) files(ctx context.Context, query string, args ...any) ([]file, error) {
	rows, err := m.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []file
	for rows.Next() {
		var f file
		if err := rows.Scan(&f.tenant, &f.repo, &f.ArtifactID); err != nil {
			return nil, err
		}
		f.TenantID, f.RepositoryID = f.tenant.String(), f.repo.String()
		out = append(out, f)
	}
	return out, rows.Err()
}

// serversWithoutCopies lists the running servers of an older version. They
// would leave copies of files that they delete.
func (m *Manager) serversWithoutCopies(ctx context.Context) ([]string, error) {
	return m.hosts(ctx, `SELECT n.hostname `+runningServers+` AND NOT COALESCE(s.copies, false) ORDER BY 1`, m.serverGone())
}

// rulesLock makes changes to confined zones and to targets wait for each other.
func rulesLock(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('storage-zone-rules', 0))`)
	return err
}

// confinedTargets refuses a confined zone with a target that is not confined.
func confinedTargets(ctx context.Context, tx *sql.Tx) error {
	var zone, target string
	err := tx.QueryRowContext(ctx, `SELECT s.name, z.name FROM storage_zone_targets t JOIN storage_zones s ON s.zone_id = t.zone_id
		JOIN storage_zones z ON z.zone_id = t.target_id WHERE s.confined AND NOT z.confined ORDER BY 1, 2 LIMIT 1`).Scan(&zone, &target)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return refuse("Files may not leave the zone %q, so it can copy only to zones with the same rule. Files may leave %q.", zone, target)
}

// TargetChange says which targets a zone had and has, by name.
type TargetChange struct {
	Zone   string
	Was    []string
	Is     []string
	Added  bool
	Former []uuid.UUID
}

// SetTargets chooses where a zone copies to. Copies in a former target are
// removed.
func (m *Manager) SetTargets(ctx context.Context, id uuid.UUID, targets []uuid.UUID, by string) (*TargetChange, error) {
	ctx = database.WithSystemScope(ctx)
	if len(targets) > 0 {
		if hosts, err := m.serversWithoutCopies(ctx); err != nil {
			return nil, err
		} else if len(hosts) > 0 {
			return nil, refuse("Every server must run this version first. Not ready: %s. If you have just stopped or updated it, wait two minutes.", strings.Join(hosts, ", "))
		}
	}
	var out TargetChange
	err := m.inTx(ctx, func(tx *sql.Tx) error {
		if err := rulesLock(ctx, tx); err != nil {
			return err
		}
		z, err := loadZone(ctx, tx, id)
		if err != nil {
			return err
		}
		out.Zone = z.Name
		if out.Was, err = targetNames(ctx, tx, id); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM unnest($2::uuid[]) n WHERE n NOT IN (SELECT target_id FROM storage_zone_targets WHERE zone_id = $1)),
				ARRAY (SELECT target_id FROM storage_zone_targets WHERE zone_id = $1 AND target_id <> ALL ($2::uuid[]))`, id, pq.Array(targets)).
			Scan(&out.Added, pq.Array(&out.Former)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM storage_zone_targets WHERE zone_id = $1 AND target_id <> ALL ($2::uuid[])`, id, pq.Array(targets)); err != nil {
			return err
		}
		for _, t := range targets {
			if t == id {
				return refuse("A zone cannot copy to itself.")
			}
			if _, err := loadZone(ctx, tx, t); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO storage_zone_targets (zone_id, target_id, created_by) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, id, t, by); err != nil {
				return err
			}
		}
		if err := confinedTargets(ctx, tx); err != nil {
			return err
		}
		if out.Is, err = targetNames(ctx, tx, id); err != nil {
			return err
		}
		// The former targets, too: copies there are not needed any more
		_, err = tx.ExecContext(ctx, `UPDATE storage_zones SET copies_checked_at = NULL WHERE zone_id = $1 OR zone_id = ANY ($2::uuid[])`, id, pq.Array(out.Former))
		return err
	})
	return &out, err
}

func targetNames(ctx context.Context, tx *sql.Tx, id uuid.UUID) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT z.name FROM storage_zone_targets t JOIN storage_zones z ON z.zone_id = t.target_id WHERE t.zone_id = $1 ORDER BY lower(z.name)`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// CopyProgress is how far the copies of a zone's files in one target are.
type CopyProgress struct {
	ZoneID     uuid.UUID  `json:"zone_id"` // the target
	Name       string     `json:"name"`
	Files      int64      `json:"files"`   // that should have a copy, or have one
	Copied     int64      `json:"copied"`  // of their present version
	Bytes      int64      `json:"bytes"`   // copied
	Waiting    int64      `json:"waiting"` // files
	OldestWait *time.Time `json:"oldest_waiting,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
	Counting   bool       `json:"counting"` // files are still being compared
}

// Progress describes the copies of a zone's files, one entry for each target.
func (m *Manager) Progress(ctx context.Context, zone uuid.UUID) ([]CopyProgress, error) {
	all, err := m.progress(ctx, zone)
	return all[zone], err
}

// progress is by source zone. zone may be uuid.Nil for all.
func (m *Manager) progress(ctx context.Context, zone uuid.UUID) (map[uuid.UUID][]CopyProgress, error) {
	ctx = database.WithSystemScope(ctx)
	rows, err := m.DB.QueryContext(ctx, `
		SELECT s.zone_id, z.zone_id, z.name, s.copies_checked_at IS NULL, COALESCE(n.files, 0), COALESCE(n.copied, 0), COALESCE(n.bytes, 0), n.oldest,
			COALESCE((SELECT c.last_error FROM blob_copies c WHERE c.zone_id = z.zone_id AND c.state = 'waiting' AND c.last_error <> '' ORDER BY c.waiting_since LIMIT 1), '')
		FROM `+copyTargets+`
		LEFT JOIN (SELECT l.zone_id AS source, c.zone_id AS target, count(*) AS files,
				count(*) FILTER (WHERE c.state = 'stored' AND c.generation = l.generation) AS copied,
				COALESCE(sum(c.size) FILTER (WHERE c.state = 'stored' AND c.generation = l.generation), 0) AS bytes,
				min(c.waiting_since) FILTER (WHERE c.state = 'waiting') AS oldest
			FROM blob_copies c JOIN blob_locations l ON l.tenant_id = c.tenant_id AND l.repository_id = c.repository_id AND l.storage_id = c.storage_id
			WHERE $1 = '`+uuid.Nil.String()+`'::uuid OR l.zone_id = $1
			GROUP BY 1, 2) n ON n.source = s.zone_id AND n.target = z.zone_id
		WHERE $1 = '`+uuid.Nil.String()+`'::uuid OR s.zone_id = $1 ORDER BY lower(z.name)`, zone)
	if err != nil {
		return nil, fmt.Errorf("count the copies: %w", err)
	}
	defer rows.Close()
	out := map[uuid.UUID][]CopyProgress{}
	for rows.Next() {
		var source uuid.UUID
		var p CopyProgress
		if err := rows.Scan(&source, &p.ZoneID, &p.Name, &p.Counting, &p.Files, &p.Copied, &p.Bytes, &p.OldestWait, &p.LastError); err != nil {
			return nil, err
		}
		if p.Waiting = p.Files - p.Copied; p.Waiting == 0 {
			p.LastError = ""
		}
		out[source] = append(out[source], p)
	}
	return out, rows.Err()
}
