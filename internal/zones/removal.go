package zones

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"golang.org/x/sync/errgroup"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/storage"
)

const (
	deleteTimeout = 5 * time.Minute
	deleteLease   = 2 * deleteTimeout // no other server deletes the same bytes meanwhile
	deleteWorkers = 8

	copyDeleteTimeout = 20 * time.Second // while somebody waits
)

// errBusy: another server is removing the bytes, or an upload is still running.
var errBusy = errors.New("the stored bytes are in use or are being removed; try again")

// remove deletes the bytes that a row in blob_pending names, unless a file
// uses them. The row goes last, so that nobody reuses the key before.
func (m *Manager) remove(db context.Context, p *pending) error {
	return m.removeWithin(db, p, deleteTimeout)
}

func (m *Manager) removeWithin(db context.Context, p *pending, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(db), limit)
	defer cancel()
	needed := false
	var revision int64
	err := m.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockFile(ctx, tx, p.f); err != nil {
			return err
		}
		// "deleting" is taken over only from a server that has stopped;
		// "writing", too, and that is done by Sweep
		res, err := tx.ExecContext(ctx, `UPDATE blob_pending SET state = 'deleting', due_at = now() + $2 * interval '1 second'
			WHERE pending_id = $1 AND (state = 'removing' OR due_at <= now())`, p.id, deleteLease.Seconds())
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			var left bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM blob_pending WHERE pending_id = $1)`, p.id).Scan(&left); err != nil {
				return err
			}
			if left {
				return errBusy
			}
			needed = true // removed already
			return nil
		}
		// Named by the file, or about to be: whoever writes there now also
		// cleans up when that fails
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM blob_locations WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND object_key = $5)
			    OR EXISTS (SELECT 1 FROM blob_pending WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND object_key = $5
				AND pending_id <> $6)
			    OR EXISTS (SELECT 1 FROM blob_copies WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND object_key = $5),
				(SELECT revision FROM storage_zones WHERE zone_id = $4)`,
			p.f.tenant, p.f.repo, p.f.ArtifactID, p.zone, p.key, p.id).Scan(&needed, &revision); err != nil {
			return err
		}
		if needed {
			_, err = tx.ExecContext(ctx, `DELETE FROM blob_pending WHERE pending_id = $1`, p.id)
		}
		return err
	})
	if err != nil || needed {
		return err
	}
	at, err := m.zone(ctx, p.zone, revision)
	if err == nil {
		err = limited(ctx, limit < deleteTimeout && at.remote(), limit, func() error { return at.remove(ctx, p.f, p.key) })
	}
	if err != nil {
		// With its own time limit: the one above may be what has ended
		rctx, cancel := context.WithTimeout(context.WithoutCancel(db), 30*time.Second)
		defer cancel()
		if _, rerr := m.DB.ExecContext(rctx, `UPDATE blob_pending SET state = 'removing', attempts = attempts + 1, last_error = left($2, 500),
			due_at = now() + least(60 * power(2, least(attempts, 6)), 3600) * interval '1 second' WHERE pending_id = $1`, p.id, err.Error()); rerr != nil {
			slog.WarnContext(rctx, "removal retry not recorded", "component", "storage", "error", rerr) // the lease ends, too
		}
		return fmt.Errorf("delete stored bytes: %w", err)
	}
	_, err = m.DB.ExecContext(ctx, `DELETE FROM blob_pending WHERE pending_id = $1`, p.id)
	return err
}

// Delete implements storage.Router.
func (m *Manager) Delete(ctx context.Context, k storage.BlobKey) (err error) {
	defer func() { storage.NoteOutage(ctx, err) }()
	f, err := parse(k)
	if err != nil {
		return err
	}
	db := database.WithTenantScope(ctx, f.tenant)
	t, err := m.target(db, f)
	if err != nil {
		return err
	}
	if t.asBefore() {
		if err := m.defaultPlace().own.Delete(ctx, k); err != nil {
			return err
		}
		if on, err := m.Active(db); err != nil || !on {
			return err
		}
		// Recorded meanwhile? Then go on
	}
	var all []*pending
	copying := 0
	err = m.inTx(db, func(tx *sql.Tx) error {
		if err := lockFile(db, tx, f); err != nil {
			return err
		}
		cur, err := locate(db, tx, f)
		if err != nil {
			return err
		}
		gone := &pending{id: uuid.New(), f: f, zone: DefaultID, key: f.ArtifactID} // from before zones
		if cur != nil {
			gone.zone, gone.key = cur.zone, cur.key
			if _, err := tx.ExecContext(db, `DELETE FROM blob_locations WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3`, f.tenant, f.repo, f.ArtifactID); err != nil {
				return err
			}
		}
		if _, err := m.planCopies(db, tx, f, cur, nil, false); err != nil {
			return err
		}
		// A copy that is being made cannot be recorded any more, and is removed by
		// the server that makes it
		if err := tx.QueryRowContext(db, `WITH s AS (UPDATE blob_pending SET state = 'removing', attempts = 1
			WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND state = 'writing' AND is_copy RETURNING 1) SELECT count(*) FROM s`,
			f.tenant, f.repo, f.ArtifactID).Scan(&copying); err != nil {
			return err
		}
		// Also older versions that wait for their removal, and copies
		var there bool
		if all, there, err = removals(db, tx, f, gone); err != nil || there {
			return err
		}
		all = append(all, gone)
		return insertPending(db, tx, gone, "removing", 0)
	})
	if err != nil {
		return fmt.Errorf("delete a stored file: %w", err)
	}
	// The file itself, and then its copies
	for _, p := range all {
		if !p.copy {
			err = errors.Join(err, m.remove(db, p))
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, p := range all {
		if p.copy {
			wg.Go(func() {
				// Nobody should wait long for a target that is down: Sweep tries again
				cerr := error(errBusy)
				if !m.targetsDown.paused(p.zone) {
					if cerr = m.removeWithin(db, p, copyDeleteTimeout); unreachable(cerr) {
						m.targetsDown.failed(p.zone, 10*time.Second, copyPause)
					}
				}
				mu.Lock()
				defer mu.Unlock()
				err = errors.Join(err, cerr)
			})
		}
	}
	wg.Wait()
	if copying > 0 {
		err = errors.Join(err, errBusy)
	}
	return err
}

// removals lists what waits for removal, and whether that includes one.
func removals(ctx context.Context, tx *sql.Tx, f file, one *pending) (out []*pending, there bool, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT pending_id, zone_id, object_key, is_copy FROM blob_pending
		WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND state <> 'writing' AND NOT (is_copy AND attempts > 0 AND last_error = '')`, f.tenant, f.repo, f.ArtifactID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		p := &pending{f: f}
		if err := rows.Scan(&p.id, &p.zone, &p.key, &p.copy); err != nil {
			return nil, false, err
		}
		there = there || p.zone == one.zone && p.key == one.key
		out = append(out, p)
	}
	return out, there, rows.Err()
}

func deadlocked(err error) bool {
	var e *pq.Error
	return errors.As(err, &e) && e.Code == "40P01"
}

// DeleteAll implements storage.Router.
func (m *Manager) DeleteAll(ctx context.Context, tenantID, repositoryID uuid.UUID) error {
	db := database.WithTenantScope(ctx, tenantID)
	const which = ` tenant_id = $1 AND ($2 = '00000000-0000-0000-0000-000000000000'::uuid OR repository_id = $2)`
	remove := func(tx *sql.Tx) error {
		// Running uploads cannot finish any more. Their bytes are removed by
		// the server that writes them, or later
		if _, err := tx.ExecContext(db, `UPDATE blob_pending SET state = 'removing', attempts = 1 WHERE state = 'writing' AND`+which, tenantID, repositoryID); err != nil {
			return err
		}
		_, err := tx.ExecContext(db, `
			WITH gone AS (DELETE FROM blob_locations WHERE`+which+` RETURNING tenant_id, repository_id, storage_id, zone_id, object_key),
			copies AS (DELETE FROM blob_copies WHERE`+which+` RETURNING tenant_id, repository_id, storage_id, zone_id, object_key)
			INSERT INTO blob_pending (pending_id, tenant_id, repository_id, storage_id, zone_id, object_key, state, due_at, is_copy)
			SELECT gen_random_uuid(), tenant_id, repository_id, storage_id, zone_id, object_key, 'removing', now(), false FROM gone
			UNION ALL SELECT gen_random_uuid(), tenant_id, repository_id, storage_id, zone_id, object_key, 'removing', now(), true FROM copies WHERE object_key <> ''`, tenantID, repositoryID)
		return err
	}
	// This locks the rows of many files, in no fixed order, while moves and
	// copies may be changing some of them
	err := m.inTx(db, remove)
	for tries := 1; tries < 5 && deadlocked(err); tries++ {
		err = m.inTx(db, remove)
	}
	if err != nil {
		return fmt.Errorf("delete content: %w", err)
	}
	// The installation's own stores lose the whole folder at once
	if err := m.Default.Own().DeleteAll(ctx, tenantID, repositoryID); err != nil {
		return err
	}
	places := []uuid.UUID{DefaultID}
	local, err := m.localZones(db, tenantID, repositoryID)
	if err != nil {
		return err
	}
	for _, p := range local {
		if err := p.own.DeleteAll(ctx, tenantID, repositoryID); err != nil {
			return err
		}
		places = append(places, p.id)
	}
	for _, id := range places {
		if _, err := m.DB.ExecContext(db, `DELETE FROM blob_pending WHERE zone_id = $3 AND state = 'removing' AND due_at <= now() AND`+which, tenantID, repositoryID, id); err != nil {
			return err
		}
	}
	// Copies that would only have been kept for downloads go now, too
	for {
		done, err := m.removeBatch(db, `state = 'removing' AND attempts = 0 AND zone_id <> '`+DefaultID.String()+`' AND`+which, tenantID, repositoryID)
		if err != nil {
			return err
		}
		if done == 0 {
			break
		}
	}
	// What could not be removed before is tried again, except for uploads that
	// were running just now
	if _, err := m.removeBatch(db, `(due_at <= now() OR state = 'removing' AND last_error <> '') AND`+which, tenantID, repositoryID); err != nil {
		return err
	}
	var left int
	if err := m.DB.QueryRowContext(db, `SELECT count(*) FROM blob_pending WHERE`+which, tenantID, repositoryID).Scan(&left); err != nil {
		return err
	}
	if left > 0 {
		return fmt.Errorf("delete content: %d stored files are not removed yet: %w", left, errBusy)
	}
	return nil
}

// localZones opens the disk zone, and the folder zones that have files of the
// tenant or repository.
func (m *Manager) localZones(ctx context.Context, tenantID, repositoryID uuid.UUID) ([]*place, error) {
	rows, err := m.DB.QueryContext(ctx, `SELECT zone_id, revision FROM storage_zones z WHERE kind = 'disk' OR kind = 'folder'
		AND EXISTS (SELECT 1 FROM blob_pending p WHERE p.zone_id = z.zone_id AND p.tenant_id = $1
			AND ($2 = '00000000-0000-0000-0000-000000000000'::uuid OR p.repository_id = $2))`, tenantID, repositoryID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	revisions := map[uuid.UUID]int64{}
	for rows.Next() {
		var id uuid.UUID
		var revision int64
		if err := rows.Scan(&id, &revision); err != nil {
			return nil, err
		}
		revisions[id] = revision
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	var out []*place
	for id, revision := range revisions {
		p, err := m.zone(ctx, id, revision)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// removeBatch removes the bytes of up to 500 rows and returns how many are gone.
func (m *Manager) removeBatch(ctx context.Context, where string, args ...any) (int, error) {
	rows, err := m.DB.QueryContext(ctx, `SELECT pending_id, tenant_id, repository_id, storage_id, zone_id, object_key FROM blob_pending WHERE `+where+` ORDER BY due_at LIMIT 500`, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var batch []*pending
	for rows.Next() {
		p := &pending{}
		var id string
		if err := rows.Scan(&p.id, &p.f.tenant, &p.f.repo, &id, &p.zone, &p.key); err != nil {
			return 0, err
		}
		p.f.BlobKey = storage.BlobKey{TenantID: p.f.tenant.String(), RepositoryID: p.f.repo.String(), ArtifactID: id}
		batch = append(batch, p)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	rows.Close()
	done := make(chan struct{}, len(batch))
	var down sync.Map // zones that do not answer: nobody waits for each of their files
	var g errgroup.Group
	g.SetLimit(deleteWorkers)
	for _, p := range batch {
		g.Go(func() error {
			if _, skip := down.Load(p.zone); skip || ctx.Err() != nil {
				return nil
			}
			if err := m.remove(ctx, p); err == nil {
				done <- struct{}{}
			} else if !errors.Is(err, errBusy) {
				if unreachable(err) {
					down.Store(p.zone, true)
				}
				slog.WarnContext(ctx, "stored bytes not removed yet, will try again", "component", "storage", "zone_id", p.zone, "error", err)
			}
			return nil
		})
	}
	_ = g.Wait()
	return len(done), ctx.Err()
}

// stagedFor is how long an unfinished upload is kept.
const stagedFor = 48 * time.Hour

// Sweep removes bytes that no file names any more: replaced and moved files,
// and what a server left behind that stopped while it wrote.
func (m *Manager) Sweep(ctx context.Context) error {
	ctx = database.WithSystemScope(ctx)
	for {
		n, err := m.removeBatch(ctx, `due_at <= now()`)
		if err != nil {
			return err
		}
		if n == 0 {
			break
		}
	}
	return m.removeStaged(ctx)
}

// removeStaged removes uploads that clients have abandoned.
func (m *Manager) removeStaged(ctx context.Context) error {
	rows, err := m.DB.QueryContext(ctx, `SELECT tenant_id, repository_id, storage_id FROM blob_locations
		WHERE storage_id LIKE 'registry-uploads/%' AND stored_at < now() - $1 * interval '1 second' LIMIT 500`, stagedFor.Seconds())
	if err != nil {
		return err
	}
	defer rows.Close()
	var keys []storage.BlobKey
	for rows.Next() {
		var k storage.BlobKey
		if err := rows.Scan(&k.TenantID, &k.RepositoryID, &k.ArtifactID); err != nil {
			return err
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for _, k := range keys {
		if err := m.Delete(ctx, k); err != nil && !errors.Is(err, errBusy) {
			slog.WarnContext(ctx, "an abandoned upload was not removed", "component", "storage", "error", err)
		}
	}
	return ctx.Err()
}
