package zones

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/storage"
)

// A zone can copy its files to other zones, its targets (zone_copy_targets).
// The table blob_copies has a row for each copy that there is or should be:
//
//   - The row is written in the transaction that stores the file, so a server
//     that stops loses no copy. CheckCopies compares files and copies as well.
//     It finds the files from before the target, and whatever was missed.
//   - Every server makes copies. A failure is tried again for as long as the
//     target exists.
//   - A copy is one of the present file if size and SHA-256 are the same. So a
//     file that only moves to another zone is not copied again.
//   - The bytes follow the rules of all others: blob_pending names them until
//     blob_copies does, and again when they are to be removed.
//
// What is copied follows the zone that the repository has now, the tenant's
// switch and the repository's "never copy". Turning copies off stops new ones;
// those that exist stay, as on storage nodes, until the file changes.

const (
	copyLease    = 2 * time.Minute // after which another server goes on, if this one is gone
	copyWorkers  = 3               // for each target, on each server
	maxCopyPause = 5 * time.Minute // between attempts to reach a target
	maxCopyRetry = time.Hour       // between attempts to copy a file
)

const defaultZone = `'00000000-0000-0000-0000-000000000001'::uuid`

// copyRule joins a repository r with the targets t of its zone. SetCopies and
// Update refuse a confined zone that copies to one that is not; here it is
// checked once more.
const copyRule = ` FROM repositories r
	JOIN zone_copy_targets t ON t.zone_id = COALESCE(r.zone_id, ` + defaultZone + `)
	JOIN storage_zones s ON s.zone_id = t.zone_id
	JOIN storage_zones d ON d.zone_id = t.target_zone_id AND (d.confined OR NOT s.confined) `

// copyingOn: see replicate.State.
const copyingOn = `(r.copy_policy <> 'never' AND COALESCE((SELECT cfg.enable_replication_default
	FROM tenant_replication_config cfg WHERE cfg.tenant_id = r.tenant_id), true))`

const fileOfRepository = ` JOIN blob_locations l ON l.tenant_id = r.tenant_id AND l.repository_id = r.repository_id `

// Copies to a store of the installation itself have names of their own, so that
// they are never taken for files, and the backup can leave them out.
var copyPath = regexp.MustCompile(`^[0-9a-f-]{36}/[0-9a-f-]{36}/copy-[0-9a-f]{32}(/|$)`)

func copyKey(p *place) string {
	r := randomHex(16)
	if p.own == nil {
		return "files/" + r[:2] + "/" + r // like any other: the store learns nothing
	}
	return "copy-" + r
}

// IsCopy reports whether a path in a zone's folder is of a copy. Copies are not
// in the backup: the files are, and the copies are made again.
func IsCopy(rel string) bool { return copyPath.MatchString(rel) }

// waitAfter is how long to wait after the given number of failures in a row.
func waitAfter(failures int, first, most time.Duration) time.Duration {
	return min(most, first<<min(max(failures-1, 0), 12))
}

// SetCopies says where a zone copies its files to. Files that it has already
// are copied, too. Copies in zones that are no targets any more are removed.
func (m *Manager) SetCopies(ctx context.Context, id uuid.UUID, targets []uuid.UUID, by string) error {
	targets = append([]uuid.UUID{}, targets...) // nil would be NULL
	ctx = database.WithSystemScope(ctx)
	if hosts, err := m.hosts(ctx, `SELECT n.hostname `+runningServers+` AND NOT COALESCE(s.copies, false) ORDER BY 1`, m.serverGone()); err != nil {
		return err
	} else if len(hosts) > 0 && len(targets) > 0 {
		return refuse("Every server must run this version first. Not ready: %s. If you have just stopped or updated it, wait two minutes.", strings.Join(hosts, ", "))
	}
	return m.inTx(ctx, func(tx *sql.Tx) error {
		// Their rules stay as they are until this is saved
		if _, err := tx.ExecContext(ctx, `SELECT 1 FROM storage_zones WHERE zone_id = $1 OR zone_id = ANY ($2::uuid[]) ORDER BY zone_id FOR SHARE`, id, pq.Array(targets)); err != nil {
			return err
		}
		from, err := loadZone(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, t := range targets {
			to, err := loadZone(ctx, tx, t)
			if err != nil {
				return err
			}
			if err := mayCopy(&from.Zone, &to.Zone); err != nil {
				return err
			}
		}
		// Both the new and the former ones have to be looked at
		if _, err := tx.ExecContext(ctx, `INSERT INTO zone_copying (zone_id)
			SELECT target_zone_id FROM zone_copy_targets WHERE zone_id = $1 UNION SELECT unnest($2::uuid[])
			ON CONFLICT (zone_id) DO UPDATE SET check_due_at = now(), paused_until = NULL`, id, pq.Array(targets)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM zone_copy_targets WHERE zone_id = $1 AND NOT (target_zone_id = ANY ($2::uuid[]))`, id, pq.Array(targets)); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO zone_copy_targets (zone_id, target_zone_id, created_by)
			SELECT DISTINCT $1::uuid, u, $3::text FROM unnest($2::uuid[]) u ON CONFLICT DO NOTHING`, id, pq.Array(targets), by)
		return err
	})
}

// mayCopy refuses a target.
func mayCopy(from, to *Zone) error {
	switch {
	case from.ID == to.ID:
		return refuse("A zone cannot copy to itself.")
	case to.Kind == KindDefault:
		// Files there have their usual names, which an older version looks for
		return refuse("The zone %q cannot hold copies. Choose another zone.", to.Name)
	case from.Confined && !to.Confined:
		return refuse("Files may not leave the zone %q, and %q is not confined.", from.Name, to.Name)
	}
	return nil
}

// stillMayCopy refuses a change to a zone after which a confined zone would
// copy to one that is not.
func stillMayCopy(ctx context.Context, tx *sql.Tx, id uuid.UUID) error {
	var from, to string
	err := tx.QueryRowContext(ctx, `SELECT s.name, d.name FROM zone_copy_targets t
		JOIN storage_zones s ON s.zone_id = t.zone_id JOIN storage_zones d ON d.zone_id = t.target_zone_id
		WHERE (t.zone_id = $1 OR t.target_zone_id = $1) AND s.confined AND NOT d.confined LIMIT 1`, id).Scan(&from, &to)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return refuse("The zone %q copies its files to %q. Both have to be confined, or the first one not. Stop the copies first.", from, to)
}

// queueCopies writes down the copies that are missing or out of date. where
// selects files l, repositories r and targets t. old: not stored just now.
func queueCopies(ctx context.Context, q execer, old bool, where string, args ...any) error {
	_, err := q.ExecContext(ctx, `
		INSERT INTO blob_copies (tenant_id, repository_id, storage_id, zone_id, backfill)
		SELECT l.tenant_id, l.repository_id, l.storage_id, t.target_zone_id, $1::boolean`+copyRule+fileOfRepository+`
		LEFT JOIN blob_copies b ON b.tenant_id = l.tenant_id AND b.repository_id = l.repository_id AND b.storage_id = l.storage_id AND b.zone_id = t.target_zone_id
		WHERE `+copyingOn+` AND l.zone_id <> t.target_zone_id AND l.storage_id NOT LIKE 'registry-uploads/%'
			AND (b.zone_id IS NULL OR b.state = 'waiting' AND NOT $1::boolean OR b.state = 'stored' AND (b.size <> l.size OR b.sha256 <> l.sha256))
			AND `+where+`
		ON CONFLICT (tenant_id, repository_id, storage_id, zone_id) DO UPDATE SET
			state = 'waiting', backfill = $1::boolean, attempts = 0, next_attempt_at = now(), last_error = '',
			waiting_since = CASE WHEN blob_copies.state = 'waiting' THEN blob_copies.waiting_since ELSE now() END`, append([]any{old}, args...)...)
	if err != nil {
		return fmt.Errorf("record the copies of stored files: %w", err)
	}
	return nil
}

func (m *Manager) queueFile(ctx context.Context, q execer, f file) error {
	return queueCopies(ctx, q, false, `l.tenant_id = $2 AND l.repository_id = $3 AND l.storage_id = $4`, f.tenant, f.repo, f.ArtifactID)
}

// dropCopies gives up the copies b that where selects and has their bytes removed.
func dropCopies(ctx context.Context, q execer, where string, args ...any) error {
	for {
		var n int
		// The bytes are those that the row names when it is deleted
		if err := q.QueryRowContext(ctx, `
			WITH picked AS (SELECT b.tenant_id, b.repository_id, b.storage_id, b.zone_id FROM blob_copies b WHERE `+where+` LIMIT 1000),
			gone AS (DELETE FROM blob_copies c USING picked WHERE c.tenant_id = picked.tenant_id AND c.repository_id = picked.repository_id
				AND c.storage_id = picked.storage_id AND c.zone_id = picked.zone_id
				RETURNING c.tenant_id, c.repository_id, c.storage_id, c.zone_id, c.object_key),
			queued AS (INSERT INTO blob_pending (pending_id, tenant_id, repository_id, storage_id, zone_id, object_key, state, due_at, copy)
				SELECT gen_random_uuid(), tenant_id, repository_id, storage_id, zone_id, object_key, 'removing', now(), true FROM gone WHERE object_key IS NOT NULL)
			SELECT count(*) FROM gone`, args...).Scan(&n); err != nil {
			return fmt.Errorf("give up copies: %w", err)
		}
		if n == 0 {
			return nil
		}
	}
}

// unwanted selects copies b that should not be there: the file is gone or is in
// that zone itself, the zone is no target of it, or it has changed since while
// copying is off.
const unwanted = `NOT EXISTS (SELECT 1` + copyRule + fileOfRepository + `
	WHERE r.tenant_id = b.tenant_id AND r.repository_id = b.repository_id AND l.storage_id = b.storage_id
		AND t.target_zone_id = b.zone_id AND l.zone_id <> b.zone_id
		AND (` + copyingOn + ` OR b.state = 'stored' AND b.size = l.size AND b.sha256 = l.sha256))`

const ofFile = `b.tenant_id = $1 AND b.repository_id = $2 AND b.storage_id = $3`

func wantsCopy(ctx context.Context, q execer, f file, target uuid.UUID) (ok bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1`+copyRule+fileOfRepository+`
		WHERE r.tenant_id = $1 AND r.repository_id = $2 AND l.storage_id = $3 AND t.target_zone_id = $4 AND l.zone_id <> $4 AND `+copyingOn+`)`,
		f.tenant, f.repo, f.ArtifactID, target).Scan(&ok)
	return ok, err
}

// CheckCopies compares the files with their copies, for each target that is
// due: it queues what is missing and has removed what should not be there.
func (m *Manager) CheckCopies(ctx context.Context) error {
	ctx = database.WithSystemScope(ctx)
	rows, err := m.DB.QueryContext(ctx, `SELECT zone_id, check_due_at FROM zone_copying WHERE check_due_at <= now() ORDER BY check_due_at`)
	if err != nil {
		return err
	}
	defer rows.Close()
	due := map[uuid.UUID]time.Time{}
	for rows.Next() {
		var id uuid.UUID
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			return err
		}
		due[id] = at
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for id, at := range due {
		if err := m.checkTarget(ctx, id); err != nil {
			return err
		}
		// Unless it has to be looked at again already
		if _, err := m.DB.ExecContext(ctx, `UPDATE zone_copying SET check_due_at = now() + $3 * interval '1 second' WHERE zone_id = $1 AND check_due_at = $2`,
			id, at, or(m.CheckEvery, 10*time.Minute).Seconds()); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) checkTarget(ctx context.Context, id uuid.UUID) error {
	if err := dropCopies(ctx, m.DB, `b.zone_id = $1 AND `+unwanted, id); err != nil {
		return err
	}
	rows, err := m.DB.QueryContext(ctx, `SELECT r.tenant_id, r.repository_id`+copyRule+`WHERE t.target_zone_id = $1 AND `+copyingOn+` ORDER BY r.created_at`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	var repos [][2]uuid.UUID
	for rows.Next() {
		var r [2]uuid.UUID
		if err := rows.Scan(&r[0], &r[1]); err != nil {
			return err
		}
		repos = append(repos, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for _, r := range repos {
		if err := queueCopies(ctx, m.DB, true, `t.target_zone_id = $2 AND l.tenant_id = $3 AND l.repository_id = $4`, id, r[0], r[1]); err != nil {
			return err
		}
	}
	return nil
}

// checkSoon has files and copies compared now. which selects rows of zone_copying.
func checkSoon(ctx context.Context, q execer, which string, args ...any) error {
	_, err := q.ExecContext(ctx, `UPDATE zone_copying SET check_due_at = now() WHERE `+which, args...)
	return err
}

// AfterRestore has every copy looked at again: the database is older than the
// zones now, so a copy that it names may be another version, or gone.
func AfterRestore(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(database.WithSystemScope(ctx), `UPDATE blob_copies SET state = 'waiting', backfill = true, waiting_since = now(),
		attempts = 0, next_attempt_at = now(), lease_until = NULL`)
	var pe *pq.Error
	if errors.As(err, &pe) && pe.Code == "42P01" {
		return nil // the backup of an older version: no copies
	}
	return err
}

// RunCopies makes the copies that are due and waits for them.
func (m *Manager) RunCopies(ctx context.Context) error {
	wait, err := m.startCopies(ctx)
	if err != nil {
		return err
	}
	wait()
	return ctx.Err()
}

// startCopies starts workers for the targets that have something to do. One
// that is slow or copies a large file does not hold up the others.
func (m *Manager) startCopies(ctx context.Context) (wait func(), err error) {
	ctx = database.WithSystemScope(ctx)
	rows, err := m.DB.QueryContext(ctx, `SELECT z.zone_id FROM zone_copying z WHERE (z.paused_until IS NULL OR z.paused_until <= now())
		AND EXISTS (SELECT 1 FROM blob_copies b WHERE b.zone_id = z.zone_id AND b.state = 'waiting' AND b.next_attempt_at <= now()
			AND (b.lease_until IS NULL OR b.lease_until < now()))`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var targets []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		targets = append(targets, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var wg sync.WaitGroup
	for _, id := range targets {
		for m.takeCopyWorker(id) {
			wg.Go(func() {
				defer m.releaseCopyWorker(id)
				for ctx.Err() == nil {
					more, err := m.copyNext(ctx, id)
					if err != nil && ctx.Err() == nil {
						slog.ErrorContext(ctx, "copying between storage zones failed, will try again", "component", "storage", "zone_id", id, "error", err)
					}
					if err != nil || !more {
						return
					}
				}
			})
		}
	}
	return wg.Wait, nil
}

func (m *Manager) takeCopyWorker(target uuid.UUID) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.copying == nil {
		m.copying = map[uuid.UUID]int{}
	}
	if m.copying[target] >= copyWorkers {
		return false
	}
	m.copying[target]++
	return true
}

func (m *Manager) releaseCopyWorker(target uuid.UUID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.copying[target]--
}

// targetError: the target did not take the copy. Otherwise the file is why.
type targetError struct{ err error }

func (t *targetError) Error() string { return t.err.Error() }
func (t *targetError) Unwrap() error { return t.err }

// afterCopy is what happens after an attempt to copy a file.
type afterCopy struct {
	retry bool // the attempt counts, and the file waits longer each time
	pause bool // the target gets no copies for a while
}

func judge(err error) afterCopy {
	var t *targetError
	target := errors.As(err, &t)
	switch {
	case err == nil, errors.Is(err, errChanged):
		return afterCopy{}
	case target && (storage.StoreUnavailable(err) || errors.Is(err, storage.ErrUnavailable)):
		// Not the fault of this file: it goes first when the target is back
		return afterCopy{pause: true}
	}
	return afterCopy{retry: true, pause: target}
}

// copyNext takes the next file for a target and copies it. more: there may be
// another one.
func (m *Manager) copyNext(ctx context.Context, target uuid.UUID) (more bool, err error) {
	var f file
	var attempts int
	err = m.DB.QueryRowContext(ctx, `
		UPDATE blob_copies SET lease_until = now() + $2 * interval '1 second'
		WHERE (tenant_id, repository_id, storage_id, zone_id) = (SELECT b.tenant_id, b.repository_id, b.storage_id, b.zone_id FROM blob_copies b
			WHERE b.zone_id = $1 AND b.state = 'waiting' AND b.next_attempt_at <= now() AND (b.lease_until IS NULL OR b.lease_until < now())
				AND EXISTS (SELECT 1 FROM zone_copying z WHERE z.zone_id = $1 AND (z.paused_until IS NULL OR z.paused_until <= now()))
			ORDER BY b.backfill, b.next_attempt_at LIMIT 1 FOR UPDATE OF b SKIP LOCKED)
		RETURNING tenant_id, repository_id, storage_id, attempts`, target, copyLease.Seconds()).Scan(&f.tenant, &f.repo, &f.ArtifactID, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	f.TenantID, f.RepositoryID = f.tenant.String(), f.repo.String()
	stop := m.keepCopyLease(ctx, f, target)
	err = m.copyFile(ctx, f, target)
	stop()

	// Also when this server is being stopped, so that another can go on at once
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	then, text := judge(err), ""
	if ctx.Err() != nil {
		then = afterCopy{}
	} else if then.retry || then.pause {
		text = err.Error()
		slog.WarnContext(ctx, "a file could not be copied to another storage zone, will try again", "component", "storage",
			"zone_id", target, "repository_id", f.repo, "storage_id", f.ArtifactID, "attempts", attempts+1, "error", err)
	}
	wait := time.Duration(0)
	if then.retry {
		wait = waitAfter(attempts+1, time.Minute, maxCopyRetry)
	} else if errors.Is(err, errChanged) {
		wait = time.Second
	}
	if err != nil {
		if _, err := m.DB.ExecContext(sctx, `UPDATE blob_copies SET lease_until = NULL, attempts = attempts + $5, last_error = left($6, 500),
			next_attempt_at = now() + $7 * interval '1 second'
			WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND state = 'waiting'`,
			f.tenant, f.repo, f.ArtifactID, target, btoi(then.retry), text, wait.Seconds()); err != nil {
			return false, err // the lease ends, too
		}
	}
	switch {
	case then.pause:
		return false, m.pauseCopies(sctx, target, text)
	case err == nil:
		_, err = m.DB.ExecContext(sctx, `UPDATE zone_copying SET failures = 0, paused_until = NULL, last_error = '' WHERE zone_id = $1 AND failures > 0`, target)
		return true, err
	}
	return true, nil
}

// pauseCopies leaves a target alone for a while, longer after each failure.
func (m *Manager) pauseCopies(ctx context.Context, target uuid.UUID, text string) error {
	return m.inTx(ctx, func(tx *sql.Tx) error {
		var failures int
		// Several files fail at once: that is one failure
		err := tx.QueryRowContext(ctx, `SELECT failures FROM zone_copying WHERE zone_id = $1 AND (paused_until IS NULL OR paused_until <= now()) FOR UPDATE`, target).Scan(&failures)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE zone_copying SET failures = failures + 1, last_error = left($2, 500), failed_at = now(),
			paused_until = now() + $3 * interval '1 second' WHERE zone_id = $1`, target, text, waitAfter(failures+1, 10*time.Second, maxCopyPause).Seconds())
		return err
	})
}

func (m *Manager) keepCopyLease(ctx context.Context, f file, target uuid.UUID) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		t := time.NewTicker(copyLease / 6)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				// If this fails for long, two servers copy the file, and the
				// second one finds that it is done
				if _, err := m.DB.ExecContext(ctx, `UPDATE blob_copies SET lease_until = now() + $5 * interval '1 second'
					WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND lease_until IS NOT NULL`,
					f.tenant, f.repo, f.ArtifactID, target, copyLease.Seconds()); err != nil && ctx.Err() == nil {
					slog.WarnContext(ctx, "a running copy could not be recorded", "component", "storage", "error", err)
				}
			}
		}
	}()
	return cancel
}

// copyFile copies a file to a target, or finds that it is there.
func (m *Manager) copyFile(ctx context.Context, f file, target uuid.UUID) error {
	ctx, cancel := context.WithTimeout(ctx, fileTimeout)
	defer cancel()
	ok, err := wantsCopy(ctx, m.DB, f, target)
	if err != nil {
		return err
	}
	if !ok {
		if err := dropCopies(ctx, m.DB, ofFile+` AND b.zone_id = $4 AND `+unwanted, f.tenant, f.repo, f.ArtifactID, target); err != nil {
			return err
		}
		return errChanged
	}
	l, err := locate(ctx, m.DB, f)
	if err != nil {
		return err
	}
	if l == nil {
		return errChanged
	}
	var revision int64
	var key, sum sql.NullString
	var size sql.NullInt64
	err = m.DB.QueryRowContext(ctx, `SELECT z.revision, b.object_key, b.size, b.sha256 FROM blob_copies b JOIN storage_zones z ON z.zone_id = b.zone_id
		WHERE `+ofFile+` AND b.zone_id = $4`, f.tenant, f.repo, f.ArtifactID, target).Scan(&revision, &key, &size, &sum)
	if errors.Is(err, sql.ErrNoRows) {
		return errChanged
	}
	if err != nil {
		return err
	}
	to, err := m.zone(ctx, target, revision)
	if err != nil {
		return &targetError{err}
	}
	if key.Valid && size.Int64 == l.size && sum.String == l.sha256 {
		// After a restore of the database, or the old version was stored again
		err := readCopy(ctx, to, f, key.String, l)
		if err == nil {
			_, err = m.DB.ExecContext(ctx, `UPDATE blob_copies b SET state = 'stored', attempts = 0, last_error = '', lease_until = NULL
				WHERE `+ofFile+` AND b.zone_id = $4 AND b.object_key = $5`, f.tenant, f.repo, f.ArtifactID, target, key.String)
			return err
		}
		if ctx.Err() != nil || storage.StoreUnavailable(err) || errors.Is(err, storage.ErrUnavailable) {
			return &targetError{err}
		}
		slog.WarnContext(ctx, "a copy is damaged or missing and is made again", "component", "storage", "zone_id", target, "storage_id", f.ArtifactID, "error", err)
	}

	from, err := m.zone(ctx, l.zone, l.revision)
	if err != nil {
		return err
	}
	obj, err := from.read(ctx, f, l)
	if err != nil {
		return m.whyUnread(ctx, f, l, err)
	}
	defer obj.Close()
	n := &pending{id: uuid.New(), f: f, zone: target, key: copyKey(to), copy: true}
	if err := m.inTx(ctx, func(tx *sql.Tx) error { return insertPending(ctx, tx, n, "writing", m.writeLease()) }); err != nil {
		return err
	}
	stop := m.keep(ctx, n)
	defer stop()
	src := &sourceReader{r: obj}
	err = func() error {
		// Whoever turns copies off looks for claims afterwards, so either this
		// sees it, or they see the claim
		if ok, err := wantsCopy(ctx, m.DB, f, target); err != nil {
			return err
		} else if !ok {
			return errChanged
		}
		res, err := to.write(ctx, f, n.key, src)
		if src.err != nil {
			return m.whyUnread(ctx, f, l, src.err)
		}
		if err != nil {
			return &targetError{err}
		}
		if res.Size != l.size || res.SHA256 != l.sha256 {
			return m.whyUnread(ctx, f, l, errors.New("its checksum is not the recorded one"))
		}
		if err := readCopy(ctx, to, f, n.key, l); err != nil {
			return &targetError{fmt.Errorf("read the copy: %w", err)}
		}
		return m.commitCopy(ctx, n, l)
	}()
	if err != nil {
		stop()
		m.abandon(ctx, n)
	}
	return err
}

// whyUnread says whether a file that could not be read has changed meanwhile.
func (m *Manager) whyUnread(ctx context.Context, f file, l *location, err error) error {
	if ctx.Err() != nil || storage.StoreUnavailable(err) {
		return err
	}
	if now, lerr := locate(ctx, m.DB, f); lerr != nil {
		return lerr
	} else if now == nil || now.generation != l.generation {
		return errChanged
	}
	return &unreadable{err}
}

// readCopy reads a copy from start to end.
func readCopy(ctx context.Context, p *place, f file, key string, l *location) error {
	obj, err := p.read(ctx, f, &location{key: key, size: l.size, sha256: l.sha256})
	if err != nil {
		return err
	}
	defer obj.Close()
	h := sha256.New()
	n, err := io.Copy(h, obj)
	if err != nil {
		return err
	}
	if n != l.size || hex.EncodeToString(h.Sum(nil)) != l.sha256 {
		return errors.New("the copy differs from the file")
	}
	return nil
}

// commitCopy makes the row name the new copy, if the file still has the content
// of l and is to be copied.
func (m *Manager) commitCopy(ctx context.Context, n *pending, l *location) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	err := m.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockFile(ctx, tx, n.f); err != nil {
			return err
		}
		done, err := tx.ExecContext(ctx, `DELETE FROM blob_pending WHERE pending_id = $1 AND state = 'writing'`, n.id)
		if err != nil {
			return err
		}
		if c, err := done.RowsAffected(); err != nil {
			return err
		} else if c == 0 {
			return errChanged // the repository was deleted, or this server was too slow
		}
		var state string
		var key, sum sql.NullString
		err = tx.QueryRowContext(ctx, `SELECT b.state, b.object_key, b.sha256 FROM blob_copies b WHERE `+ofFile+` AND b.zone_id = $4 FOR UPDATE`,
			n.f.tenant, n.f.repo, n.f.ArtifactID, n.zone).Scan(&state, &key, &sum)
		if errors.Is(err, sql.ErrNoRows) || err == nil && state == "stored" && sum.String == l.sha256 {
			return errChanged // given up, or another server was faster
		}
		if err != nil {
			return err
		}
		if cur, err := locate(ctx, tx, n.f); err != nil {
			return err
		} else if cur == nil || cur.size != l.size || cur.sha256 != l.sha256 {
			return errChanged
		}
		if ok, err := wantsCopy(ctx, tx, n.f, n.zone); err != nil {
			return err
		} else if !ok {
			return errChanged
		}
		if key.Valid {
			if err := insertPending(ctx, tx, &pending{id: uuid.New(), f: n.f, zone: n.zone, key: key.String, copy: true}, "removing", 0); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE blob_copies b SET state = 'stored', object_key = $5, size = $6, sha256 = $7, stored_at = now(),
			attempts = 0, last_error = '', lease_until = NULL WHERE `+ofFile+` AND b.zone_id = $4`,
			n.f.tenant, n.f.repo, n.f.ArtifactID, n.zone, n.key, l.size, l.sha256)
		return err
	})
	if err != nil {
		return fmt.Errorf("record a copy: %w", err)
	}
	return nil
}
