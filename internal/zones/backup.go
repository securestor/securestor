package zones

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
)

// Backups leave out the copies of files that belong to another zone: they are
// made again from the files.

// storedDir is the folder of one stored file, below the root of a store.
var storedDir = regexp.MustCompile(`(?:^|/)([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})/([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})/([^/]+)$`)

// SkipCopies returns a function that reports whether a folder, by its path in a
// store of the zone, holds a copy that a backup begun at since can leave out.
// zone is uuid.Nil for the zone on the servers' disks.
//
// Names do not tell, because a file and its copy can change places. So each
// folder is looked up. What became a copy only after the dump of the database
// is the file itself there, and is kept; the hour covers clocks that differ and
// transactions that were running. In doubt a folder is kept, too.
func SkipCopies(db *sql.DB, zone uuid.UUID) func(ctx context.Context, since time.Time, rel string) bool {
	return func(ctx context.Context, since time.Time, rel string) bool {
		m := storedDir.FindStringSubmatch(rel)
		if m == nil {
			return false
		}
		var copied bool
		err := db.QueryRowContext(database.WithSystemScope(ctx), `SELECT EXISTS (SELECT 1 FROM blob_copies
			WHERE zone_id = CASE WHEN $1 = '00000000-0000-0000-0000-000000000000'::uuid THEN (SELECT zone_id FROM storage_zones WHERE kind = 'disk' LIMIT 1) ELSE $1 END
			  AND object_key = $2 AND object_key <> '' AND tenant_id = $3 AND repository_id = $4 AND stored_at < $5)`,
			zone, m[3], m[1], m[2], since.Add(-time.Hour)).Scan(&copied)
		if err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "could not find out whether a folder holds a copy, so it is in the backup", "component", "backup", "error", err)
		}
		return err == nil && copied
	}
}

// AfterRestore has every copy looked at again: the database is older than the
// zones now, so a copy that it names may be gone or damaged, and those in
// folders are not in the backup.
func AfterRestore(ctx context.Context, db *sql.DB) error {
	ctx = database.WithSystemScope(ctx)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The role may be bound by the tenants' policies; then an update without
	// this would change nothing and say nothing
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.bypass_rls', 'on', true)`); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE blob_copies SET state = 'waiting', behind = true, waiting_since = now(), attempts = 0,
		next_attempt_at = now(), lease_until = NULL, last_error = ''`)
	var pe *pq.Error
	if errors.As(err, &pe) && pe.Code == "42P01" {
		return nil // the backup of an older version: no copies
	}
	if err != nil {
		return fmt.Errorf("have the copies checked: %w", err)
	}
	return tx.Commit()
}

// confirmCopy keeps a waiting copy that is of the present file already, as
// after a restore. ok: there is one, and it is good.
func (m *Manager) confirmCopy(ctx context.Context, f file, l *location, to *place) (ok bool, err error) {
	const which = ` FROM blob_copies WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND state = 'waiting' AND object_key <> '' AND generation = $5`
	var key string
	err = m.DB.QueryRowContext(ctx, `SELECT object_key`+which, f.tenant, f.repo, f.ArtifactID, to.id, l.generation).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := to.check(ctx, f, key, l); unreachable(err) || ctx.Err() != nil {
		return false, errors.Join(err, ctx.Err())
	} else if err != nil {
		return false, nil // gone or damaged: made again
	}
	err = m.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockFile(ctx, tx, f); err != nil {
			return err
		}
		if err := unchanged(ctx, tx, f, l); err != nil {
			return err
		}
		done, err := tx.ExecContext(ctx, `UPDATE blob_copies SET state = 'stored', lease_until = NULL, last_error = ''
			WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND state = 'waiting' AND generation = $5 AND object_key = $6`,
			f.tenant, f.repo, f.ArtifactID, to.id, l.generation, key)
		if err != nil {
			return err
		}
		if n, err := done.RowsAffected(); err != nil || n == 1 {
			return err
		}
		return errChanged
	})
	return err == nil, err
}
