package zones

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/storage"
)

// What a move waits for (zone_moves.waiting_for).
const (
	waitServers     = "servers"     // one runs an older version
	waitUnreachable = "unreachable" // a zone does not answer
	waitDamaged     = "damaged"     // files that cannot be read
	waitUploads     = "uploads"     // running uploads to the old zone
	waitOldFiles    = "old_files"   // moved files are kept for running downloads
	waitCopies      = "copies"      // on the replication nodes
	waitError       = "error"       // the log has the details
)

const (
	moveLease   = 45 * time.Second // after which another server goes on, if this one is gone
	moveWorkers = 4
	moveBatch   = 200
	fileTimeout = 6 * time.Hour
)

// Move is a repository on its way to another zone.
type Move struct {
	ID             uuid.UUID  `json:"id"`
	TenantID       uuid.UUID  `json:"tenant_id"`
	RepositoryID   uuid.UUID  `json:"repository_id"`
	RepositoryName string     `json:"repository_name"`
	From           uuid.UUID  `json:"from_zone"`
	To             uuid.UUID  `json:"to_zone"`
	FromName       string     `json:"from_name"`
	ToName         string     `json:"to_name"`
	State          string     `json:"state"` // open, done, replaced
	Reason         string     `json:"reason,omitempty"`
	FilesMoved     int64      `json:"files_moved"`
	BytesMoved     int64      `json:"bytes_moved"`
	FilesLeft      *int64     `json:"files_left,omitempty"`
	WaitingFor     string     `json:"waiting_for,omitempty"`
	CreatedBy      string     `json:"created_by,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
	attempts       int
}

const moveColumns = `move_id, tenant_id, repository_id, repository_name, from_zone, to_zone, from_name, to_name, state, reason,
	files_moved, bytes_moved, files_left, waiting_for, created_by, created_at, finished_at, attempts`

func scanMove(row interface{ Scan(...any) error }) (*Move, error) {
	var v Move
	err := row.Scan(&v.ID, &v.TenantID, &v.RepositoryID, &v.RepositoryName, &v.From, &v.To, &v.FromName, &v.ToName, &v.State, &v.Reason,
		&v.FilesMoved, &v.BytesMoved, &v.FilesLeft, &v.WaitingFor, &v.CreatedBy, &v.CreatedAt, &v.FinishedAt, &v.attempts)
	return &v, err
}

// Moves lists the latest moves: of a tenant, of one repository, or all.
func (m *Manager) Moves(ctx context.Context, tenantID, repositoryID uuid.UUID, limit int) ([]*Move, error) {
	if tenantID == uuid.Nil {
		ctx = database.WithSystemScope(ctx)
	} else {
		ctx = database.WithTenantScope(ctx, tenantID)
	}
	rows, err := m.DB.QueryContext(ctx, `SELECT `+moveColumns+` FROM zone_moves
		WHERE ($1 = $3::uuid OR tenant_id = $1) AND ($2 = $3::uuid OR repository_id = $2) AND state <> 'replaced'
		ORDER BY state = 'open' DESC, created_at DESC LIMIT $4`, tenantID, repositoryID, uuid.Nil, limit)
	if err != nil {
		return nil, fmt.Errorf("list the moves: %w", err)
	}
	defer rows.Close()
	out := []*Move{}
	for rows.Next() {
		v, err := scanMove(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// RunMoves works on every move that is due.
func (m *Manager) RunMoves(ctx context.Context) error {
	ctx = database.WithSystemScope(ctx)
	for ctx.Err() == nil {
		v, err := scanMove(m.DB.QueryRowContext(ctx, `
			UPDATE zone_moves SET attempts = attempts + 1, lease_until = now() + $1 * interval '1 second'
			WHERE move_id = (SELECT move_id FROM zone_moves
				WHERE state = 'open' AND next_attempt_at <= now() AND (lease_until IS NULL OR lease_until < now())
				ORDER BY next_attempt_at LIMIT 1 FOR UPDATE SKIP LOCKED)
			RETURNING `+moveColumns, moveLease.Seconds()))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := m.attempt(ctx, v); err != nil {
			return fmt.Errorf("move %s: %w", v.ID, err)
		}
	}
	return ctx.Err()
}

func (m *Manager) attempt(ctx context.Context, v *Move) error {
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { // keep the lease; stop when the move is replaced
		t := time.NewTicker(moveLease / 6)
		defer t.Stop()
		last := time.Now()
		for {
			select {
			case <-wctx.Done():
				return
			case <-t.C:
				res, err := m.DB.ExecContext(wctx, `UPDATE zone_moves SET lease_until = now() + $2 * interval '1 second' WHERE move_id = $1 AND state = 'open'`, v.ID, moveLease.Seconds())
				if err == nil {
					if n, err := res.RowsAffected(); err == nil && n == 0 {
						cancel()
						return
					}
					last = time.Now()
				} else if time.Since(last) > moveLease/2 {
					cancel()
					return
				}
			}
		}
	}()
	waiting, err := m.work(wctx, v)
	stopped := wctx.Err() != nil
	cancel()
	if err != nil && !stopped {
		slog.ErrorContext(ctx, "move between storage zones failed, will try again", "component", "storage", "repository_id", v.RepositoryID, "error", err)
		waiting = waitError
		var u *Unavailable
		if errors.As(err, &u) || storage.StoreUnavailable(err) {
			waiting = waitUnreachable
		}
	}
	// Also when the server is being stopped, so that another can go on at once
	sctx, scancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer scancel()
	if stopped {
		_, err := m.DB.ExecContext(sctx, `UPDATE zone_moves SET lease_until = NULL WHERE move_id = $1`, v.ID)
		return err
	}
	if waiting != "" {
		wait := 10 * time.Second
		if waiting == waitError || waiting == waitUnreachable || waiting == waitDamaged {
			wait = min(15*time.Minute, 10*time.Second<<min(v.attempts, 7))
		}
		_, err := m.DB.ExecContext(sctx, `UPDATE zone_moves SET lease_until = NULL, waiting_for = $2, next_attempt_at = now() + $3 * interval '1 second' WHERE move_id = $1`,
			v.ID, waiting, wait.Seconds())
		return err
	}
	done, err := scanMove(m.DB.QueryRowContext(sctx, `UPDATE zone_moves SET state = 'done', lease_until = NULL, waiting_for = '', files_left = 0, finished_at = now()
		WHERE move_id = $1 AND state = 'open' RETURNING `+moveColumns, v.ID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil // replaced meanwhile
	}
	if err == nil && m.OnMoved != nil {
		m.OnMoved(sctx, done)
	}
	return err
}

// work moves what is left. It returns what the move waits for, or "" when
// nothing of the repository is outside its zone any more.
func (m *Manager) work(ctx context.Context, v *Move) (string, error) {
	var kind string
	var confined, unrecorded bool
	var revision int64
	err := m.DB.QueryRowContext(ctx, `SELECT z.kind, z.confined, z.revision, r.unrecorded_files FROM repositories r JOIN storage_zones z ON z.zone_id = $3
		WHERE r.tenant_id = $1 AND r.repository_id = $2`, v.TenantID, v.RepositoryID, v.To).Scan(&kind, &confined, &revision, &unrecorded)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil // the repository was deleted, and its files with it
	}
	if err != nil {
		return "", err
	}
	// Files that are recorded do not wait for the others: the zone that the
	// others are in may be down, and these may have copies
	var later error
	if unrecorded {
		if done, err := m.recordRepository(ctx, v.TenantID, v.RepositoryID); err != nil {
			if ctx.Err() != nil {
				return "", err
			}
			later = err
		} else if !done {
			return waitServers, nil
		}
	}
	to, err := m.zone(ctx, v.To, revision)
	if err != nil {
		return "", err
	}
	failed, err := m.moveFiles(ctx, v, to)
	if err = errors.Join(err, later); err != nil {
		return "", err
	}

	// Copies may stay in the targets of the new zone, but nowhere else
	var files, writing, old int64
	if err := m.DB.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM blob_locations WHERE tenant_id = $1 AND repository_id = $2 AND zone_id <> $3),
		(SELECT count(*) FROM blob_pending WHERE tenant_id = $1 AND repository_id = $2 AND zone_id <> $3 AND state = 'writing' AND NOT is_copy),
		(SELECT count(*) FROM blob_pending WHERE tenant_id = $1 AND repository_id = $2 AND zone_id <> $3 AND (state <> 'writing' OR is_copy)
			AND zone_id NOT IN (SELECT target_id FROM storage_zone_targets WHERE zone_id = $3))
		+ (SELECT count(*) FROM blob_copies WHERE tenant_id = $1 AND repository_id = $2 AND zone_id <> $3 AND object_key <> ''
			AND zone_id NOT IN (SELECT target_id FROM storage_zone_targets WHERE zone_id = $3))`,
		v.TenantID, v.RepositoryID, v.To).Scan(&files, &writing, &old); err != nil {
		return "", err
	}
	if _, err := m.DB.ExecContext(ctx, `UPDATE zone_moves SET files_left = $2 WHERE move_id = $1`, v.ID, files); err != nil {
		return "", err
	}
	copiesGone := true
	if (kind != KindDefault || confined) && m.RecallCopies != nil {
		if copiesGone, err = m.RecallCopies(ctx, v.TenantID, v.RepositoryID, v.CreatedAt); err != nil {
			return "", err
		}
	}
	switch {
	case failed > 0:
		return waitDamaged, nil
	case files > 0 || writing > 0:
		return waitUploads, nil
	case old > 0:
		return waitOldFiles, nil
	case !copiesGone:
		return waitCopies, nil
	}
	return "", nil
}

// moveFiles copies every file of the repository that is elsewhere to the zone,
// and returns how many cannot be read.
func (m *Manager) moveFiles(ctx context.Context, v *Move, to *place) (failed int64, err error) {
	// Files with a copy in the zone first. They need nothing from the other zone,
	// which may be down
	if _, err := m.moveSome(ctx, v, to, ` AND EXISTS (SELECT 1 FROM blob_copies c WHERE c.tenant_id = l.tenant_id AND c.repository_id = l.repository_id
		AND c.storage_id = l.storage_id AND c.zone_id = $3 AND c.state = 'stored' AND c.generation = l.generation)`, func(ctx context.Context, f file) (int64, error) {
		n, err := m.adoptCopy(ctx, f, to)
		if err != nil && ctx.Err() == nil && !unreachable(err) && !errors.Is(err, errChanged) && !errors.Is(err, errZoneChanged) {
			slog.WarnContext(ctx, "a copy cannot be used, the file is copied again", "component", "storage", "zone_id", to.id, "storage_id", f.ArtifactID, "error", err)
			err = errChanged
		}
		return n, err
	}); err != nil {
		return 0, err
	}
	return m.moveSome(ctx, v, to, "", func(ctx context.Context, f file) (int64, error) { return m.moveFile(ctx, f, to) })
}

// moveSome calls move for the files that are elsewhere and match where.
func (m *Manager) moveSome(ctx context.Context, v *Move, to *place, where string, move func(context.Context, file) (int64, error)) (failed int64, err error) {
	after := ""
	for {
		rows, err := m.DB.QueryContext(ctx, `SELECT storage_id FROM blob_locations l WHERE tenant_id = $1 AND repository_id = $2 AND zone_id <> $3 AND storage_id > $4`+where+`
			ORDER BY storage_id LIMIT $5`, v.TenantID, v.RepositoryID, v.To, after, moveBatch)
		if err != nil {
			return failed, err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return failed, err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return failed, err
		}
		if len(ids) == 0 {
			return failed, nil
		}
		after = ids[len(ids)-1]
		var damaged, files, bytes atomic.Int64
		g, gctx := errgroup.WithContext(ctx)
		g.SetLimit(moveWorkers)
		for _, id := range ids {
			g.Go(func() error {
				f := file{BlobKey: storage.BlobKey{TenantID: v.TenantID.String(), RepositoryID: v.RepositoryID.String(), ArtifactID: id}, tenant: v.TenantID, repo: v.RepositoryID}
				n, err := move(gctx, f)
				var bad *unreadable
				switch {
				case errors.Is(err, errChanged), errors.Is(err, errZoneChanged), errors.Is(err, ErrNoRepository):
					return nil // the next attempt looks again
				case errors.As(err, &bad):
					slog.ErrorContext(gctx, "a damaged file cannot be moved to another storage zone", "component", "storage",
						"repository_id", v.RepositoryID, "storage_id", id, "error", err)
					damaged.Add(1)
					return nil
				case err != nil:
					return err
				}
				files.Add(1)
				bytes.Add(n)
				return nil
			})
		}
		err = g.Wait()
		failed += damaged.Load()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_, serr := m.DB.ExecContext(sctx, `UPDATE zone_moves SET files_moved = files_moved + $2, bytes_moved = bytes_moved + $3, waiting_for = '',
			files_left = (SELECT count(*) FROM blob_locations WHERE tenant_id = $4 AND repository_id = $5 AND zone_id <> $6) WHERE move_id = $1`,
			v.ID, files.Load(), bytes.Load(), v.TenantID, v.RepositoryID, v.To)
		cancel()
		if err != nil {
			return failed, err
		}
		if serr != nil {
			return failed, serr
		}
	}
}

// unreadable: the file itself is damaged or lost, not the connection to it.
type unreadable struct{ err error }

func (u *unreadable) Error() string { return "read the file: " + u.err.Error() }
func (u *unreadable) Unwrap() error { return u.err }

type sourceReader struct {
	r   io.Reader
	err error
}

func (s *sourceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && err != io.EOF {
		s.err = err
	}
	return n, err
}

// moveFile copies one file to another zone, or another key of the same one,
// and removes the old bytes. The new bytes are read back before.
func (m *Manager) moveFile(ctx context.Context, f file, to *place) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, fileTimeout)
	defer cancel()
	l, err := locate(ctx, m.DB, f)
	if err != nil {
		return 0, err
	}
	if l == nil {
		return 0, errChanged
	}
	from, err := m.zone(ctx, l.zone, l.revision)
	if err != nil {
		return 0, err
	}
	broken := func(err error) error {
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
	obj, err := from.read(ctx, f, l)
	if err != nil {
		if from.own == nil && !errors.Is(err, errNotSealed) && !missing(err) {
			return 0, err
		}
		return 0, broken(err)
	}
	defer obj.Close()
	src := &sourceReader{r: obj}
	res, err := m.store(ctx, ctx, f, to, src, l, func(n *pending, res storage.PutResult) error {
		if res.Size != obj.Size() || res.SHA256 != obj.Checksum() {
			return errors.New("the copy differs from the file")
		}
		back, err := to.read(ctx, f, &location{key: n.key, size: res.Size, sha256: res.SHA256})
		if err != nil {
			return fmt.Errorf("read the copy: %w", err)
		}
		defer back.Close()
		if _, err := io.Copy(io.Discard, back); err != nil {
			return fmt.Errorf("read the copy: %w", err)
		}
		return nil
	})
	if src.err != nil {
		return 0, broken(src.err)
	}
	if err != nil {
		return 0, err
	}
	return res.Size, nil
}

// recordRepository writes down the files of a repository from before zones. It
// is done only when every server writes down new files itself.
func (m *Manager) recordRepository(ctx context.Context, tenantID, repositoryID uuid.UUID) (bool, error) {
	if hosts, err := m.ServersNotReady(ctx); err != nil || len(hosts) > 0 {
		return false, err
	}
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(deleteWorkers)
	err := m.Default.Own().Walk(gctx, tenantID, repositoryID, func(k storage.BlobKey) error {
		if spareKey.MatchString(k.ArtifactID) {
			return nil // written since then
		}
		f, err := parse(k)
		if err != nil {
			return err
		}
		g.Go(func() error {
			err := m.record(gctx, f)
			if err != nil && gctx.Err() == nil && !storage.StoreUnavailable(err) {
				// Its description is damaged, so it cannot be downloaded either
				slog.WarnContext(gctx, "a stored file could not be recorded", "component", "storage", "repository_id", repositoryID, "storage_id", k.ArtifactID, "error", err)
				return nil
			}
			return err
		})
		return nil
	})
	if werr := g.Wait(); werr != nil {
		err = werr
	}
	if err != nil {
		return false, fmt.Errorf("record the files of repository %s: %w", repositoryID, err)
	}
	_, err = m.DB.ExecContext(ctx, `UPDATE repositories SET unrecorded_files = false WHERE tenant_id = $1 AND repository_id = $2`, tenantID, repositoryID)
	return err == nil, err
}

// RecordOldFiles writes down the files from before zones, once there are zones.
// It also gives files in Default their usual key again, which an older version
// needs to find them.
func (m *Manager) RecordOldFiles(ctx context.Context) error {
	ctx = database.WithSystemScope(ctx)
	if on, err := m.Active(ctx); err != nil {
		return err
	} else if !on {
		return m.usualKeys(ctx)
	}
	rows, err := m.DB.QueryContext(ctx, `SELECT tenant_id, repository_id FROM repositories WHERE unrecorded_files ORDER BY created_at LIMIT 1000`)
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
		if done, err := m.recordRepository(ctx, r[0], r[1]); err != nil || !done {
			return err
		}
	}
	return m.usualKeys(ctx)
}

func (m *Manager) usualKeys(ctx context.Context) error {
	rows, err := m.DB.QueryContext(ctx, `SELECT l.tenant_id, l.repository_id, l.storage_id FROM blob_locations l
		WHERE l.zone_id = '`+DefaultID.String()+`' AND l.object_key <> l.storage_id AND NOT EXISTS (SELECT 1 FROM blob_pending p
			WHERE p.tenant_id = l.tenant_id AND p.repository_id = l.repository_id AND p.storage_id = l.storage_id) LIMIT 200`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var files []file
	for rows.Next() {
		var f file
		if err := rows.Scan(&f.tenant, &f.repo, &f.ArtifactID); err != nil {
			return err
		}
		f.TenantID, f.RepositoryID = f.tenant.String(), f.repo.String()
		files = append(files, f)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for _, f := range files {
		var bad *unreadable
		if _, err := m.moveFile(ctx, f, m.defaultPlace()); err != nil && !errors.Is(err, errChanged) && !errors.Is(err, errZoneChanged) && !errors.Is(err, ErrNoRepository) && !errors.As(err, &bad) {
			return err
		}
	}
	return nil
}
