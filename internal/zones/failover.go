package zones

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/metrics"
	"github.com/securestor/securestor/internal/storage"
)

// Reading a file from a copy when its own zone fails. Only a copy of the same
// version counts. Uploads never go to a copy: afterwards two places would
// disagree.

const (
	openLimit = 10 * time.Second // for a zone whose files have copies
	readLimit = 30 * time.Second
	readPause = 30 * time.Second // after a failure the copies are asked first
)

var errZonePaused = errors.New("the storage zone did not answer a moment ago")

// limited runs fn, but waits no longer than limit if on is set. fn may still
// run afterwards.
func limited(ctx context.Context, on bool, limit time.Duration, fn func() error) error {
	if !on {
		return fn()
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return within(ctx, fn)
}

// copyPlaces lists where the version l of a file is: in its zone first, and
// then in others. The bytes count, not the generation: a move changes that.
func (m *Manager) copyPlaces(ctx context.Context, f file, l *location) ([]location, error) {
	rows, err := m.DB.QueryContext(ctx, `
		SELECT l.zone_id, z.revision, l.object_key, l.generation, false FROM blob_locations l JOIN storage_zones z ON z.zone_id = l.zone_id
		WHERE l.tenant_id = $1 AND l.repository_id = $2 AND l.storage_id = $3 AND l.sha256 = $4 AND l.size = $5
		UNION ALL
		SELECT c.zone_id, z.revision, c.object_key, c.generation, true FROM blob_copies c JOIN storage_zones z ON z.zone_id = c.zone_id
		JOIN blob_locations l ON l.tenant_id = c.tenant_id AND l.repository_id = c.repository_id AND l.storage_id = c.storage_id AND l.generation = c.generation
		WHERE c.tenant_id = $1 AND c.repository_id = $2 AND c.storage_id = $3 AND c.state = 'stored' AND l.sha256 = $4 AND l.size = $5
		ORDER BY 5`, f.tenant, f.repo, f.ArtifactID, l.sha256, l.size)
	if err != nil {
		return nil, fmt.Errorf("look up the copies of a file: %w", err)
	}
	defer rows.Close()
	var out []location
	for rows.Next() {
		p := location{size: l.size, sha256: l.sha256, storedAt: l.storedAt}
		if err := rows.Scan(&p.zone, &p.revision, &p.key, &p.generation, &p.isCopy); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// fromCopies calls fn with the copies of a file until it succeeds.
func (m *Manager) fromCopies(ctx, db context.Context, f file, l *location, cause error, fn func(file, *place, *location) error) bool {
	all, err := m.copyPlaces(db, f, l)
	if err != nil {
		slog.ErrorContext(ctx, "the copies of a file could not be looked up", "component", "storage", "error", err)
		return false
	}
	for _, c := range all {
		if !c.isCopy || m.zonesDown.paused(c.zone) {
			continue
		}
		p, err := m.zone(db, c.zone, c.revision)
		if err == nil {
			err = fn(f, p, &c)
		}
		if err == nil {
			m.noteCopyUse(ctx, l.zone, c.zone, cause)
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		if unreachable(err) {
			m.zonesDown.failed(c.zone, readPause, readPause)
		}
		slog.WarnContext(ctx, "a copy could not be read either", "component", "storage", "zone_id", c.zone, "storage_id", f.ArtifactID, "error", err)
	}
	return false
}

// noteCopyUse makes it visible that files are read from copies.
func (m *Manager) noteCopyUse(ctx context.Context, zone, from uuid.UUID, cause error) {
	metrics.StorageZoneCopyReads.Inc()
	now := time.Now()
	if last, ok := m.copyUse.Load(zone); ok && now.Sub(last.(time.Time)) < 20*time.Second {
		return
	}
	m.copyUse.Store(zone, now)
	slog.WarnContext(ctx, "files are read from a copy, because their storage zone fails", "component", "storage", "zone_id", zone, "copy_in", from, "error", cause)
	wctx, cancel := context.WithTimeout(database.WithSystemScope(context.WithoutCancel(ctx)), 5*time.Second)
	defer cancel()
	if _, err := m.DB.ExecContext(wctx, `UPDATE storage_zones SET read_from_copies_at = now() WHERE zone_id = $1`, zone); err != nil {
		slog.WarnContext(wctx, "the use of copies could not be recorded", "component", "storage", "error", err)
	}
}

// openGuarded opens a file so that reading goes on with another copy when the
// place fails.
func (m *Manager) openGuarded(ctx context.Context, f file, p *place, l *location) (*storage.Object, error) {
	obj, err := openWithin(ctx, f, p, l)
	if err != nil {
		return nil, err
	}
	g := &guarded{m: m, ctx: ctx, f: f, l: *l, obj: obj, slow: p.remote(), tried: map[uuid.UUID]bool{l.zone: true}}
	return storage.NewObject(f.ArtifactID, l.size, l.sha256, l.storedAt, g), nil
}

// openWithin opens a file with a time limit, and checks that it is the one of l.
func openWithin(ctx context.Context, f file, p *place, l *location) (*storage.Object, error) {
	type result struct {
		obj *storage.Object
		err error
	}
	open := func() (r result) {
		r.obj, r.err = p.read(ctx, f, l)
		if r.err == nil && (r.obj.Size() != l.size || r.obj.Checksum() != l.sha256) {
			r.obj.Close()
			r = result{err: fmt.Errorf("the stored bytes of %s are of another version", f.ArtifactID)}
		}
		return r
	}
	if !p.remote() {
		r := open()
		return r.obj, r.err
	}
	done := make(chan result, 1)
	go func() { done <- open() }()
	t := time.NewTimer(openLimit)
	defer t.Stop()
	late := func() {
		go func() {
			if r := <-done; r.obj != nil {
				r.obj.Close()
			}
		}()
	}
	select {
	case r := <-done:
		return r.obj, r.err
	case <-ctx.Done():
		late()
		return nil, ctx.Err()
	case <-t.C:
		late()
		return nil, fmt.Errorf("%w: no answer within %s", storage.ErrUnavailable, openLimit)
	}
}

// guarded is the content of a file that has copies. Its caller, a
// storage.Object, calls it once at a time.
type guarded struct {
	m     *Manager
	ctx   context.Context
	f     file
	l     location
	obj   *storage.Object // nil after Close
	slow  bool            // may hang
	buf   []byte
	tried map[uuid.UUID]bool
}

func (g *guarded) Close() error {
	if g.obj == nil {
		return nil
	}
	err := g.obj.Close()
	g.obj = nil
	return err
}

// ReadAt returns all bytes that are asked for, from this place or another.
func (g *guarded) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if off >= g.l.size {
		return 0, io.EOF
	}
	var end error
	if left := g.l.size - off; int64(len(p)) > left {
		p, end = p[:left], io.EOF
	}
	for {
		if g.obj == nil {
			return 0, errors.New("the file is closed")
		}
		n, err := g.readAt(p, off)
		if n == len(p) && (err == nil || errors.Is(err, io.EOF)) {
			return n, end
		}
		if err == nil || errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		if g.ctx.Err() != nil || !g.other(err) {
			return 0, err
		}
	}
}

func (g *guarded) readAt(p []byte, off int64) (int, error) {
	if !g.slow {
		return g.obj.ReadAt(p, off)
	}
	if cap(g.buf) < len(p) {
		g.buf = make([]byte, len(p))
	}
	type result struct {
		n   int
		err error
	}
	// p belongs to the caller again after a timeout, and the buffer does not
	obj, buf, done := g.obj, g.buf[:len(p)], make(chan result, 1)
	go func() {
		n, err := obj.ReadAt(buf, off)
		done <- result{n, err}
	}()
	t := time.NewTimer(readLimit)
	defer t.Stop()
	abandon := func() {
		g.buf, g.obj = nil, nil
		go func() {
			<-done
			obj.Close()
		}()
	}
	select {
	case r := <-done:
		return copy(p, buf[:r.n]), r.err
	case <-g.ctx.Done():
		abandon()
		return 0, g.ctx.Err()
	case <-t.C:
		abandon()
		return 0, fmt.Errorf("%w: no answer within %s", storage.ErrUnavailable, readLimit)
	}
}

// other goes on with a place that was not tried yet.
func (g *guarded) other(cause error) bool {
	db := database.WithTenantScope(g.ctx, g.f.tenant)
	all, err := g.m.copyPlaces(db, g.f, &g.l)
	if err != nil {
		slog.ErrorContext(g.ctx, "the copies of a file could not be looked up", "component", "storage", "error", err)
		return false
	}
	if unreachable(cause) {
		g.m.zonesDown.failed(g.l.zone, readPause, readPause)
	}
	for _, c := range all {
		if g.tried[c.zone] {
			continue
		}
		g.tried[c.zone] = true
		p, err := g.m.zone(db, c.zone, c.revision)
		var obj *storage.Object
		if err == nil {
			obj, err = openWithin(g.ctx, g.f, p, &c)
		}
		if err != nil {
			slog.WarnContext(g.ctx, "a copy could not be read either", "component", "storage", "zone_id", c.zone, "storage_id", g.f.ArtifactID, "error", err)
			continue
		}
		g.m.noteCopyUse(g.ctx, g.l.zone, c.zone, cause)
		if g.obj != nil {
			g.obj.Close()
		}
		g.obj, g.slow, g.l.zone = obj, p.remote(), c.zone
		return true
	}
	return false
}

// adoptCopy makes the copy in the zone to the file itself. The former file
// becomes a copy if the zone copies to where it is, and is removed otherwise.
func (m *Manager) adoptCopy(ctx context.Context, f file, to *place) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, fileTimeout)
	defer cancel()
	l, err := locate(ctx, m.DB, f)
	if err != nil {
		return 0, err
	}
	if l == nil || l.zone == to.id {
		return 0, errChanged
	}
	var key string
	const which = ` FROM blob_copies WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND state = 'stored' AND generation = $5`
	err = m.DB.QueryRowContext(ctx, `SELECT object_key`+which, f.tenant, f.repo, f.ArtifactID, to.id, l.generation).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, errChanged
	}
	if err != nil {
		return 0, err
	}
	if err := to.check(ctx, f, key, l); err != nil {
		if !unreachable(err) && ctx.Err() == nil {
			m.badCopy(ctx, f, to.id, key)
		}
		return 0, fmt.Errorf("read the copy: %w", err)
	}
	err = m.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockFile(ctx, tx, f); err != nil {
			return err
		}
		if err := unchanged(ctx, tx, f, l); err != nil {
			return err
		}
		var same, here bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1`+which+` AND object_key = $6),
			EXISTS (SELECT 1 FROM repositories WHERE tenant_id = $1 AND repository_id = $2 AND COALESCE(zone_id, $7) = $4)`,
			f.tenant, f.repo, f.ArtifactID, to.id, l.generation, key, DefaultID).Scan(&same, &here); err != nil {
			return err
		}
		if !same {
			return errChanged
		}
		if !here {
			return errZoneChanged
		}
		_, err := m.setLocation(ctx, tx, f, l, location{zone: to.id, key: key, generation: uuid.New(), size: l.size, sha256: l.sha256, storedAt: l.storedAt}, true)
		return err
	})
	return l.size, err
}

// badCopy has a damaged or missing copy made again.
func (m *Manager) badCopy(ctx context.Context, f file, zone uuid.UUID, key string) {
	if err := m.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockFile(ctx, tx, f); err != nil {
			return err
		}
		done, err := tx.ExecContext(ctx, `UPDATE blob_copies SET state = 'waiting', object_key = '', generation = NULL, behind = false, waiting_since = now(), attempts = 0,
			next_attempt_at = now(), lease_until = NULL WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND object_key = $5`,
			f.tenant, f.repo, f.ArtifactID, zone, key)
		if err != nil {
			return err
		}
		if n, err := done.RowsAffected(); err != nil || n == 0 {
			return err
		}
		return m.displace(ctx, tx, &pending{id: uuid.New(), f: f, zone: zone, key: key, copy: true})
	}); err != nil {
		slog.ErrorContext(ctx, "a damaged copy could not be recorded", "component", "storage", "zone_id", zone, "error", err)
	}
}
