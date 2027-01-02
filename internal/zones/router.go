package zones

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"regexp"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/storage"
)

var _ storage.Router = (*Manager)(nil)

// file is a BlobKey with its IDs.
type file struct {
	storage.BlobKey
	tenant, repo uuid.UUID
}

func parse(k storage.BlobKey) (f file, err error) {
	f.BlobKey = k
	if f.tenant, err = uuid.Parse(k.TenantID); err != nil {
		return f, fmt.Errorf("tenant of a stored file: %w", err)
	}
	if f.repo, err = uuid.Parse(k.RepositoryID); err != nil {
		return f, fmt.Errorf("repository of a stored file: %w", err)
	}
	return f, nil
}

// at is the key of the file in a store of the installation itself.
func (f file) at(objectKey string) storage.BlobKey {
	return storage.BlobKey{TenantID: f.TenantID, RepositoryID: f.RepositoryID, ArtifactID: objectKey}
}

// lockFile makes changes to the rows of one file wait for each other until the
// transaction ends.
func lockFile(ctx context.Context, tx *sql.Tx, f file) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "blob:"+f.TenantID+"/"+f.RepositoryID+"/"+f.ArtifactID)
	return err
}

// location is a row of blob_locations.
type location struct {
	zone       uuid.UUID
	revision   int64 // of the zone
	key        string
	generation uuid.UUID
	size       int64
	sha256     string
	storedAt   time.Time
	copied     bool // there is a copy of this version in another zone
	isCopy     bool // this is one
}

func locate(ctx context.Context, q execer, f file) (*location, error) {
	var l location
	err := q.QueryRowContext(ctx, `
		SELECT l.zone_id, z.revision, l.object_key, l.generation, l.size, l.sha256, l.stored_at,
			EXISTS (SELECT 1 FROM blob_copies c WHERE c.tenant_id = $1 AND c.repository_id = $2 AND c.storage_id = $3 AND c.state = 'stored' AND c.generation = l.generation)
		FROM blob_locations l JOIN storage_zones z ON z.zone_id = l.zone_id
		WHERE l.tenant_id = $1 AND l.repository_id = $2 AND l.storage_id = $3`, f.tenant, f.repo, f.ArtifactID).
		Scan(&l.zone, &l.revision, &l.key, &l.generation, &l.size, &l.sha256, &l.storedAt, &l.copied)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up a stored file: %w", err)
	}
	return &l, nil
}

// usualKeyClaimed reports whether the bytes in Default under the usual key of a
// file are being written or removed. Without a row in blob_locations they are
// then not a file.
func usualKeyClaimed(ctx context.Context, q execer, f file) (claimed bool, err error) {
	if err = q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM blob_pending
		WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND object_key = $3)`,
		f.tenant, f.repo, f.ArtifactID, DefaultID).Scan(&claimed); err != nil {
		return false, fmt.Errorf("look up a stored file: %w", err)
	}
	return claimed, nil
}

// target is where a new file of a repository goes.
type target struct {
	zone       uuid.UUID
	kind       string
	confined   bool
	revision   int64
	unrecorded bool // the repository may have files without a row
	known      bool // this file has a row, or will have
	zones      bool // there are zones besides Default
	noRepo     bool
}

// asBefore: no zones are in use, and nothing is recorded about the file.
func (t target) asBefore() bool { return !t.zones && (t.noRepo || t.unrecorded && !t.known) }

const zonesInUse = `EXISTS (SELECT 1 FROM storage_zones WHERE kind <> 'default')`

func (m *Manager) target(ctx context.Context, f file) (target, error) {
	var t target
	err := m.DB.QueryRowContext(ctx, `
		SELECT z.zone_id, z.kind, z.confined, z.revision, r.unrecorded_files, `+zonesInUse+`,
			EXISTS (SELECT 1 FROM blob_locations l WHERE l.tenant_id = $1 AND l.repository_id = $2 AND l.storage_id = $3)
			OR EXISTS (SELECT 1 FROM blob_pending p WHERE p.tenant_id = $1 AND p.repository_id = $2 AND p.storage_id = $3)
		FROM repositories r JOIN storage_zones z ON z.zone_id = COALESCE(r.zone_id, $4)
		WHERE r.tenant_id = $1 AND r.repository_id = $2`, f.tenant, f.repo, f.ArtifactID, DefaultID).
		Scan(&t.zone, &t.kind, &t.confined, &t.revision, &t.unrecorded, &t.zones, &t.known)
	if errors.Is(err, sql.ErrNoRows) {
		// Files of a product, such as its technical documentation, are not in
		// a repository. They are in Default
		t = target{zone: DefaultID, kind: KindDefault, unrecorded: true}
		err = m.DB.QueryRowContext(ctx, `SELECT z.confined, z.revision, `+zonesInUse+`,
				NOT EXISTS (SELECT 1 FROM products WHERE tenant_id = $1 AND product_id = $2),
				EXISTS (SELECT 1 FROM blob_locations l WHERE l.tenant_id = $1 AND l.repository_id = $2 AND l.storage_id = $3)
				OR EXISTS (SELECT 1 FROM blob_pending p WHERE p.tenant_id = $1 AND p.repository_id = $2 AND p.storage_id = $3)
			FROM storage_zones z WHERE z.zone_id = $4`, f.tenant, f.repo, f.ArtifactID, DefaultID).
			Scan(&t.confined, &t.revision, &t.zones, &t.noRepo, &t.known)
	}
	if err != nil {
		return t, fmt.Errorf("look up the storage zone: %w", err)
	}
	return t, nil
}

// Active reports whether there are zones besides Default.
func (m *Manager) Active(ctx context.Context) (on bool, err error) {
	err = m.DB.QueryRowContext(ctx, `SELECT `+zonesInUse).Scan(&on)
	return on, err
}

// pending is a row of blob_pending.
type pending struct {
	id   uuid.UUID
	f    file
	zone uuid.UUID
	key  string
	copy bool // of a file in another zone
}

// spareKey names a file in a store of the installation itself while its usual
// key, the storage ID, is still taken by an older version of the file.
var spareKey = regexp.MustCompile(`~z[0-9a-f]{16}$`)

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails
	return hex.EncodeToString(b)
}

// claim chooses the key for new bytes and writes it down before they exist.
func (m *Manager) claim(ctx context.Context, f file, p *place, expect *location) (*pending, error) {
	n := &pending{id: uuid.New(), f: f, zone: p.id}
	return n, m.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockFile(ctx, tx, f); err != nil {
			return err
		}
		if expect != nil {
			// Before anything is written: a newer version may have the usual
			// key by now, and old bytes would replace it. From here on the
			// claim makes writers take another key
			if err := unchanged(ctx, tx, f, expect); err != nil {
				return err
			}
		}
		if p.own == nil {
			r := randomHex(16)
			n.key = "files/" + r[:2] + "/" + r
		} else if p.kind == KindFolder {
			n.key = "f" + randomHex(16) // servers on a network drive cannot lock a file for each other
		} else {
			// An existing file under its usual key is replaced in place,
			// which these stores do in one step
			var taken bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM blob_pending
				WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND object_key = $3)
				OR EXISTS (SELECT 1 FROM blob_copies
				WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 AND object_key = $3)`,
				f.tenant, f.repo, f.ArtifactID, p.id).Scan(&taken); err != nil {
				return err
			}
			if n.key = f.ArtifactID; taken {
				n.key += "~z" + randomHex(8)
			}
		}
		return insertPending(ctx, tx, n, "writing", m.writeLease())
	})
}

func insertPending(ctx context.Context, tx *sql.Tx, p *pending, state string, due time.Duration) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO blob_pending (pending_id, tenant_id, repository_id, storage_id, zone_id, object_key, state, due_at, is_copy)
		VALUES ($1, $2, $3, $4, $5, $6, $7, now() + $8 * interval '1 second', $9)`,
		p.id, p.f.tenant, p.f.repo, p.f.ArtifactID, p.zone, p.key, state, due.Seconds(), p.copy)
	return err
}

// keep renews the claim while the bytes are being written.
func (m *Manager) keep(ctx context.Context, p *pending) (stop func()) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	go func() {
		t := time.NewTicker(m.writeLease() / 5)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := m.DB.ExecContext(ctx, `UPDATE blob_pending SET due_at = now() + $2 * interval '1 second'
					WHERE pending_id = $1 AND state = 'writing'`, p.id, m.writeLease().Seconds()); err != nil && ctx.Err() == nil {
					slog.WarnContext(ctx, "a running upload could not be recorded", "component", "storage", "error", err)
				}
			}
		}
	}()
	return cancel
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// write stores the bytes under a claimed key.
func (p *place) write(ctx context.Context, f file, key string, r io.Reader) (storage.PutResult, error) {
	if p.own != nil {
		return p.own.Put(ctx, f.at(key), r)
	}
	h := sha256.New()
	cr := &countReader{r: io.TeeReader(r, h)}
	sealed, err := seal(p.key, f.BlobKey, key, cr)
	if err != nil {
		return storage.PutResult{}, fmt.Errorf("encrypt the file for its storage zone: %w", err)
	}
	if err := p.store.Put(ctx, key, sealed); err != nil {
		return storage.PutResult{}, fmt.Errorf("store blob: %w", err)
	}
	return storage.PutResult{Size: cr.n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

func (p *place) read(ctx context.Context, f file, l *location) (*storage.Object, error) {
	if p.own != nil {
		return p.own.Open(ctx, f.at(l.key))
	}
	src, err := unseal(ctx, p.store, p.key, f.BlobKey, l.key, l.size)
	if err != nil {
		return nil, err
	}
	return storage.NewObject(f.ArtifactID, l.size, l.sha256, l.storedAt, src), nil
}

func (p *place) remove(ctx context.Context, f file, key string) error {
	if p.own != nil {
		return p.own.Delete(ctx, f.at(key))
	}
	if err := p.store.Delete(ctx, key); err != nil && !errors.Is(err, storage.ErrObjectNotFound) {
		return err
	}
	return nil
}

// errChanged: the file was written, deleted or moved meanwhile.
var errChanged = errors.New("the file has changed meanwhile")

// commit makes the row name the new bytes and returns the old ones, if they
// are to be removed. With expect, only if the file is still that version and
// nobody is writing it.
func (m *Manager) commit(ctx context.Context, p *pending, res storage.PutResult, expect *location) (*pending, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	var old *pending
	err := m.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockFile(ctx, tx, p.f); err != nil {
			return err
		}
		done, err := tx.ExecContext(ctx, `DELETE FROM blob_pending WHERE pending_id = $1 AND state = 'writing'`, p.id)
		if err != nil {
			return err
		}
		if n, err := done.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return errChanged // the repository was deleted, or this server was too slow
		}
		cur, err := locate(ctx, tx, p.f)
		if err != nil {
			return err
		}
		storedAt := time.Now().UTC()
		if expect != nil {
			if err := unchanged(ctx, tx, p.f, expect); err != nil {
				return err
			}
			storedAt = cur.storedAt
		}
		old, err = m.setLocation(ctx, tx, p.f, cur, location{zone: p.zone, key: p.key, generation: uuid.New(), size: res.Size, sha256: res.SHA256, storedAt: storedAt}, expect != nil)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("record a stored file: %w", err)
	}
	return old, nil
}

// unchanged returns errChanged unless the file is still the version expect and
// nobody is writing it; somebody who copies it does not matter. The caller
// holds the lock of the file.
func unchanged(ctx context.Context, tx *sql.Tx, f file, expect *location) error {
	var same bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM blob_locations
			WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND generation = $4)
		AND NOT EXISTS (SELECT 1 FROM blob_pending
			WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND state = 'writing' AND NOT is_copy)`,
		f.tenant, f.repo, f.ArtifactID, expect.generation).Scan(&same)
	if err == nil && !same {
		return errChanged
	}
	return err
}

func upsert(ctx context.Context, tx *sql.Tx, f file, l location) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO blob_locations AS l (tenant_id, repository_id, storage_id, zone_id, object_key, generation, size, sha256, stored_at, zone_since)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
		ON CONFLICT (tenant_id, repository_id, storage_id) DO UPDATE SET zone_id = $4, object_key = $5, generation = $6, size = $7, sha256 = $8, stored_at = $9,
			zone_since = CASE WHEN l.zone_id <> $4 THEN now() WHEN l.stored_at = $9 AND l.sha256 = $8 THEN l.zone_since ELSE $9 END`,
		f.tenant, f.repo, f.ArtifactID, l.zone, l.key, l.generation, l.size, l.sha256, l.storedAt)
	return err
}

// displace has old bytes removed, after a while if downloads may read them.
func (m *Manager) displace(ctx context.Context, tx *sql.Tx, old *pending) error {
	grace := m.readGrace()
	if old.zone == DefaultID && m.Default.ObjectStore() == nil {
		grace = 0
	} else if old.zone != DefaultID {
		var kind string
		if err := tx.QueryRowContext(ctx, `SELECT kind FROM storage_zones WHERE zone_id = $1`, old.zone).Scan(&kind); err != nil {
			return err
		}
		if kind == KindDisk {
			grace = 0
		}
	}
	return insertPending(ctx, tx, old, "removing", grace)
}

// Put implements storage.Router.
func (m *Manager) Put(ctx context.Context, k storage.BlobKey, r io.Reader) (_ storage.PutResult, _ bool, err error) {
	defer func() { storage.NoteOutage(ctx, err) }()
	f, err := parse(k)
	if err != nil {
		return storage.PutResult{}, false, err
	}
	db := database.WithTenantScope(ctx, f.tenant)
	t, err := m.target(db, f)
	if err != nil {
		return storage.PutResult{}, false, err
	}
	copied := t.kind == KindDefault && !t.confined
	if t.asBefore() {
		res, err := m.defaultPlace().own.Put(ctx, k, r)
		if err != nil {
			return res, false, err
		}
		// The first zone may have been added meanwhile
		if on, err := m.Active(db); err != nil || !on {
			return res, copied && err == nil, err
		}
		return res, copied, m.adopt(db, f)
	}
	if t.noRepo {
		return storage.PutResult{}, false, ErrNoRepository
	}
	if t.unrecorded && !t.known {
		if err := m.record(db, f); err != nil {
			return storage.PutResult{}, false, err
		}
	}
	for {
		p, err := m.zone(db, t.zone, t.revision)
		if err != nil {
			return storage.PutResult{}, false, err
		}
		res, err := m.store(ctx, db, f, p, r, nil, nil)
		if !errors.Is(err, errZoneChanged) {
			return res, t.kind == KindDefault && !t.confined, err
		}
		if t, err = m.target(db, f); err != nil {
			return storage.PutResult{}, false, err
		}
	}
}

// errZoneChanged: the repository was given another zone just now. Nothing was
// read or written yet.
var errZoneChanged = errors.New("the repository has another storage zone now")

// stillHere checks the zone of the repository after a claim was written down.
// Whoever changes the zone looks for claims afterwards, so either this sees
// the new zone, or the move sees the claim and waits for it.
func (m *Manager) stillHere(ctx context.Context, f file, p *place) error {
	var now uuid.UUID
	err := m.DB.QueryRowContext(ctx, `SELECT COALESCE(zone_id, $3) FROM repositories WHERE tenant_id = $1 AND repository_id = $2
		UNION ALL SELECT $3 FROM products WHERE tenant_id = $1 AND product_id = $2`, f.tenant, f.repo, DefaultID).Scan(&now)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNoRepository
	case err == nil && now != p.id:
		return errZoneChanged
	}
	return err
}

// store writes a file to a zone: claim, bytes, row. See commit about expect.
// check, if set, may refuse the bytes before the row names them.
func (m *Manager) store(ctx, db context.Context, f file, p *place, r io.Reader, expect *location, check func(*pending, storage.PutResult) error) (storage.PutResult, error) {
	n, err := m.claim(db, f, p, expect)
	if err != nil {
		return storage.PutResult{}, fmt.Errorf("record an upload: %w", err)
	}
	if err := m.stillHere(db, f, p); err != nil {
		m.abandon(db, n)
		return storage.PutResult{}, err
	}
	stop := m.keep(db, n)
	defer stop()
	res, err := p.write(ctx, f, n.key, r)
	if err == nil && check != nil {
		err = check(n, res)
	}
	var old *pending
	if err == nil {
		old, err = m.commit(db, n, res, expect)
	}
	if err != nil {
		stop()
		m.abandon(db, n)
		return storage.PutResult{}, err
	}
	if old != nil && !p.remote() && old.zone == p.id {
		// On this disk; otherwise Sweep does it when it is due
		m.removeQuietly(db, old)
	}
	return res, nil
}

// abandon removes the bytes of a write that failed.
func (m *Manager) abandon(db context.Context, p *pending) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(db), time.Minute)
	defer cancel()
	err := m.inTx(ctx, func(tx *sql.Tx) error {
		// The row may be gone: this server was too slow, or the row in
		// blob_locations was written although an error came back. remove
		// finds out
		if err := lockFile(ctx, tx, p.f); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM blob_pending WHERE pending_id = $1`, p.id); err != nil {
			return err
		}
		return insertPending(ctx, tx, p, "removing", 0)
	})
	if err != nil {
		slog.WarnContext(ctx, "a failed upload is removed later", "component", "storage", "error", err)
		return
	}
	m.removeQuietly(ctx, p)
}

func (m *Manager) removeQuietly(db context.Context, p *pending) {
	if err := m.remove(db, p); err != nil {
		slog.WarnContext(db, "stored bytes not removed yet, will try again", "component", "storage", "zone_id", p.zone, "error", err)
	}
}

// open files and their descriptions

// find calls fn with the place of a file, again if the file was moved or
// replaced while fn looked for it. With copies, fn gets the places of copies
// if it fails for the file itself.
func (m *Manager) find(ctx context.Context, k storage.BlobKey, copies bool, fn func(f file, p *place, l *location) error) (err error) {
	defer func() { storage.NoteOutage(ctx, err) }()
	f, err := parse(k)
	if err != nil {
		return err
	}
	db := database.WithTenantScope(ctx, f.tenant)
	var last *location
	var failed error
	for try := 0; ; try++ {
		l, err := locate(db, m.DB, f)
		if err != nil {
			return err
		}
		// orCopy is for a failure that is not because the file has changed
		orCopy := func(err error) error {
			if err == nil || !copies || l == nil || !l.copied || ctx.Err() != nil {
				return err
			}
			if unreachable(err) {
				m.zonesDown.failed(l.zone, readPause, readPause)
			}
			if m.fromCopies(ctx, db, f, l, err, fn) {
				return nil
			}
			return err
		}
		if try > 0 && (l == nil) == (last == nil) && (l == nil || l.generation == last.generation) {
			if missing(failed) {
				failed = fmt.Errorf("%w: %s", storage.ErrBlobNotFound, k.ArtifactID)
			}
			return orCopy(failed)
		}
		if try == 0 && l != nil && m.zonesDown.paused(l.zone) && orCopy(errZonePaused) == nil {
			return nil
		}
		last = l
		at, p := l, m.defaultPlace()
		if l == nil {
			// From before zones, unless these bytes are on their way out or an
			// upload that is not finished. remove deletes the bytes first and the
			// row last, so this cannot miss them
			if claimed, err := usualKeyClaimed(db, m.DB, f); err != nil {
				return err
			} else if claimed {
				return fmt.Errorf("%w: %s", storage.ErrBlobNotFound, k.ArtifactID)
			}
			at = &location{zone: DefaultID, key: f.ArtifactID}
		} else if p, err = m.zone(db, l.zone, l.revision); err != nil {
			return orCopy(err)
		}
		// Old bytes are removed part by part, so any failure can mean that the
		// file is somewhere else by now
		if failed = fn(f, p, at); failed == nil || ctx.Err() != nil || storage.StoreUnavailable(failed) || try > 3 {
			return orCopy(failed)
		}
	}
}

func missing(err error) bool {
	return errors.Is(err, storage.ErrBlobNotFound) || errors.Is(err, storage.ErrObjectNotFound) || errors.Is(err, fs.ErrNotExist)
}

// Open implements storage.Router.
func (m *Manager) Open(ctx context.Context, k storage.BlobKey) (obj *storage.Object, err error) {
	err = m.find(ctx, k, true, func(f file, p *place, l *location) (err error) {
		if !l.copied && !l.isCopy {
			obj, err = p.read(ctx, f, l)
			return err
		}
		obj, err = m.openGuarded(ctx, f, p, l)
		return err
	})
	return obj, err
}

// Stat implements storage.Router.
func (m *Manager) Stat(ctx context.Context, k storage.BlobKey) (meta *storage.BlobMetadata, err error) {
	err = m.find(ctx, k, true, func(f file, p *place, l *location) (err error) {
		if p.own == nil || l.isCopy {
			meta = &storage.BlobMetadata{OriginalSize: int(l.size), Checksum: l.sha256, UploadedAt: l.storedAt, Format: storage.FormatObject}
		} else if err = limited(ctx, l.copied && p.remote(), openLimit, func() (err error) {
			meta, err = p.own.Stat(ctx, f.at(l.key))
			return err
		}); err != nil {
			return err
		}
		meta.ArtifactID = k.ArtifactID
		return nil
	})
	return meta, err
}

// Verify implements storage.Router.
func (m *Manager) Verify(ctx context.Context, k storage.BlobKey) (ok bool, bad []int, err error) {
	err = m.find(ctx, k, false, func(f file, p *place, l *location) (err error) {
		if p.own != nil {
			ok, bad, err = p.own.Verify(ctx, f.at(l.key))
			return err
		}
		obj, err := p.read(ctx, f, l)
		if errors.Is(err, errNotSealed) {
			ok, bad = false, []int{0}
			return nil
		}
		if err != nil {
			return err
		}
		defer obj.Close()
		if _, err := io.Copy(io.Discard, obj); storage.StoreUnavailable(err) {
			return err // says nothing about the file
		} else if err != nil {
			ok, bad = false, []int{0}
			return nil
		}
		ok, bad = true, nil
		return nil
	})
	return ok, bad, err
}

// files without a row

// record writes down a file from before zones.
func (m *Manager) record(db context.Context, f file) error {
	return m.recordFile(db, f, false)
}

// adopt writes down a file that this server has just written as before while
// the first zone was being added.
func (m *Manager) adopt(db context.Context, f file) error {
	if err := m.recordFile(db, f, true); err != nil {
		return err
	}
	// The repository may even have moved already
	if err := m.stillHere(db, f, m.defaultPlace()); !errors.Is(err, errZoneChanged) {
		return err
	}
	_, err := m.DB.ExecContext(db, `
		INSERT INTO zone_moves (tenant_id, repository_id, repository_name, from_zone, to_zone, from_name, to_name)
		SELECT r.tenant_id, r.repository_id, r.name, d.zone_id, z.zone_id, d.name, z.name
		FROM repositories r JOIN storage_zones z ON z.zone_id = r.zone_id JOIN storage_zones d ON d.zone_id = $3
		WHERE r.tenant_id = $1 AND r.repository_id = $2 ON CONFLICT DO NOTHING`, f.tenant, f.repo, DefaultID)
	return err
}

func (m *Manager) recordFile(db context.Context, f file, replace bool) error {
	db, cancel := context.WithTimeout(context.WithoutCancel(db), 2*time.Minute)
	defer cancel()
	own := m.defaultPlace().own
	meta, err := own.Stat(db, f.BlobKey)
	if missing(err) && !replace {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look at a stored file: %w", err)
	}
	l := location{zone: DefaultID, key: f.ArtifactID, generation: uuid.New(), size: int64(meta.OriginalSize), sha256: meta.Checksum, storedAt: meta.UploadedAt}
	written := false
	err = m.inTx(db, func(tx *sql.Tx) error {
		if err := lockFile(db, tx, f); err != nil {
			return err
		}
		cur, err := locate(db, tx, f)
		if err != nil {
			return err
		}
		busy, err := usualKeyClaimed(db, tx, f)
		if err != nil {
			return err
		}
		if replace {
			if busy {
				return errChanged
			}
		} else if cur != nil || busy {
			return nil
		}
		written = true
		_, err = m.setLocation(db, tx, f, cur, l, true)
		return err
	})
	if err != nil || !written {
		return err
	}
	// Deleted since it was looked at?
	if _, err := own.Stat(db, f.BlobKey); missing(err) {
		if _, err := m.DB.ExecContext(db, `DELETE FROM blob_locations WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND generation = $4`,
			f.tenant, f.repo, f.ArtifactID, l.generation); err != nil {
			return err
		}
		if err := m.settle(db, f); err != nil {
			return err
		}
		if replace {
			return errChanged
		}
	}
	return nil
}
