// Package zones keeps files in more than one place. Every repository belongs
// to a storage zone, and its files are written there and nowhere else.
//
// The zone Default is what the installation used before zones: its disks, or
// the bucket of its BLOB_ settings. Other zones are object stores, in which
// every file is encrypted and has a random name; folders that the server's
// administrator has approved, such as a network drive; and, when Default is a
// bucket, the servers' disks.
//
// The table blob_locations says where each file is. The rules that make this
// safe with several servers:
//
//   - Bytes are written before a row in blob_locations names them, and are
//     removed after no row names them any more. Meanwhile blob_pending names
//     them, so a server that stops leaves nothing behind.
//   - All changes to the rows of one file hold a lock on that file (lockFile).
//   - A file without a row was stored before zones. It is in Default.
//   - If a zone cannot be used, its files cannot be used, except for reading them
//     from a copy that the administrator has set up (copies.go). Nothing is
//     written elsewhere.
//
// Until the first zone is added nothing is recorded and files are written as
// before.
package zones

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/storage"
)

// DefaultID is the zone Default.
var DefaultID = uuid.MustParse("00000000-0000-0000-0000-000000000001")

// Kinds of zones.
const (
	KindDefault     = "default"
	KindDisk        = "disk"
	KindObjectStore = "object_store"
	KindFolder      = "folder"
)

// ErrNoRepository refuses a file for a repository that does not exist: nothing
// says where it may be stored.
var ErrNoRepository = errors.New("the repository does not exist any more")

// Refused is an error whose text is for the person who asked.
type Refused struct{ Message string }

func (r *Refused) Error() string { return r.Message }

func refuse(format string, args ...any) error { return &Refused{fmt.Sprintf(format, args...)} }

// Manager runs in every API server. It is the storage.Router and does the work
// in the background.
type Manager struct {
	DB     *sql.DB
	NodeID uuid.UUID
	// Default is the installation's own store.
	Default *storage.BlobStorage
	// Disk opens the store of the disk zone; nil when Default is on disk.
	Disk func() (*storage.BlobStorage, error)
	// DiskDir is the folder in which the disk zone's marker is.
	DiskDir string
	// Folders are the approved folders, and FolderStore opens the store in one.
	Folders     []Folder
	FolderStore func(dir string) (*storage.BlobStorage, error)
	Seal        Sealer
	// NoObjectStores, if set, is why object store zones cannot be added.
	NoObjectStores string
	// RecallCopies removes the copies of a repository from the replication
	// nodes and reports whether they are gone. It is called again until then.
	RecallCopies func(ctx context.Context, tenantID, repositoryID uuid.UUID, since time.Time) (bool, error)
	// RetireNode removes the copies on a storage node, and then the node. It is
	// called again until it says that this is done.
	RetireNode func(ctx context.Context, tenantID uuid.UUID, nodeID string) (bool, error)
	// OnMoved, if set, is told about each finished move.
	OnMoved func(ctx context.Context, m *Move)
	// OnLeft records that files may leave their zone as an exception. Without
	// a record there is no exception.
	OnLeft func(ctx context.Context, l Leaving) error
	// OnSameFile, if set, is told about a file of a confined zone that was
	// uploaded to another zone.
	OnSameFile func(ctx context.Context, s SameFile)

	// Intervals; zero: the defaults.
	PollEvery, MoveEvery, CopyEvery, SweepEvery, WriteLease, ReadGrace, ServerGone time.Duration

	zonesDown, targetsDown pauses   // zones that could not be read just now, and targets that could not be written
	copying                sync.Map // targets that RunCopies works on
	copyUse                sync.Map // zones whose files were read from a copy, and when that was noted

	mu   sync.Mutex
	open map[uuid.UUID]*place
}

func or(d, def time.Duration) time.Duration {
	if d != 0 {
		return d
	}
	return def
}

func (m *Manager) writeLease() time.Duration { return or(m.WriteLease, 10*time.Minute) }

// readGrace is how long a replaced or moved file stays in an object store for
// downloads that have begun. Files on disk stay readable while they are open.
func (m *Manager) readGrace() time.Duration { return or(m.ReadGrace, time.Hour) }

// place is an opened zone.
type place struct {
	id       uuid.UUID
	kind     string
	revision int64
	own      *storage.Own // Default, disk and folder
	store    storage.ObjectStore
	key      []byte
}

// remote: replaced files are kept for a while, for downloads that have begun.
// On a network drive not even an open file is safe from being deleted.
func (p *place) remote() bool {
	return p.own == nil || p.kind == KindFolder || p.own.Store() != nil
}

// Unavailable is returned for files in a zone that this server cannot open.
type Unavailable struct {
	Zone string
	Err  error
}

func (u *Unavailable) Error() string {
	return fmt.Sprintf("the storage zone %q cannot be used now: %v", u.Zone, u.Err)
}
func (u *Unavailable) Unwrap() []error { return []error{storage.ErrUnavailable, u.Err} }

func (m *Manager) defaultPlace() *place {
	own := m.Default.Own()
	return &place{id: DefaultID, kind: KindDefault, own: &own}
}

// zone opens a zone, or returns it as it was opened before, unless its
// connection has changed since.
func (m *Manager) zone(ctx context.Context, id uuid.UUID, revision int64) (*place, error) {
	if id == DefaultID {
		return m.defaultPlace(), nil
	}
	m.mu.Lock()
	p := m.open[id]
	m.mu.Unlock()
	if p != nil && p.revision >= revision {
		return p, nil
	}
	z, err := loadZone(ctx, m.DB, id)
	if err != nil {
		return nil, err
	}
	if p, err = m.openZone(ctx, z); err != nil {
		return nil, &Unavailable{z.Name, err}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.open == nil {
		m.open = map[uuid.UUID]*place{}
	}
	if cur := m.open[id]; cur != nil && cur.revision > p.revision {
		return cur, nil
	}
	m.open[id] = p
	return p, nil
}

func (m *Manager) diskMarker(id uuid.UUID) string {
	return filepath.Join(m.DiskDir, "disk-zone", ".storage-zone-"+id.String())
}

func (m *Manager) openZone(ctx context.Context, z *record) (*place, error) {
	p := &place{id: z.ID, kind: z.Kind, revision: z.revision}
	if z.Kind == KindDisk {
		if m.Disk == nil {
			return nil, errors.New("the zone Default is on this server's disk now, so there cannot be a second zone on it")
		}
		if _, err := os.Stat(m.diskMarker(z.ID)); err != nil {
			return nil, fmt.Errorf("this server does not see the disk of the zone: %w", err)
		}
		bs, err := m.Disk()
		if err != nil {
			return nil, err
		}
		own := bs.Own()
		p.own = &own
		return p, nil
	}
	if z.Kind == KindFolder {
		bs, err := m.folderStore(z)
		if err != nil {
			return nil, err
		}
		own := bs.Own()
		p.own = &own
		return p, nil
	}
	check, err := m.Seal.connection(z)
	if err != nil {
		return nil, err
	}
	if p.key, err = m.Seal.open(z.zoneKey); err != nil {
		return nil, fmt.Errorf("the key of the zone: %w", err)
	}
	// The connection outlives the request that opens it
	octx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	p.store, err = check.Open(octx)
	return p, err
}

// inTx runs fn in a transaction.
func (m *Manager) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := m.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// ServersNotReady lists the running servers that do not know zones: they run
// an older version, or have just started.
func (m *Manager) ServersNotReady(ctx context.Context) ([]string, error) {
	return m.hosts(ctx, `SELECT n.hostname `+runningServers+` AND NOT COALESCE(s.zones, false) ORDER BY 1`, m.serverGone())
}

func (m *Manager) serverGone() float64 { return or(m.ServerGone, 2*time.Minute).Seconds() }

func (m *Manager) register(ctx context.Context) error {
	host, _ := os.Hostname()
	ctx, cancel := context.WithTimeout(database.WithSystemScope(ctx), 20*time.Second)
	defer cancel()
	unseen, err := m.unseenZones(ctx)
	if err != nil {
		return err
	}
	_, err = m.DB.ExecContext(ctx, `INSERT INTO storage_servers (node_id, hostname, zones, copies, folders, unseen_zones) VALUES ($1, $2, true, true, $3, $4::uuid[])
		ON CONFLICT (node_id) DO UPDATE SET hostname = $2, zones = true, copies = true, folders = $3, unseen_zones = $4::uuid[], seen_at = now()`,
		m.NodeID, host, pq.Array(m.folderNames()), pq.Array(unseen))
	return err
}

// Start tells the other servers that this one knows zones. Call it before the
// server takes requests.
func (m *Manager) Start(ctx context.Context) error {
	if err := m.register(ctx); err != nil {
		return err
	}
	_, err := m.DB.ExecContext(database.WithSystemScope(ctx), `DELETE FROM storage_servers WHERE seen_at < now() - interval '1 day'`)
	return err
}

// every calls fn at once and then at every interval until ctx ends.
func every(ctx context.Context, interval time.Duration, what string, fn func(context.Context) error) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := fn(ctx); err != nil && ctx.Err() == nil {
			slog.ErrorContext(ctx, what+" failed", "component", "storage", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Run moves and copies files between zones until ctx ends. Every server runs
// it: each move and copy is worked on by one server at a time, and another goes
// on if it stops.
func (m *Manager) Run(ctx context.Context) {
	ctx = database.WithSystemScope(ctx)
	go every(ctx, or(m.PollEvery, time.Minute), "storage server registration", m.register)
	// A target that hangs holds up only its own copies: the others go on
	go every(ctx, or(m.CopyEvery, 3*time.Second), "copying between storage zones", func(ctx context.Context) error {
		go func() {
			if err := m.RunCopies(ctx); err != nil && ctx.Err() == nil {
				slog.ErrorContext(ctx, "copying between storage zones failed", "component", "storage", "error", err)
			}
		}()
		return nil
	})
	every(ctx, or(m.MoveEvery, 5*time.Second), "move between storage zones", m.RunMoves)
}

// RunMaintenance does what one server at a time should do, until ctx ends.
func (m *Manager) RunMaintenance(ctx context.Context) {
	ctx = database.WithSystemScope(ctx)
	go every(ctx, time.Minute, "taking over the connected object store", m.ConvertConnection)
	go every(ctx, or(m.MoveEvery, 30*time.Second), "recording of stored files", m.RecordOldFiles)
	go every(ctx, or(m.CopyEvery, 15*time.Second), "comparing copies", m.SyncCopies)
	go every(ctx, or(m.CopyEvery, 30*time.Second), "replacing storage nodes by zones", m.FinishNodes)
	go every(ctx, time.Minute, "counting of copies", m.measureCopies)
	go every(ctx, or(m.CopyEvery, 15*time.Second), "check of stored files", m.RunChecks)
	every(ctx, or(m.SweepEvery, 30*time.Second), "removal of replaced files", m.Sweep)
}
