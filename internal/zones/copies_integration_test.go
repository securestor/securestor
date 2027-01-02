package zones

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/storage"
)

// drives are approved folders on drives of their own.
type drives map[string]string

func newDrives(t *testing.T, names ...string) drives {
	t.Helper()
	d := drives{}
	for _, name := range names {
		d[name] = filepath.Join(t.TempDir(), name)
		must(t, os.Mkdir(d[name], 0o755))
	}
	return d
}

func (d drives) server(t *testing.T, db *sql.DB, dir string) *Manager {
	t.Helper()
	m := newServer(t, db, dir, nil)
	for name, path := range d {
		m.Folders = append(m.Folders, Folder{name, path})
	}
	m.FolderStore = func(dir string) (*storage.BlobStorage, error) {
		return storage.InFolder(storage.StorageConfig{DataShards: 2, ParityShards: 1}, dir)
	}
	must(t, m.Start(context.Background()))
	_, err := db.Exec(`INSERT INTO cluster_nodes (node_id, hostname, last_heartbeat) VALUES ($1, $2, now())`, m.NodeID, "host-"+m.NodeID.String())
	must(t, err)
	return m
}

func (d drives) zone(t *testing.T, m *Manager, name string, confined bool) uuid.UUID {
	t.Helper()
	id, _, err := m.Create(context.Background(), Input{Name: ptr("Drive " + name), Kind: KindFolder, Folder: name, Confined: &confined, AllTenants: ptr(true)})
	must(t, err)
	return id
}

// copiesOn counts the copies and the files themselves on a drive.
func copiesOn(t *testing.T, drive string) (copies, files int) {
	t.Helper()
	zones, err := filepath.Glob(filepath.Join(drive, zoneFolderPrefix+"*"))
	must(t, err)
	for _, z := range zones {
		found, err := filepath.Glob(filepath.Join(z, "*-*-*-*-*", "*-*-*-*-*", "*"))
		must(t, err)
		for _, f := range found {
			rel, err := filepath.Rel(z, f)
			must(t, err)
			if left := countFiles(t, f); left == 0 {
				continue // an empty folder
			}
			if IsCopy(filepath.ToSlash(rel)) {
				copies++
			} else {
				files++
			}
		}
	}
	return copies, files
}

// due has everything that waits for its time done now.
func due(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{`UPDATE zone_copying SET check_due_at = now(), paused_until = NULL`, `UPDATE blob_copies SET next_attempt_at = now() WHERE state = 'waiting'`} {
		_, err := db.Exec(q)
		must(t, err)
	}
}

// makeCopies works until no copy is waiting and nothing is to be removed.
func makeCopies(t *testing.T, db *sql.DB, servers ...*Manager) {
	t.Helper()
	ctx := context.Background()
	for i := range 100 {
		m := servers[i%len(servers)]
		due(t, db)
		must(t, m.RecordOldFiles(ctx))
		must(t, m.CheckCopies(ctx))
		must(t, m.RunCopies(ctx))
		must(t, m.Sweep(ctx))
		if i > 0 && rows(t, db, `SELECT (SELECT count(*) FROM blob_copies WHERE state = 'waiting') + (SELECT count(*) FROM blob_pending)`) == 0 {
			return
		}
	}
	var why sql.NullString
	_ = db.QueryRow(`SELECT string_agg(last_error, '; ') FROM (SELECT last_error FROM blob_copies WHERE state = 'waiting' UNION SELECT last_error FROM blob_pending UNION SELECT last_error FROM zone_copying) e`).Scan(&why)
	t.Fatalf("the copies are not finished: %s", why.String)
}

func copyOf(t *testing.T, m *Manager, k storage.BlobKey, zone uuid.UUID) ([]byte, string, error) {
	t.Helper()
	ctx := database.WithSystemScope(context.Background())
	f, err := parse(k)
	must(t, err)
	var l location
	var key, sum sql.NullString
	var size sql.NullInt64
	if err := m.DB.QueryRowContext(ctx, `SELECT b.object_key, b.size, b.sha256 FROM blob_copies b WHERE `+ofFile+` AND b.zone_id = $4`, f.tenant, f.repo, f.ArtifactID, zone).
		Scan(&key, &size, &sum); err != nil {
		return nil, "", err
	}
	l.key, l.size, l.sha256 = key.String, size.Int64, sum.String
	p, err := m.zone(ctx, zone, 1)
	if err != nil {
		return nil, "", err
	}
	obj, err := p.read(ctx, f, &l)
	if err != nil {
		return nil, "", err
	}
	defer obj.Close()
	data, err := io.ReadAll(obj)
	return data, l.key, err
}

func wantCopy(t *testing.T, m *Manager, k storage.BlobKey, zone uuid.UUID, data []byte) (key string) {
	t.Helper()
	got, key, err := copyOf(t, m, k, zone)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("copy of %s: %d bytes, %v; want %d", k.ArtifactID, len(got), err, len(data))
	}
	return key
}

func wantCopies(t *testing.T, drive string, want int) {
	t.Helper()
	if n, _ := copiesOn(t, drive); n != want {
		t.Fatalf("%d copies on the drive, want %d", n, want)
	}
}

func TestIntegrationCopies(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	d := newDrives(t, "nas")
	m := d.server(t, db, t.TempDir())
	r, never := newRepo(t, db), newRepo(t, db)
	_, err := db.Exec(`UPDATE repositories SET copy_policy = 'never' WHERE repository_id = $1`, never.id)
	must(t, err)
	before, data := random(200_000), random(300_000)
	put(t, m, r.key("from-before"), before)
	put(t, m, never.key("x"), []byte("x"))
	nas := d.zone(t, m, "nas", false)

	// Every server has to know copies
	_, err = db.Exec(`UPDATE storage_servers SET copies = false`)
	must(t, err)
	wantRefused(t, m.SetCopies(ctx, DefaultID, []uuid.UUID{nas}, "admin"), "must run this version")
	must(t, m.register(ctx))
	if err := m.SetCopies(ctx, DefaultID, []uuid.UUID{uuid.New()}, "admin"); !errors.Is(err, ErrNoZone) {
		t.Errorf("a target that does not exist: %v", err)
	}
	wantRefused(t, m.SetCopies(ctx, nas, []uuid.UUID{DefaultID}, "admin"), "cannot hold copies")
	must(t, m.SetCopies(ctx, DefaultID, []uuid.UUID{nas}, "admin"))
	must(t, m.SetCopies(ctx, DefaultID, []uuid.UUID{nas}, "admin")) // again

	// A new file waits for its copy from the moment it is stored, before the old ones
	put(t, m, r.key("new"), data)
	if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE storage_id = 'new' AND state = 'waiting' AND NOT backfill`); n != 1 {
		t.Fatalf("%d copies are waiting for the new file", n)
	}
	must(t, m.Staging(r.tenant, r.id).Put(ctx, "u_1/part", strings.NewReader("unfinished")))
	makeCopies(t, db, m)
	wantCopy(t, m, r.key("new"), nas, data)
	wantCopy(t, m, r.key("from-before"), nas, before)
	wantCopies(t, d["nas"], 2)
	if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE backfill`); n != 1 {
		t.Errorf("%d copies of old files", n)
	}

	// The same content again needs no copy; another one replaces it, and the
	// old copy stays until then
	first := wantCopy(t, m, r.key("new"), nas, data)
	put(t, m, r.key("new"), data)
	if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE state = 'waiting'`); n != 0 {
		t.Errorf("%d copies waiting for the same content", n)
	}
	put(t, m, r.key("new"), before)
	wantCopy(t, m, r.key("new"), nas, data)
	makeCopies(t, db, m)
	if second := wantCopy(t, m, r.key("new"), nas, before); second == first {
		t.Error("the copy was replaced in place")
	}
	wantCopies(t, d["nas"], 2)
	want(t, m, r.key("new"), before)

	// Turned off: no new copies, the others stay; a changed file loses its copy
	_, err = db.Exec(`INSERT INTO tenant_replication_config (tenant_id, enable_replication_default) VALUES ($1, false)
		ON CONFLICT (tenant_id) DO UPDATE SET enable_replication_default = false`, r.tenant)
	must(t, err)
	put(t, m, r.key("while-off"), []byte("no copy"))
	put(t, m, r.key("new"), data)
	makeCopies(t, db, m)
	wantCopies(t, d["nas"], 1)
	wantCopy(t, m, r.key("from-before"), nas, before)
	_, err = db.Exec(`UPDATE tenant_replication_config SET enable_replication_default = true WHERE tenant_id = $1`, r.tenant)
	must(t, err)
	makeCopies(t, db, m)
	wantCopies(t, d["nas"], 3)

	// A copy goes with its file
	must(t, m.Default.DeleteBlob(ctx, r.tenant, r.id, "new"))
	wantCopies(t, d["nas"], 2)

	// After a restore of the database copies are looked at again
	must(t, AfterRestore(ctx, db))
	key := ""
	must(t, db.QueryRow(`SELECT object_key FROM blob_copies WHERE storage_id = 'from-before'`).Scan(&key))
	lost, err := filepath.Glob(filepath.Join(d["nas"], "*", r.tenant.String(), r.id.String(), key))
	must(t, err)
	if len(lost) != 1 {
		t.Fatalf("the copy is at %v", lost)
	}
	must(t, os.RemoveAll(lost[0]))
	kept := ""
	must(t, db.QueryRow(`SELECT object_key FROM blob_copies WHERE storage_id = 'while-off'`).Scan(&kept))
	makeCopies(t, db, m)
	if now := wantCopy(t, m, r.key("from-before"), nas, before); now == key {
		t.Error("the lost copy was not made again")
	}
	if now := wantCopy(t, m, r.key("while-off"), nas, []byte("no copy")); now != kept {
		t.Error("a good copy was made again")
	}
	wantCopies(t, d["nas"], 2)

	// The zone is in use, and an older version does not know copies
	_, err = m.DeleteZone(ctx, nas)
	wantRefused(t, err, `"Default" copies its files`)
	if err := down(db); err == nil || !strings.Contains(err.Error(), "copies") {
		t.Fatalf("migrated down: %v", err)
	}
	must(t, m.SetCopies(ctx, DefaultID, nil, "admin"))
	_, err = m.DeleteZone(ctx, nas)
	wantRefused(t, err, "2 copies")
	makeCopies(t, db, m)
	wantCopies(t, d["nas"], 0)
	want(t, m, r.key("from-before"), before)
	_, err = m.DeleteZone(ctx, nas)
	must(t, err)
	must(t, m.Default.DeleteTenant(ctx, r.tenant))
	must(t, down(db))
	must(t, database.RunMigrations(db))
}

func TestIntegrationCopiesInObjectStore(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m := newServer(t, db, t.TempDir(), nil)
	c := testStore(t)
	cloud := addZone(t, m, "Cloud", false, c)
	must(t, m.SetCopies(ctx, DefaultID, []uuid.UUID{cloud}, "admin"))
	r := newRepo(t, db)
	secret := []byte("the content of a very secret file")
	put(t, m, r.key("secret-name"), secret)

	// The store does not answer: one failure, whatever the number of files
	put(t, m, r.key("second"), []byte("2"))
	_, err := db.Exec(`UPDATE storage_zones SET settings = settings || jsonb_build_object('endpoint', $2::text), revision = revision + 1 WHERE zone_id = $1`, cloud, dead(t))
	must(t, err)
	must(t, m.RunCopies(ctx))
	if n := rows(t, db, `SELECT failures FROM zone_copying WHERE paused_until > now() AND last_error <> ''`); n != 1 {
		t.Errorf("%d failures of the target", n)
	}
	if n := rows(t, db, `SELECT COALESCE(sum(attempts), 0) FROM blob_copies`); n != 0 {
		t.Errorf("the files wait longer for a fault of the store: %d attempts", n)
	}
	_, err = db.Exec(`UPDATE storage_zones SET settings = settings || jsonb_build_object('endpoint', $2::text), revision = revision + 1 WHERE zone_id = $1`, cloud, c.Endpoint)
	must(t, err)
	makeCopies(t, db, m)
	if n := rows(t, db, `SELECT count(*) FROM zone_copying WHERE failures > 0 OR paused_until IS NOT NULL`); n != 0 {
		t.Error("the target is still said to fail")
	}

	stored := objects(t, c)
	if len(stored) != 2 {
		t.Fatalf("%d objects, want 2", len(stored))
	}
	for key, data := range stored {
		if strings.Contains(key, "copy") || strings.Contains(key, r.id.String()) || bytes.Contains(data, []byte("secret")) {
			t.Errorf("object %s says what it is", key)
		}
	}
	wantCopy(t, m, r.key("secret-name"), cloud, secret)
	must(t, m.Default.DeleteRepository(ctx, r.tenant, r.id))
	if n := len(objects(t, c)); n != 0 {
		t.Errorf("%d objects left", n)
	}
}

func TestIntegrationCopiesTargetDown(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	d := newDrives(t, "nas", "second")
	m := d.server(t, db, t.TempDir())
	nas, second := d.zone(t, m, "nas", false), d.zone(t, m, "second", false)
	must(t, m.SetCopies(ctx, DefaultID, []uuid.UUID{nas, second}, "admin"))
	r, gone := newRepo(t, db), newRepo(t, db)
	put(t, m, r.key("deleted-later"), []byte("bye"))
	put(t, m, gone.key("x"), []byte("x"))
	makeCopies(t, db, m)

	mount := unmount(t, d["nas"])
	files := map[string][]byte{}
	for i := range 20 {
		id := fmt.Sprint("f", i)
		files[id] = random(1000 + i)
		put(t, m, r.key(id), files[id]) // uploads do not notice
	}
	for range 3 {
		must(t, m.RunCopies(ctx))
	}
	for id, data := range files {
		wantCopy(t, m, r.key(id), second, data) // nor does the other target
	}
	if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE zone_id = $1 AND state = 'waiting' AND attempts = 0`, nas); n != len(files) {
		t.Errorf("%d copies are waiting, want %d", n, len(files))
	}
	if n := rows(t, db, `SELECT failures FROM zone_copying WHERE zone_id = $1`, nas); n != 1 {
		t.Errorf("%d failures although the target is left alone after the first", n)
	}
	due(t, db)
	must(t, m.RunCopies(ctx))
	if n := rows(t, db, `SELECT failures FROM zone_copying WHERE zone_id = $1 AND paused_until > now() + interval '15 seconds'`, nas); n != 2 {
		t.Errorf("%d failures, want 2 and a longer pause", n)
	}

	// Nothing counts as deleted while a copy is left
	if err := m.Default.DeleteBlob(ctx, r.tenant, r.id, "deleted-later"); err == nil {
		t.Error("the file was reported as deleted, but its copy is on the drive")
	}
	if _, err := read(m, r.key("deleted-later")); !errors.Is(err, storage.ErrBlobNotFound) {
		t.Errorf("read a deleted file: %v", err)
	}
	if err := m.Default.DeleteRepository(ctx, gone.tenant, gone.id); err == nil {
		t.Error("the repository was reported as deleted, but a copy is on the drive")
	}
	mount()
	_, err := db.Exec(`UPDATE blob_pending SET due_at = now()`)
	must(t, err)
	must(t, m.Default.DeleteRepository(ctx, gone.tenant, gone.id))
	makeCopies(t, db, m)
	for id, data := range files {
		wantCopy(t, m, r.key(id), nas, data)
	}
	wantCopies(t, d["nas"], len(files))
	wantCopies(t, d["second"], len(files))
}

func TestIntegrationCopiesServerStopped(t *testing.T) {
	db := testDB(t)
	d := newDrives(t, "nas")
	dir := t.TempDir()
	a, b := d.server(t, db, dir), d.server(t, db, dir)
	nas := d.zone(t, a, "nas", false)
	must(t, a.SetCopies(context.Background(), DefaultID, []uuid.UUID{nas}, "admin"))
	r := newRepo(t, db)
	files := map[string][]byte{}
	for i := range 8 {
		id := fmt.Sprint("f", i)
		files[id] = random(2 << 20)
		put(t, a, r.key(id), files[id])
	}
	for range 15 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(1+mrand.IntN(40))*time.Millisecond)
		_ = a.RunCopies(ctx)
		cancel()
	}
	// A server that is gone without a word leaves its lease, which ends
	_, err := db.Exec(`UPDATE blob_copies SET state = 'waiting', next_attempt_at = now(), lease_until = now() + interval '1 hour' WHERE storage_id = 'f0'`)
	must(t, err)
	must(t, b.RunCopies(context.Background()))
	if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE state = 'waiting' AND storage_id = 'f0'`); n != 1 {
		t.Error("two servers copy the same file")
	}
	// Also of files that were taken just when the other server was stopped
	_, err = db.Exec(`UPDATE blob_copies SET lease_until = now() - interval '1 second'`)
	must(t, err)
	makeCopies(t, db, b)
	for id, data := range files {
		wantCopy(t, b, r.key(id), nas, data)
	}
	wantCopies(t, d["nas"], len(files))
}

func TestIntegrationCopiesOfConfinedZone(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	d := newDrives(t, "safe", "vault", "open")
	m := d.server(t, db, t.TempDir())
	safe, vault, open := d.zone(t, m, "safe", true), d.zone(t, m, "vault", true), d.zone(t, m, "open", false)
	wantRefused(t, m.SetCopies(ctx, safe, []uuid.UUID{vault, open}, "admin"), "may not leave")
	if n := rows(t, db, `SELECT count(*) FROM zone_copy_targets`); n != 0 {
		t.Fatal("a part of a refused request was saved")
	}
	must(t, m.SetCopies(ctx, safe, []uuid.UUID{vault}, "admin"))
	_, _, err := m.Update(ctx, vault, Input{Confined: ptr(false), Reason: "test"})
	wantRefused(t, err, "copies its files")
	must(t, m.SetCopies(ctx, DefaultID, []uuid.UUID{open}, "admin"))
	_, _, err = m.Update(ctx, DefaultID, Input{Confined: ptr(true)})
	wantRefused(t, err, "copies its files")

	// Moved to the confined zone: finished only when the copies elsewhere are gone
	r := newRepo(t, db)
	data := random(50_000)
	put(t, m, r.key("a"), data)
	makeCopies(t, db, m)
	wantCopies(t, d["open"], 1)
	mount := unmount(t, d["open"])
	move(t, m, r, safe, Actor{Name: "admin"})
	for range 2 { // the second time the file itself is gone, too
		_, err = db.Exec(`UPDATE zone_moves SET next_attempt_at = now()`)
		must(t, err)
		must(t, m.RunMoves(ctx))
		must(t, m.Sweep(ctx))
	}
	if n := rows(t, db, `SELECT count(*) FROM zone_moves WHERE state = 'open' AND waiting_for = 'old_files'`); n != 1 {
		t.Error("the move was finished although a copy is outside the confined zone")
	}
	mount()
	_, err = db.Exec(`UPDATE blob_pending SET due_at = now()`)
	must(t, err)
	finish(t, db, m)
	wantCopies(t, d["open"], 0)
	makeCopies(t, db, m)
	wantCopy(t, m, r.key("a"), vault, data)
	wantCopies(t, d["open"], 0)
}

// The content does not change in a move, so neither does the copy.
func TestIntegrationCopiesStayInMove(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	d := newDrives(t, "main", "copies")
	m := d.server(t, db, t.TempDir())
	main, copies := d.zone(t, m, "main", false), d.zone(t, m, "copies", false)
	must(t, m.SetCopies(ctx, DefaultID, []uuid.UUID{copies}, "admin"))
	must(t, m.SetCopies(ctx, main, []uuid.UUID{copies}, "admin"))
	r := newRepo(t, db)
	data := random(50_000)
	put(t, m, r.key("a"), data)
	makeCopies(t, db, m)
	key := wantCopy(t, m, r.key("a"), copies, data)
	move(t, m, r, main, Actor{})
	finish(t, db, m)
	makeCopies(t, db, m)
	if now := wantCopy(t, m, r.key("a"), copies, data); now != key {
		t.Error("the file was copied again")
	}
	// Into the target itself: the file is there, so a copy makes no sense
	move(t, m, r, copies, Actor{})
	finish(t, db, m)
	makeCopies(t, db, m)
	if c, files := copiesOn(t, d["copies"]); c != 0 || files != 1 {
		t.Errorf("%d copies and %d files, want only the file", c, files)
	}
	want(t, m, r.key("a"), data)
}

// Files are written, deleted and moved while they are copied, by two servers
// of which one is stopped again and again.
func TestIntegrationCopiesUnderLoad(t *testing.T) {
	db := testDB(t)
	d := newDrives(t, "main", "copies")
	dir := t.TempDir()
	a, b := d.server(t, db, dir), d.server(t, db, dir)
	main, copies := d.zone(t, a, "main", false), d.zone(t, a, "copies", false)
	bg := context.Background()
	must(t, a.SetCopies(bg, DefaultID, []uuid.UUID{copies}, "admin"))
	must(t, a.SetCopies(bg, main, []uuid.UUID{copies}, "admin"))
	r := newRepo(t, db)

	ctx, stop := context.WithTimeout(bg, 6*time.Second)
	defer stop()
	var wg sync.WaitGroup
	var current [8][]byte // one writer for each two files
	for w := range 4 {
		wg.Go(func() {
			m := []*Manager{a, b}[w%2]
			for ctx.Err() == nil {
				i := w*2 + mrand.IntN(2)
				k := r.key(fmt.Sprint("f", i))
				if mrand.IntN(4) == 0 {
					if err := m.Default.DeleteBlob(bg, r.tenant, r.id, k.ArtifactID); err != nil && !errors.Is(err, errBusy) {
						t.Errorf("delete: %v", err)
					}
					current[i] = nil
				} else {
					data := random(500 + mrand.IntN(30_000))
					if _, _, err := m.Put(bg, k, bytes.NewReader(data)); err != nil {
						t.Errorf("put: %v", err)
					}
					current[i] = data
				}
				time.Sleep(time.Duration(mrand.IntN(20)) * time.Millisecond)
			}
		})
	}
	wg.Go(func() {
		for ctx.Err() == nil {
			sctx, cancel := context.WithTimeout(ctx, time.Duration(5+mrand.IntN(100))*time.Millisecond)
			_ = a.RunCopies(sctx)
			_ = a.CheckCopies(sctx)
			cancel()
		}
	})
	wg.Go(func() {
		for ctx.Err() == nil {
			_ = b.RunCopies(ctx)
			_ = b.Sweep(ctx)
			time.Sleep(5 * time.Millisecond)
		}
	})
	wg.Go(func() {
		for round := 0; ctx.Err() == nil; round++ {
			if _, _, err := b.MoveRepository(bg, r.tenant, r.id, []uuid.UUID{main, DefaultID}[round%2], Actor{}); err != nil {
				t.Errorf("move: %v", err)
			}
			for range 5 {
				_, _ = db.Exec(`UPDATE zone_moves SET next_attempt_at = now() WHERE state = 'open'`)
				_ = b.RunMoves(ctx)
			}
		}
	})
	wg.Wait()
	_, err := db.Exec(`UPDATE blob_copies SET lease_until = NULL`)
	must(t, err)
	_, err = db.Exec(`UPDATE zone_moves SET lease_until = NULL`)
	must(t, err)
	finish(t, db, a, b)
	makeCopies(t, db, a, b)
	left := 0
	for i, data := range current {
		k := r.key(fmt.Sprint("f", i))
		if data == nil {
			if _, _, err := copyOf(t, a, k, copies); !errors.Is(err, sql.ErrNoRows) {
				t.Errorf("a deleted file has a copy: %v", err)
			}
			continue
		}
		left++
		want(t, a, k, data)
		wantCopy(t, a, k, copies, data)
	}
	wantCopies(t, d["copies"], left)
}
