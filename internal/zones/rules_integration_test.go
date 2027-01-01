package zones

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/storage"
)

// folderServer is a server with an approved folder "nas" on a drive.
func folderServer(t *testing.T, db *sql.DB, dir, drive string) *Manager {
	t.Helper()
	m := newServer(t, db, dir, nil)
	m.Folders = []Folder{{"nas", drive}}
	m.FolderStore = func(dir string) (*storage.BlobStorage, error) {
		return storage.InFolder(storage.StorageConfig{DataShards: 2, ParityShards: 1}, dir)
	}
	must(t, m.Start(context.Background()))
	host := "host-" + m.NodeID.String()
	_, err := db.Exec(`INSERT INTO cluster_nodes (node_id, hostname, last_heartbeat) VALUES ($1, $2, now())`, m.NodeID, host)
	must(t, err)
	return m
}

func addFolder(t *testing.T, m *Manager, confined bool) uuid.UUID {
	t.Helper()
	id, _, err := m.Create(context.Background(), Input{Name: ptr("Drive"), Kind: KindFolder, Folder: "nas", Confined: &confined, AllTenants: ptr(true), Location: ptr("Room 1")})
	must(t, err)
	return id
}

func countFiles(t *testing.T, dir string) (n int) {
	t.Helper()
	must(t, filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return err
	}))
	return n
}

// unmount makes the drive look as if it were not mounted: an empty folder.
func unmount(t *testing.T, drive string) (mount func()) {
	t.Helper()
	must(t, os.Rename(drive, drive+".away"))
	must(t, os.Mkdir(drive, 0o755))
	return func() {
		t.Helper()
		if n := countFiles(t, drive); n != 0 {
			t.Errorf("%d files were written although the drive was not mounted", n)
		}
		must(t, os.Remove(drive)) // fails if there is even a folder in it
		must(t, os.Rename(drive+".away", drive))
	}
}

func TestIntegrationFolderZone(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	dir, drive := t.TempDir(), filepath.Join(t.TempDir(), "nas")
	must(t, os.Mkdir(drive, 0o755))
	m := folderServer(t, db, dir, drive)
	r := newRepo(t, db)
	put(t, m, r.key("old"), []byte("before"))

	// Only approved folders, and only when every server has approved them
	_, _, err := m.Create(ctx, Input{Name: ptr("x"), Kind: KindFolder, Folder: "/etc"})
	wantRefused(t, err, "approved")
	other := newServer(t, db, dir, nil)
	_, err = db.Exec(`INSERT INTO cluster_nodes (node_id, hostname, last_heartbeat) VALUES ($1, 'server-two', now())`, other.NodeID)
	must(t, err)
	_, _, err = m.Create(ctx, Input{Name: ptr("x"), Kind: KindFolder, Folder: "nas"})
	wantRefused(t, err, "server-two")
	_, err = db.Exec(`DELETE FROM cluster_nodes WHERE hostname = 'server-two'`)
	must(t, err)

	zone := addFolder(t, m, true)
	_, _, err = m.Create(ctx, Input{Name: ptr("second"), Kind: KindFolder, Folder: "nas"})
	wantRefused(t, err, "already")
	if entries, err := os.ReadDir(drive); err != nil || len(entries) != 1 {
		t.Errorf("a refused zone left its folder: %v, %v", entries, err)
	}
	move(t, m, r, zone, Actor{})
	finish(t, db, m)
	want(t, m, r.key("old"), []byte("before"))
	big := random(3 << 20)
	put(t, m, r.key("big"), big)
	put(t, m, r.key("big"), big[1:])
	want(t, m, r.key("big"), big[1:])
	if n := filesUnder(t, dir, r); n != 0 {
		t.Errorf("%d files on the server's own disk", n)
	}

	// The drive may be mounted elsewhere on another server
	moved := drive + "-other"
	must(t, os.Symlink(drive, moved))
	second := folderServer(t, db, t.TempDir(), moved)
	want(t, second, r.key("big"), big[1:])

	list, err := m.List(ctx)
	must(t, err)
	z := list[1]
	if z.Kind != KindFolder || z.State != "ok" || len(z.NotSeenBy) != 0 || z.Settings.Folder != "nas" || z.Settings.Location != "Room 1" || !z.InBackup {
		t.Errorf("zone %+v", z)
	}

	// A move back, then nothing is left and the zone can go
	move(t, m, r, DefaultID, Actor{Platform: true, Reason: "test"})
	finish(t, db, m)
	want(t, m, r.key("big"), big[1:])
	_, err = db.Exec(`UPDATE blob_pending SET due_at = now()`)
	must(t, err)
	must(t, m.Sweep(ctx))
	if n := countFiles(t, drive); n != 0 {
		t.Errorf("%d files left on the drive", n)
	}
	_, err = m.DeleteZone(ctx, zone)
	must(t, err)
	if entries, err := os.ReadDir(drive); err != nil || len(entries) != 0 {
		t.Errorf("the folder of the zone is still there: %v, %v", entries, err)
	}
}

func TestIntegrationDriveNotMounted(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	drive := filepath.Join(t.TempDir(), "nas")
	must(t, os.Mkdir(drive, 0o755))
	m := folderServer(t, db, t.TempDir(), drive)
	zone := addFolder(t, m, true)
	r := newRepo(t, db)
	move(t, m, r, zone, Actor{})
	finish(t, db, m)
	put(t, m, r.key("a"), []byte("kept"))

	mount := unmount(t, drive)
	_, err := read(m, r.key("a"))
	if !errors.Is(err, storage.ErrUnavailable) || errors.Is(err, storage.ErrBlobNotFound) || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("read: %v; the file must not seem to be deleted", err)
	}
	if _, err := m.Default.Put(ctx, r.tenant.String(), r.id.String(), "b", strings.NewReader("x")); !errors.Is(err, storage.ErrUnavailable) {
		t.Errorf("write: %v", err)
	}
	// A server that starts now
	fresh := folderServer(t, db, t.TempDir(), drive)
	if _, err := read(fresh, r.key("a")); !errors.Is(err, storage.ErrUnavailable) {
		t.Errorf("read on a new server: %v", err)
	}
	if err := m.Default.DeleteArtifact(ctx, r.tenant.String(), r.id.String(), "a"); err == nil {
		t.Error("a file on a missing drive was reported as deleted")
	}
	must(t, m.register(ctx))
	list, err := m.List(ctx)
	must(t, err)
	if z := list[1]; z.State != "unavailable" || !strings.Contains(z.Message, "mounted") || len(z.NotSeenBy) != 2 {
		t.Errorf("zone %+v", z)
	}
	if _, err := BackupFolders(ctx, db, m.Folders); err == nil {
		t.Error("a backup without the drive would be made")
	}
	// Deleting the repository waits for the drive
	if err := m.DeleteAll(ctx, r.tenant, r.id); err == nil {
		t.Error("the files on a missing drive were reported as deleted")
	}
	mount()
	_, err = db.Exec(`UPDATE blob_pending SET due_at = now()`)
	must(t, err)
	must(t, m.Sweep(ctx))
	must(t, m.DeleteAll(ctx, r.tenant, r.id))
	if n := countFiles(t, drive); n != 0 {
		t.Errorf("%d files left on the drive", n)
	}
}

// The drive goes away again and again during uploads. No file may end up on
// the server's own disk, and every upload that succeeded has to be there.
func TestIntegrationDriveUnmountedDuringUploads(t *testing.T) {
	db := testDB(t)
	drive := filepath.Join(t.TempDir(), "nas")
	must(t, os.Mkdir(drive, 0o755))
	m := folderServer(t, db, t.TempDir(), drive)
	zone := addFolder(t, m, true)
	r := newRepo(t, db)
	move(t, m, r, zone, Actor{})
	finish(t, db, m)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	stored := map[string][]byte{}
	failed := 0
	for w := range 6 {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				id, data := fmt.Sprintf("f-%d-%d", w, i), random(200_000)
				_, err := m.Default.Put(context.Background(), r.tenant.String(), r.id.String(), id, &slowReader{bytes.NewReader(data)})
				mu.Lock()
				if err == nil {
					stored[id] = data
				} else {
					failed++
				}
				mu.Unlock()
			}
		})
	}
	for range 25 {
		time.Sleep(60 * time.Millisecond)
		mount := unmount(t, drive)
		time.Sleep(20 * time.Millisecond)
		mount()
	}
	close(stop)
	wg.Wait()
	if failed == 0 || len(stored) == 0 {
		t.Fatalf("%d stored, %d failed: the test tried nothing", len(stored), failed)
	}
	for id, data := range stored {
		want(t, m, r.key(id), data)
	}
	t.Logf("%d stored, %d failed", len(stored), failed)
}

type slowReader struct{ r io.Reader }

func (s *slowReader) Read(p []byte) (int, error) {
	time.Sleep(2 * time.Millisecond)
	return s.r.Read(p[:min(len(p), 32<<10)])
}

// Every way out of a confined zone is tried here, and has to be refused.
func TestIntegrationWaysOut(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m := newServer(t, db, t.TempDir(), nil)
	zone := addZone(t, m, "Secret", true, testStore(t))
	in, out := newRepo(t, db), newRepo(t, db)
	// Both of one tenant
	_, err := db.Exec(`UPDATE repositories SET tenant_id = $1, name = 'open' WHERE repository_id = $2`, in.tenant, out.id)
	must(t, err)
	out.tenant = in.tenant
	move(t, m, in, zone, Actor{})

	// Scans
	if l, err := m.ScanLimits(ctx, in.tenant, in.id); err != nil || l != (Limits{Confined: true}) {
		t.Errorf("limits %+v, %v", l, err)
	}
	if l, err := m.ScanLimits(ctx, out.tenant, out.id); err != nil || l != (Limits{}) {
		t.Errorf("limits elsewhere %+v, %v", l, err)
	}
	if l, err := m.ScanLimits(ctx, uuid.New(), in.id); err != nil || l != (Limits{true, true}) {
		t.Errorf("limits of an unknown repository %+v, %v", l, err)
	}
	_, _, err = m.Update(ctx, zone, Input{Online: ptr(false)})
	must(t, err)
	if l, err := m.ScanLimits(ctx, in.tenant, in.id); err != nil || l != (Limits{true, true}) {
		t.Errorf("limits without online lookups %+v, %v", l, err)
	}

	// Transfer bundles
	var recorded []Leaving
	m.OnLeft = func(_ context.Context, l Leaving) error { recorded = append(recorded, l); return nil }
	ask := Leaving{TenantID: in.tenant, Repositories: []uuid.UUID{out.id}, To: "bundle"}
	must(t, m.MayLeave(ctx, ask))
	ask.Repositories = []uuid.UUID{out.id, in.id}
	ask.Reason = "because"
	wantRefused(t, m.MayLeave(ctx, ask), "files")
	ask.Platform, ask.Reason = true, " "
	wantRefused(t, m.MayLeave(ctx, ask), "reason")
	if len(recorded) != 0 {
		t.Errorf("recorded %+v", recorded)
	}
	ask.Reason = "an audit"
	must(t, m.MayLeave(ctx, ask))
	if len(recorded) != 1 || len(recorded[0].Confined) != 1 || recorded[0].Confined[0] != "files" || recorded[0].Reason != "an audit" {
		t.Errorf("recorded %+v", recorded)
	}
	m.OnLeft = func(context.Context, Leaving) error { return errors.New("no audit log") }
	if m.MayLeave(ctx, ask) == nil {
		t.Error("an exception without a record")
	}
	ask.TenantID = uuid.New()
	if err := m.MayLeave(ctx, ask); !errors.Is(err, ErrNoRepository) {
		t.Errorf("repositories of another tenant: %v", err)
	}

	// The same file in another zone
	sum := strings.Repeat("ab", 32)
	_, err = db.Exec(`INSERT INTO artifacts (artifact_id, name, version, type, repository_id, tenant_id, size, checksum) VALUES ($1, 'plan', '1', 'generic', $2, $3, 1, $4)`,
		uuid.New(), in.id, in.tenant, "sha256:"+sum)
	must(t, err)
	var told []SameFile
	m.OnSameFile = func(_ context.Context, s SameFile) { told = append(told, s) }
	try := func(r repo, checksum string) bool {
		t.Helper()
		blocked, err := m.CheckSameFile(ctx, SameFile{TenantID: r.tenant, RepositoryID: r.id, Name: "copy", Checksum: checksum})
		must(t, err)
		return blocked
	}
	if try(out, sum) || len(told) != 1 || told[0].ConfinedRepository != "files" || told[0].ConfinedZone != "Secret" {
		t.Errorf("warning: %+v", told)
	}
	if try(out, strings.Repeat("cd", 32)) || try(in, sum) || try(newRepo(t, db), sum) || len(told) != 1 {
		t.Errorf("told about another file, the same repository or another tenant: %+v", told)
	}
	_, _, err = m.Update(ctx, zone, Input{SameFile: ptr(SameFileBlock)})
	must(t, err)
	if !try(out, "sha256:"+sum) || len(told) != 2 || !told[1].Blocked {
		t.Errorf("not blocked: %+v", told)
	}
	_, _, err = m.Update(ctx, zone, Input{SameFile: ptr(SameFileAllow)})
	must(t, err)
	if try(out, sum) || len(told) != 2 {
		t.Error("compared although it is off")
	}
	_, _, err = m.Update(ctx, zone, Input{SameFile: ptr("maybe")})
	wantRefused(t, err, "allow, warn or block")
	_, _, err = m.Update(ctx, zone, Input{InBackup: ptr(false)})
	wantRefused(t, err, "folder")
}

// Files of a product, such as its technical documentation, have no repository.
func TestIntegrationProductFiles(t *testing.T) {
	db := testDB(t)
	dir := t.TempDir()
	m := newServer(t, db, dir, nil)
	r := newRepo(t, db)
	p := repo{r.tenant, uuid.New()}
	_, err := db.Exec(`INSERT INTO products (product_id, tenant_id, name) VALUES ($1, $2, 'Lamp')`, p.id, p.tenant)
	must(t, err)
	put(t, m, p.key("doc-old"), []byte("old"))
	addZone(t, m, "Cloud", false, testStore(t))
	put(t, m, p.key("doc"), []byte("manual"))
	want(t, m, p.key("doc"), []byte("manual"))
	want(t, m, p.key("doc-old"), []byte("old"))
	must(t, m.Default.DeleteArtifact(context.Background(), p.TenantID(), p.id.String(), "doc"))
	if _, err := read(m, p.key("doc")); !errors.Is(err, storage.ErrBlobNotFound) {
		t.Errorf("after deletion: %v", err)
	}
	// Still refused: neither a repository nor a product, or of another tenant
	for _, k := range []repo{{r.tenant, uuid.New()}, {uuid.New(), p.id}} {
		if _, err := m.Default.Put(context.Background(), k.TenantID(), k.id.String(), "x", strings.NewReader("x")); !errors.Is(err, ErrNoRepository) {
			t.Errorf("unknown owner: %v", err)
		}
	}
}

func (r repo) TenantID() string { return r.tenant.String() }

func TestIntegrationBackupFolders(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	drive := filepath.Join(t.TempDir(), "nas")
	must(t, os.Mkdir(drive, 0o755))
	m := folderServer(t, db, t.TempDir(), drive)
	zone := addFolder(t, m, false)
	list, err := BackupFolders(ctx, db, m.Folders)
	must(t, err)
	if len(list) != 1 {
		t.Fatalf("%+v", list)
	}
	if path, ok, err := FolderOfBackup(m.Folders, list[0].Name); err != nil || !ok || path != list[0].Path {
		t.Errorf("%q, %v, %v", path, ok, err)
	}
	if _, ok, err := FolderOfBackup(nil, list[0].Name); !ok || err == nil {
		t.Errorf("a folder that is not approved here: %v, %v", ok, err)
	}
	if _, ok, _ := FolderOfBackup(m.Folders, "storage"); ok {
		t.Error("storage is not a zone")
	}
	_, _, err = m.Update(ctx, zone, Input{InBackup: ptr(false)})
	must(t, err)
	if list, err := BackupFolders(ctx, db, m.Folders); err != nil || len(list) != 0 {
		t.Errorf("left out: %+v, %v", list, err)
	}

	if s, err := m.BackupPlace(ctx); err != nil || s != nil && s.Text == "safe" {
		t.Errorf("%+v, %v", s, err)
	}
	wantRefused(t, m.StateBackupPlace(ctx, " ", "admin"), "where")
	must(t, m.StateBackupPlace(ctx, "safe", "admin"))
	if s, err := m.BackupPlace(ctx); err != nil || s == nil || s.Text != "safe" || s.By != "admin" {
		t.Errorf("%+v, %v", s, err)
	}
	// An older version would take a folder for an object store
	if err := down(db); err == nil || !strings.Contains(err.Error(), "folders") {
		t.Errorf("down with a folder zone: %v", err)
	}
}
