package zones

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/storage"
)

func checked(t *testing.T, m *Manager, zone uuid.UUID) *ZoneCheck {
	t.Helper()
	ctx := context.Background()
	must(t, m.StartCheck(ctx, zone, "admin"))
	must(t, m.RunChecks(ctx))
	all, err := m.checks(ctx)
	must(t, err)
	if s := all[zone]; s.State != "done" || !s.Listed {
		t.Fatalf("the check is not finished: %+v", s)
	}
	return all[zone]
}

// A changed, a missing and a foreign object in a bucket are all found.
func TestIntegrationCheckFindsEveryChange(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m := newServer(t, db, t.TempDir(), nil)
	r := newRepo(t, db)
	cloud := addZone(t, m, "Cloud", false, testStore(t))
	must(t, m.RecordOldFiles(ctx))
	move(t, m, r, cloud, Actor{Name: "admin", Platform: true})
	finish(t, db, m)
	for _, id := range []string{"good", "changed", "deleted"} {
		put(t, m, r.key(id), random(50_000))
	}
	if s := checked(t, m, cloud); s.Checked != 3 || s.Lost+s.Unknown+s.Repaired != 0 || len(s.Findings) != 0 {
		t.Fatalf("a clean zone: %+v", s)
	}
	p, err := m.zone(ctx, cloud, 0)
	must(t, err)
	key := func(id string) (k string) {
		must(t, db.QueryRow(`SELECT object_key FROM blob_locations WHERE storage_id = $1`, id).Scan(&k))
		return k
	}
	raw := objectBytes(t, p.store, key("changed"))
	raw[len(raw)/2] ^= 1
	must(t, p.store.Put(ctx, key("changed"), strings.NewReader(string(raw))))
	must(t, p.store.Delete(ctx, key("deleted")))
	must(t, p.store.Put(ctx, "files/ab/planted", strings.NewReader("x")))
	must(t, p.store.Put(ctx, "not-ours", strings.NewReader("x")))
	s := checked(t, m, cloud)
	if s.Lost != 2 || s.Unknown != 1 || len(s.Findings) != 3 || s.Findings[2].Key != "files/ab/planted" || s.Findings[2].TenantID != nil {
		t.Fatalf("check %+v", s)
	}
	// Written again and removed: the next check is clean
	put(t, m, r.key("changed"), random(10))
	put(t, m, r.key("deleted"), random(10))
	must(t, p.store.Delete(ctx, "files/ab/planted"))
	if s := checked(t, m, cloud); s.Lost+s.Unknown != 0 || len(s.Findings) != 0 {
		t.Errorf("after the repair: %+v", s)
	}
}

func objectBytes(t *testing.T, s storage.ObjectStore, key string) []byte {
	t.Helper()
	n, err := s.Size(context.Background(), key)
	must(t, err)
	r, err := s.Get(context.Background(), key, 0, -1)
	must(t, err)
	defer r.Close()
	b := make([]byte, n)
	_, err = io.ReadFull(r, b)
	must(t, err)
	return b
}

// On the installation's own disks, files from before zones and files of
// products are not taken for strangers; what a deleted repository left is.
func TestIntegrationCheckListsDisk(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	dir, drive := t.TempDir(), t.TempDir()
	m := folderServer(t, db, dir, drive)
	r, early, p := newRepo(t, db), newRepo(t, db), newRepo(t, db)
	put(t, m, r.key("a"), random(100))
	put(t, m, early.key("old"), random(100))
	_, err := db.Exec(`INSERT INTO products (product_id, tenant_id, name) VALUES ($1, $2, 'Lamp')`, p.id, p.tenant)
	must(t, err)
	_, err = db.Exec(`DELETE FROM repositories WHERE repository_id = $1`, p.id)
	must(t, err)
	put(t, m, p.key("manual"), random(100))
	nas := addFolder(t, m, false)
	must(t, m.RecordOldFiles(ctx))
	_, err = db.Exec(`UPDATE repositories SET unrecorded_files = true WHERE repository_id = $1`, early.id)
	must(t, err)
	_, err = db.Exec(`DELETE FROM blob_locations WHERE repository_id = $1`, early.id)
	must(t, err)
	if s := checked(t, m, DefaultID); s.Unknown != 0 {
		t.Fatalf("check %+v", s)
	}
	// Copied into the folder of a repository by hand, and of one that is gone
	own := func(r repo, id string) string { return filepath.Join(dir, r.tenant.String(), r.id.String(), id) }
	must(t, os.CopyFS(own(r, "by-hand"), os.DirFS(own(r, "a"))))
	gone := repo{r.tenant, uuid.New()}
	must(t, os.MkdirAll(filepath.Dir(own(gone, "x")), 0o700))
	must(t, os.CopyFS(own(gone, "left\xff"), os.DirFS(own(r, "a"))))
	s := checked(t, m, DefaultID)
	if s.Unknown != 2 || len(s.Findings) != 2 || s.Findings[0].TenantID == nil || *s.Findings[0].TenantID != r.tenant {
		t.Errorf("check %+v", s)
	}
	// A drive that is not there is not an empty zone
	must(t, m.StartCheck(ctx, nas, "admin"))
	mount := unmount(t, drive)
	must(t, m.RunChecks(ctx))
	all, err := m.checks(ctx)
	must(t, err)
	if s := all[nas]; s.State != "open" || s.LastError == "" {
		t.Errorf("check of a drive that is not mounted: %+v", s)
	}
	mount()
}

// zone_since is when a file came to its zone, not when it was uploaded.
func TestIntegrationZoneSince(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m := folderServer(t, db, t.TempDir(), t.TempDir())
	r := newRepo(t, db)
	put(t, m, r.key("a"), random(100))
	nas := addFolder(t, m, false)
	must(t, m.RecordOldFiles(ctx))
	since := func() (same bool) {
		must(t, db.QueryRow(`SELECT zone_since = stored_at FROM blob_locations WHERE storage_id = 'a'`).Scan(&same))
		return same
	}
	if !since() {
		t.Error("a file from before zones is not in Default since its upload")
	}
	move(t, m, r, nas, Actor{Name: "admin", Platform: true})
	finish(t, db, m)
	if since() {
		t.Error("the moved file is said to be in its zone since the upload")
	}
	put(t, m, r.key("a"), random(50))
	if !since() {
		t.Error("the new content is older than its upload")
	}
}
