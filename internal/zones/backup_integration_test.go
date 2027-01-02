package zones

import (
	"context"
	"io/fs"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

// keptFolders are the folders of stored files that a backup would hold.
func keptFolders(t *testing.T, skip func(context.Context, time.Time, string) bool, since time.Time, root string) (kept, left int) {
	t.Helper()
	must(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if storedDir.MatchString(rel) {
			if skip(t.Context(), since, rel) {
				left++
			} else {
				kept++
			}
		}
		return nil
	}))
	return kept, left
}

func TestIntegrationBackupLeavesCopiesOut(t *testing.T) {
	db := testDB(t)
	dir, drive := t.TempDir(), t.TempDir()
	m := folderServer(t, db, dir, drive)
	zone := addFolder(t, m, false)
	copyTo(t, m, DefaultID, zone)
	copyTo(t, m, zone, DefaultID)
	r := newRepo(t, db)
	for _, id := range []string{"a", "b", "c"} {
		put(t, m, r.key(id), random(4000))
	}
	copied(t, db, m)
	main, copies := SkipCopies(db, DefaultID), SkipCopies(db, zone)
	check := func(what string, since time.Time, wantMain, wantLeft [2]int) {
		t.Helper()
		if k, l := keptFolders(t, main, since, dir); [2]int{k, l} != wantMain {
			t.Errorf("%s: Default has %d folders in the backup and %d left out, want %v", what, k, l, wantMain)
		}
		if k, l := keptFolders(t, copies, since, drive); [2]int{k, l} != wantLeft {
			t.Errorf("%s: the drive has %d folders in the backup and %d left out, want %v", what, k, l, wantLeft)
		}
	}
	later := time.Now().Add(2 * time.Hour)
	check("copies just made", time.Now(), [2]int{3, 0}, [2]int{3, 0})
	check("copies on the drive", later, [2]int{3, 0}, [2]int{0, 3})

	// The copies become the files, under the names they have
	_, err := m.MakeMain(t.Context(), DefaultID, zone, true, Actor{Platform: true})
	must(t, err)
	finish(t, db, m)
	copied(t, db, m)
	check("changed during a backup", time.Now(), [2]int{3, 0}, [2]int{3, 0})
	check("changed", later, [2]int{0, 3}, [2]int{3, 0})
	if k, l := keptFolders(t, SkipCopies(db, uuid.New()), later, drive); k != 3 || l != 0 {
		t.Errorf("another zone: %d, %d", k, l)
	}
}

// After a restore good copies are kept, and those that are gone are made again.
func TestIntegrationAfterRestore(t *testing.T) {
	db := testDB(t)
	c := testStore(t)
	m := newServer(t, db, t.TempDir(), nil)
	zone := addZone(t, m, "Cloud", false, c)
	copyTo(t, m, DefaultID, zone)
	r := newRepo(t, db)
	for _, id := range []string{"a", "b"} {
		put(t, m, r.key(id), random(4000))
	}
	copied(t, db, m)
	key := func(id string) (k string) {
		t.Helper()
		must(t, db.QueryRow(`SELECT object_key FROM blob_copies WHERE repository_id = $1 AND storage_id = $2 AND state = 'stored'`, r.id, id).Scan(&k))
		return k
	}
	a, b := key("a"), key("b")
	var revision int64
	must(t, db.QueryRow(`SELECT revision FROM storage_zones WHERE zone_id = $1`, zone).Scan(&revision))
	p, err := m.zone(t.Context(), zone, revision)
	must(t, err)
	must(t, p.store.Delete(t.Context(), b))

	must(t, AfterRestore(t.Context(), db))
	if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE state = 'waiting'`); n != 2 {
		t.Fatalf("%d copies wait, want 2", n)
	}
	copied(t, db, m)
	if key("a") != a {
		t.Error("a good copy was made again")
	}
	if key("b") == b {
		t.Error("a copy that is gone counts")
	}
	if n := len(objects(t, c)); n != 2 {
		t.Errorf("%d objects, want 2", n)
	}
}
