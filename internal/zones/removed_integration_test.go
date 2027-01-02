package zones

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/storage"
)

// Bytes under the usual key of a file without a row are a file from before
// zones, unless they are being removed or an upload is not finished.
func TestIntegrationRemovedFileIsNotRead(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m := folderServer(t, db, t.TempDir(), t.TempDir())
	r := newRepo(t, db)
	old := random(100)
	put(t, m, r.key("old"), old) // before the first zone
	addFolder(t, m, false)
	want(t, m, r.key("old"), old)

	gone := func(what string, k storage.BlobKey) {
		t.Helper()
		if got, err := read(m, k); !errors.Is(err, storage.ErrBlobNotFound) {
			t.Errorf("%s: read %d bytes, %v", what, len(got), err)
		}
		if _, err := m.Stat(ctx, k); !errors.Is(err, storage.ErrBlobNotFound) {
			t.Errorf("%s: stat: %v", what, err)
		}
		if _, _, err := m.Verify(ctx, k); !errors.Is(err, storage.ErrBlobNotFound) {
			t.Errorf("%s: verify: %v", what, err)
		}
	}
	for _, state := range []string{"removing", "deleting", "writing"} {
		k := r.key(state)
		put(t, m, k, random(100))
		_, err := db.Exec(`DELETE FROM blob_locations WHERE storage_id = $1`, state)
		must(t, err)
		// Another server is working on it
		_, err = db.Exec(`INSERT INTO blob_pending (pending_id, tenant_id, repository_id, storage_id, zone_id, object_key, state, due_at)
			VALUES ($1, $2, $3, $4, $5, $4, $6, now() + interval '1 hour')`, uuid.New(), r.tenant, r.id, state, DefaultID, state)
		must(t, err)
		gone(state, k)
		if state == "deleting" {
			if err := m.Default.DeleteBlob(ctx, r.tenant, r.id, state); !errors.Is(err, errBusy) {
				t.Errorf("delete while another server removes the bytes: %v", err)
			}
			gone("after a second delete", k)
		}
	}

	// Once they are removed, the name can be used again
	_, err := db.Exec(`UPDATE blob_pending SET due_at = now() - interval '1 second'`)
	must(t, err)
	must(t, m.Sweep(ctx))
	if n := rows(t, db, `SELECT count(*) FROM blob_pending`); n != 0 {
		t.Errorf("%d removals left", n)
	}
	again := random(100)
	put(t, m, r.key("deleting"), again)
	want(t, m, r.key("deleting"), again)
	want(t, m, r.key("old"), old)
}
