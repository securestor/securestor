package storage

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func filesNaming(t *testing.T, name string, roots ...string) (found []string) {
	t.Helper()
	for _, root := range roots {
		if err := filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
			if err == nil && strings.Contains(path, name) {
				found = append(found, path)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	return found
}

// Every blob of the tenant goes, on every volume, also those written under an
// earlier volume configuration; another tenant's blobs stay readable.
func TestDeleteTenantOnDisk(t *testing.T) {
	ctx := context.Background()
	base, before, now := t.TempDir(), volumes(t, 2), volumes(t, 3)
	gone, stays, repo := uuid.New(), uuid.New(), uuid.NewString()
	data := randomBlob(t, 5000)
	var bs *BlobStorage
	for i, vols := range [][]string{before, now} {
		var err error
		if bs, err = NewBlobStorage(StorageConfig{BasePath: base, DataShards: 4, ParityShards: 2, ShardPaths: vols}); err != nil {
			t.Fatal(err)
		}
		for _, tenant := range []uuid.UUID{gone, stays} {
			for _, id := range []string{"a", "upload/chunk-1"} {
				if _, err := bs.Put(ctx, tenant.String(), repo, string(rune('p'+i))+id, bytes.NewReader(data)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	roots := append(append([]string{base}, before...), now...)
	if len(filesNaming(t, gone.String(), roots...)) == 0 {
		t.Fatal("nothing was stored")
	}
	kept := len(filesNaming(t, stays.String(), roots...))
	for i := 0; i < 2; i++ { // the second time there is nothing left
		if err := bs.DeleteTenant(ctx, gone); err != nil {
			t.Fatal(err)
		}
	}
	if left := filesNaming(t, gone.String(), roots...); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
	if n := len(filesNaming(t, stays.String(), roots...)); n != kept {
		t.Errorf("the other tenant has %d of its %d files", n, kept)
	}
	if ok, bad, err := bs.VerifyIntegrity(ctx, stays.String(), repo, "pa"); err != nil || !ok {
		t.Errorf("the other tenant's blob: %v %v", bad, err)
	}
	if err := bs.DeleteTenant(ctx, uuid.Nil); err == nil {
		t.Error("deleting without a tenant must be refused")
	}
	if _, err := os.Stat(base); err != nil {
		t.Error(err)
	}
}

// With an object store, its objects go, and so do local copies from before.
func TestDeleteTenantInObjectStore(t *testing.T) {
	ctx := context.Background()
	base, store := t.TempDir(), NewMemoryStore()
	gone, stays, repo := uuid.New(), uuid.New(), uuid.NewString()
	local, err := NewBlobStorage(StorageConfig{BasePath: base, DataShards: 4, ParityShards: 2})
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewBlobStorage(StorageConfig{BasePath: base, DataShards: 4, ParityShards: 2, Objects: store})
	if err != nil {
		t.Fatal(err)
	}
	for _, bs := range []*BlobStorage{local, remote} {
		for _, tenant := range []uuid.UUID{gone, stays} {
			if _, err := bs.Put(ctx, tenant.String(), repo, "a", bytes.NewReader([]byte("content"))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := remote.DeleteTenant(ctx, gone); err != nil {
		t.Fatal(err)
	}
	count := func(tenant uuid.UUID) (n int) {
		_ = store.List(ctx, "", func(key string, _ int64) error {
			if strings.Contains(key, tenant.String()) {
				n++
			}
			return nil
		})
		return n
	}
	if n := count(gone); n != 0 || len(filesNaming(t, gone.String(), base)) != 0 {
		t.Errorf("left behind: %d objects, files %v", n, filesNaming(t, gone.String(), base))
	}
	if count(stays) != 2 || len(filesNaming(t, stays.String(), base)) == 0 {
		t.Error("the other tenant's content was touched")
	}
}
