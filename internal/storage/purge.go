package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/replicate"
)

// DeleteTenant removes every blob of a tenant that is being deleted for good:
// {root}/{tenant} on every volume and blobs/{tenant}/ in the object store. A
// tenant without blobs is not an error, so it can run again after a failure.
// Copies on the replication nodes are not touched.
func (bs *BlobStorage) DeleteTenant(ctx context.Context, tenantID uuid.UUID) error {
	if tenantID == uuid.Nil {
		return errors.New("delete tenant content: no tenant given")
	}
	if bs.router != nil {
		return bs.router.DeleteAll(ctx, tenantID, uuid.Nil)
	}
	return bs.deleteTree(ctx, tenantID.String())
}

// DeleteRepository removes every blob of a deleted repository, the same way.
func (bs *BlobStorage) DeleteRepository(ctx context.Context, tenantID, repositoryID uuid.UUID) error {
	if tenantID == uuid.Nil || repositoryID == uuid.Nil {
		return errors.New("delete repository content: no repository given")
	}
	if bs.router != nil {
		return bs.router.DeleteAll(ctx, tenantID, repositoryID)
	}
	return bs.deleteTree(ctx, tenantID.String()+"/"+repositoryID.String())
}

// deleteTree removes the folder dir ("<tenant>" or "<tenant>/<repository>")
// from every place blobs are kept.
func (bs *BlobStorage) deleteTree(ctx context.Context, dir string) error {
	if bs.objects != nil {
		var keys []string
		if err := bs.objects.List(ctx, "blobs/"+dir+"/", func(key string, _ int64) error {
			keys = append(keys, key)
			return nil
		}); err != nil {
			return fmt.Errorf("list content: %w", err)
		}
		for _, key := range keys {
			if err := bs.objects.Delete(ctx, key); err != nil {
				return fmt.Errorf("delete content: %w", err)
			}
		}
	}

	// Local disk, also with an object store: copies from before the move to it.
	// The base path goes last: its metadata names the volumes of older blobs.
	roots, err := bs.treeRoots(ctx, dir)
	if err != nil {
		return fmt.Errorf("find content: %w", err)
	}
	for _, root := range append(roots, bs.basePath) {
		if err := os.RemoveAll(filepath.Join(root, dir)); err != nil {
			return fmt.Errorf("delete content: %w", err)
		}
	}
	return nil
}

// DeleteBlob removes one blob, but not its copies on the replication nodes.
// Like DeleteCopies it is safe to run again after an error.
func (bs *BlobStorage) DeleteBlob(ctx context.Context, tenantID, repositoryID uuid.UUID, storageID string) error {
	return bs.deleteBlob(ctx, tenantID.String(), repositoryID.String(), storageID)
}

// DeleteCopies removes a blob's copies from the replication nodes. An error
// means that some may be left. artifactID, if set, is the artifact the blob
// belonged to.
func (bs *BlobStorage) DeleteCopies(ctx context.Context, tenantID, repositoryID uuid.UUID, storageID string, artifactID uuid.UUID) error {
	if bs.copies == nil {
		return nil
	}
	return bs.copies.Remove(ctx, tenantID, repositoryID, storageID, artifactID)
}

// Copies removes content from the replication nodes; nil without a database.
func (bs *BlobStorage) Copies() *replicate.Copies { return bs.copies }

// removeCopies removes a blob's copies after the blob itself, and has it tried
// again later if a node cannot be reached.
func (bs *BlobStorage) removeCopies(tenantID, repositoryID, artifactID string) {
	if bs.copies == nil {
		return
	}
	tenant, err1 := uuid.Parse(tenantID)
	repo, err2 := uuid.Parse(repositoryID)
	if err1 != nil || err2 != nil {
		return
	}
	ctx, cancel := context.WithTimeout(database.WithTenantScope(context.Background(), tenant), 2*time.Minute)
	defer cancel()
	err := bs.copies.Remove(ctx, tenant, repo, artifactID, uuid.Nil)
	if err == nil {
		return
	}
	if qerr := bs.copies.Queue(ctx, tenantID, repositoryID, artifactID); qerr != nil {
		slog.ErrorContext(ctx, "copies of deleted content left on replication nodes", "component", "storage",
			"repository_id", repositoryID, "storage_id", artifactID, "error", errors.Join(err, qerr))
	}
}

// Exists reports whether a blob is stored, and since when.
func (bs *BlobStorage) Exists(ctx context.Context, tenantID, repositoryID uuid.UUID, storageID string) (time.Time, bool, error) {
	meta, err := bs.GetMetadata(ctx, tenantID.String(), repositoryID.String(), storageID)
	switch {
	case err == nil:
		return meta.UploadedAt, true, nil
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, ErrBlobNotFound), errors.Is(err, ErrObjectNotFound):
		return time.Time{}, false, nil
	}
	return time.Time{}, false, err
}

// treeRoots lists the volumes that may hold shards of the folder: the
// configured ones and those recorded with blobs written under an earlier
// configuration.
func (bs *BlobStorage) treeRoots(ctx context.Context, dir string) ([]string, error) {
	seen := map[string]bool{filepath.Clean(bs.basePath): true}
	var roots []string
	add := func(root string) {
		if root == "" || seen[filepath.Clean(root)] {
			return
		}
		seen[filepath.Clean(root)] = true
		roots = append(roots, root)
	}
	for _, root := range bs.shardRoots {
		add(root)
	}
	err := filepath.WalkDir(filepath.Join(bs.basePath, dir), func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() || d.Name() != "metadata.json" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var meta BlobMetadata
		if json.Unmarshal(raw, &meta) == nil { // unreadable: the configured volumes still apply
			for _, root := range meta.ShardRoots {
				add(root)
			}
		}
		return nil
	})
	return roots, err
}
