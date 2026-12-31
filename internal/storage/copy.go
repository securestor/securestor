package storage

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// BlobKey names one stored blob.
type BlobKey struct{ TenantID, RepositoryID, ArtifactID string }

// WalkLocal calls fn once for every blob kept on local disk
// (<tenant>/<repository>/<artifact...>/metadata.json under BasePath, or under
// a shard volume when the copy in BasePath is lost). It does nothing for a
// store backed by an object store.
func (bs *BlobStorage) WalkLocal(ctx context.Context, fn func(BlobKey) error) error {
	if bs.objects != nil {
		return nil
	}
	roots := []string{filepath.Clean(bs.basePath)}
	for _, r := range bs.shardRoots {
		if r = filepath.Clean(r); !slices.Contains(roots, r) {
			roots = append(roots, r)
		}
	}
	for i, root := range roots {
		err := walkRoot(ctx, root, func(k BlobKey) error {
			for _, earlier := range roots[:i] {
				if _, err := os.Stat(filepath.Join(artifactDir(earlier, k.TenantID, k.RepositoryID, k.ArtifactID), "metadata.json")); err == nil {
					return nil // reported already
				}
			}
			return fn(k)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func walkRoot(ctx context.Context, root string, fn func(BlobKey) error) error {
	return walkUnder(ctx, root, "", fn)
}

// walkUnder is walkRoot for one folder ("<tenant>/<repository>") of root.
func walkUnder(ctx context.Context, root, dir string, fn func(BlobKey) error) error {
	return filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
		// An artifact deleted during the walk is not an error.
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
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return nil
		}
		parts := strings.SplitN(filepath.ToSlash(rel), "/", 3)
		if len(parts) != 3 {
			return nil
		}
		// Tenant and repository directories are UUIDs; anything else under
		// the base path (temp, legacy layouts) is not a blob.
		if _, err := uuid.Parse(parts[0]); err != nil {
			return nil
		}
		if _, err := uuid.Parse(parts[1]); err != nil {
			return nil
		}
		return fn(BlobKey{TenantID: parts[0], RepositoryID: parts[1], ArtifactID: parts[2]})
	})
}

// CopyResult counts what Copy did.
type CopyResult struct {
	Copied, Skipped int
	Left            int // blobs that skip said must stay
	Bytes           int64
	Failed          []string
}

// Copy copies every local blob of src into dst, checking each copy's
// SHA-256 against the source. Blobs dst already holds with the same checksum
// are skipped, so an interrupted copy can be run again. dst should be a
// store without a database or replication callback (as cmd/blobcopy builds
// it), so the copy does not trigger replication. skip, if set, names blobs
// that stay where they are.
func Copy(ctx context.Context, src, dst *BlobStorage, dryRun bool, skip func(BlobKey) bool, progress func(BlobKey, error)) (CopyResult, error) {
	var res CopyResult
	err := src.WalkLocal(ctx, func(k BlobKey) error {
		if skip != nil && skip(k) {
			res.Left++
			return nil
		}
		meta, err := src.GetMetadata(ctx, k.TenantID, k.RepositoryID, k.ArtifactID)
		if err != nil {
			res.Failed = append(res.Failed, fmt.Sprintf("%v: %v", k, err))
			progress(k, err)
			return nil
		}
		if have, err := dst.GetMetadata(ctx, k.TenantID, k.RepositoryID, k.ArtifactID); err == nil && have.Checksum == meta.Checksum {
			res.Skipped++
			return nil
		}
		if dryRun {
			res.Copied++
			res.Bytes += int64(meta.OriginalSize)
			progress(k, nil)
			return nil
		}
		err = copyOne(ctx, src, dst, k, meta.Checksum)
		if err != nil {
			res.Failed = append(res.Failed, fmt.Sprintf("%v: %v", k, err))
		} else {
			res.Copied++
			res.Bytes += int64(meta.OriginalSize)
		}
		progress(k, err)
		return nil
	})
	return res, err
}

func copyOne(ctx context.Context, src, dst *BlobStorage, k BlobKey, want string) error {
	obj, err := src.Open(ctx, k.TenantID, k.RepositoryID, k.ArtifactID)
	if err != nil {
		return err
	}
	defer obj.Close()
	put, err := dst.Put(ctx, k.TenantID, k.RepositoryID, k.ArtifactID, obj)
	if err != nil {
		return err
	}
	if put.SHA256 != want {
		_ = dst.DeleteArtifact(ctx, k.TenantID, k.RepositoryID, k.ArtifactID)
		return errors.New("checksum of the copy does not match the source")
	}
	return nil
}
