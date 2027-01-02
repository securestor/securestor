package storage

import (
	"context"
	"crypto/sha256"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Router decides in which store each blob is. With one set, BlobStorage passes
// every blob to it, and its own store is only one of the places.
type Router interface {
	// Put stores a blob. copied: it may go to the replication nodes.
	Put(ctx context.Context, k BlobKey, r io.Reader) (res PutResult, copied bool, err error)
	Open(ctx context.Context, k BlobKey) (*Object, error)
	Stat(ctx context.Context, k BlobKey) (*BlobMetadata, error)
	// Verify is VerifyIntegrity.
	Verify(ctx context.Context, k BlobKey) (ok bool, badShards []int, err error)
	// Delete returns nil only when the blob is gone. A missing one is no error.
	Delete(ctx context.Context, k BlobKey) error
	// DeleteAll removes every blob of a tenant, or of one repository.
	DeleteAll(ctx context.Context, tenantID, repositoryID uuid.UUID) error
}

// SetRouter puts r in front of the store. Set it before the first request.
func (bs *BlobStorage) SetRouter(r Router) { bs.router = r }

// Own is a BlobStorage's own store, without its router: for the router.
type Own struct{ bs *BlobStorage }

// Own returns the store itself.
func (bs *BlobStorage) Own() Own { return Own{bs} }

// Put stores a blob, replacing one with the same key.
func (o Own) Put(ctx context.Context, k BlobKey, r io.Reader) (res PutResult, err error) {
	if err := validBlobKey(k.TenantID, k.RepositoryID, k.ArtifactID); err != nil {
		return PutResult{}, err
	}
	err = o.bs.mounted(func() (err error) {
		res, err = o.bs.putOwn(ctx, k.TenantID, k.RepositoryID, k.ArtifactID, r)
		return err
	})
	return res, err
}

// Open opens a blob.
func (o Own) Open(ctx context.Context, k BlobKey) (obj *Object, err error) {
	if err := validBlobKey(k.TenantID, k.RepositoryID, k.ArtifactID); err != nil {
		return nil, err
	}
	err = o.bs.mounted(func() (err error) {
		obj, err = o.bs.openOwn(ctx, k.TenantID, k.RepositoryID, k.ArtifactID)
		return err
	})
	if err != nil && obj != nil {
		obj.Close()
		obj = nil
	}
	return obj, err
}

// Stat describes a blob.
func (o Own) Stat(ctx context.Context, k BlobKey) (meta *BlobMetadata, err error) {
	if err := validBlobKey(k.TenantID, k.RepositoryID, k.ArtifactID); err != nil {
		return nil, err
	}
	err = o.bs.mounted(func() (err error) {
		meta, err = o.bs.getMetadata(ctx, k.TenantID, k.RepositoryID, k.ArtifactID)
		return err
	})
	return meta, err
}

// Verify checks a blob and lists its bad shards.
func (o Own) Verify(ctx context.Context, k BlobKey) (ok bool, bad []int, err error) {
	err = o.bs.mounted(func() (err error) {
		ok, bad, err = o.bs.verifyOwn(ctx, k.TenantID, k.RepositoryID, k.ArtifactID)
		return err
	})
	return ok, bad, err
}

// Delete removes a blob.
func (o Own) Delete(ctx context.Context, k BlobKey) error {
	if err := validBlobKey(k.TenantID, k.RepositoryID, k.ArtifactID); err != nil {
		return err
	}
	return o.bs.mounted(func() error { return o.bs.deleteOwn(ctx, k.TenantID, k.RepositoryID, k.ArtifactID) })
}

// DeleteAll removes every blob of a tenant, or of one repository.
func (o Own) DeleteAll(ctx context.Context, tenantID, repositoryID uuid.UUID) error {
	dir := tenantID.String()
	if repositoryID != uuid.Nil {
		dir += "/" + repositoryID.String()
	}
	return o.bs.mounted(func() error { return o.bs.deleteTree(ctx, dir) })
}

// Walk calls fn for every blob of a repository.
func (o Own) Walk(ctx context.Context, tenantID, repositoryID uuid.UUID, fn func(BlobKey) error) error {
	dir := tenantID.String() + "/" + repositoryID.String()
	if o.bs.objects != nil {
		return o.bs.objects.List(ctx, "blobs/"+dir+"/", func(key string, _ int64) error {
			if id, ok := strings.CutSuffix(strings.TrimPrefix(key, "blobs/"+dir+"/"), "/meta.json"); ok {
				return fn(BlobKey{tenantID.String(), repositoryID.String(), id})
			}
			return nil
		})
	}
	seen, found := map[string]bool{}, map[BlobKey]bool{}
	for _, root := range append([]string{o.bs.basePath}, o.bs.shardRoots...) {
		if seen[filepath.Clean(root)] {
			continue
		}
		seen[filepath.Clean(root)] = true
		if err := walkUnder(ctx, root, dir, func(k BlobKey) error {
			if found[k] {
				return nil
			}
			found[k] = true
			return fn(k)
		}); err != nil {
			return err
		}
	}
	return nil
}

// WalkAll calls fn for every blob in the store.
func (o Own) WalkAll(ctx context.Context, fn func(BlobKey) error) error {
	if o.bs.objects == nil {
		return o.bs.mounted(func() error { return o.bs.WalkLocal(ctx, fn) })
	}
	return o.bs.objects.List(ctx, "blobs/", func(key string, _ int64) error {
		id, ok := strings.CutSuffix(strings.TrimPrefix(key, "blobs/"), "/meta.json")
		if k := strings.SplitN(id, "/", 3); ok && len(k) == 3 {
			return fn(BlobKey{k[0], k[1], k[2]})
		}
		return nil
	})
}

// Store is the object store behind it, nil for local disk.
func (o Own) Store() ObjectStore { return o.bs.objects }

// OnDisk returns a store on the same disks as config, whatever config.Objects
// says, in a folder of its own: "disk-zone" under every path.
func OnDisk(config StorageConfig) (*BlobStorage, error) {
	config.Objects = nil
	config.BasePath = filepath.Join(config.BasePath, "disk-zone")
	paths := make([]string, len(config.ShardPaths))
	for i, p := range config.ShardPaths {
		paths[i] = filepath.Join(p, "disk-zone")
	}
	config.ShardPaths = paths
	return NewBlobStorage(config)
}

// InFolder returns a store in a folder that exists, with all shards of a blob
// in it. The folder can be on a drive that is missing at times.
func InFolder(config StorageConfig, dir string) (*BlobStorage, error) {
	config.Objects, config.BasePath, config.ShardPaths, config.Existing = nil, dir, nil, true
	return NewBlobStorage(config)
}

// blobSource reads the bytes of a blob that is not on local disk.
type blobSource interface {
	readAt(p []byte, off int64) (int, error)
	close()
}

// Source is a blob whose bytes come from somewhere else.
type Source interface {
	io.ReaderAt
	io.Closer
}

type foreignSource struct{ Source }

func (f foreignSource) readAt(p []byte, off int64) (int, error) { return f.ReadAt(p, off) }
func (f foreignSource) close()                                  { _ = f.Close() }

// NewObject makes an Object of size bytes with the given SHA-256. Reading it
// from start to end checks that.
func NewObject(name string, size int64, sha string, uploadedAt time.Time, src Source) *Object {
	return &Object{
		meta:   &BlobMetadata{ArtifactID: name, OriginalSize: int(size), Checksum: sha, UploadedAt: uploadedAt, Format: FormatObject},
		size:   size,
		name:   name,
		remote: foreignSource{src},
		hasher: sha256.New(),
	}
}

// UploadedAt is when the blob was stored.
func (o *Object) UploadedAt() time.Time { return o.meta.UploadedAt }

// Remote reports whether the bytes come over the network. A blob on disk stays
// readable while it is open, also after it was deleted.
func (o *Object) Remote() bool { return o.remote != nil }
