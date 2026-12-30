package storage

// Blob storage on an ObjectStore (S3, GCS, Azure). Each blob is two objects:
//
//	blobs/<tenant>/<repository>/<artifact>/data-<generation>   the bytes
//	blobs/<tenant>/<repository>/<artifact>/meta.json           size, SHA-256, generation
//
// A Put streams the bytes to a new generation and then replaces meta.json,
// which is a single atomic object write, so readers on any replica see the
// old blob or the new one, never a mix; the replaced generation is deleted
// afterwards. Reads use ranged GETs and keep one response stream open while
// reading forward, so a sequential download is one request.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"
)

// FormatObject marks blobs kept in an object store.
const FormatObject = 3

type objectMeta struct {
	Size       int64     `json:"size"`
	SHA256     string    `json:"sha256"`
	Generation string    `json:"generation"`
	UploadedAt time.Time `json:"uploaded_at"`
}

func objectPrefix(tenantID, repositoryID, artifactID string) string {
	return "blobs/" + tenantID + "/" + repositoryID + "/" + artifactID + "/"
}

// ObjectStore returns the object store blobs live in, or nil for local disk.
func (bs *BlobStorage) ObjectStore() ObjectStore { return bs.objects }

// ObjectStoreName names the object store blobs live in, or "" for local disk.
func (bs *BlobStorage) ObjectStoreName() string {
	if bs.objects == nil {
		return ""
	}
	return bs.objects.String()
}

func (bs *BlobStorage) objReadMeta(ctx context.Context, prefix string) (*objectMeta, error) {
	rc, err := bs.objects.Get(ctx, prefix+"meta.json", 0, -1)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var m objectMeta
	if err := json.NewDecoder(io.LimitReader(rc, 1<<16)).Decode(&m); err != nil {
		return nil, fmt.Errorf("blob metadata: %w", err)
	}
	if m.Generation == "" || m.Size < 0 {
		return nil, errors.New("blob metadata is incomplete")
	}
	return &m, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (bs *BlobStorage) objPut(ctx context.Context, tenantID, repositoryID, artifactID string, r io.Reader) (PutResult, error) {
	prefix := objectPrefix(tenantID, repositoryID, artifactID)
	gen, err := newGeneration()
	if err != nil {
		return PutResult{}, fmt.Errorf("failed to create blob generation: %w", err)
	}
	prev, _ := bs.objReadMeta(ctx, prefix)

	h := sha256.New()
	cr := &countingReader{r: io.TeeReader(r, h)}
	dataKey := prefix + "data-" + gen
	if err := bs.objects.Put(ctx, dataKey, cr); err != nil {
		bs.objDeleteQuietly(dataKey)
		return PutResult{}, fmt.Errorf("store blob: %w", err)
	}
	meta := objectMeta{Size: cr.n, SHA256: hex.EncodeToString(h.Sum(nil)), Generation: gen, UploadedAt: time.Now().UTC()}
	raw, _ := json.Marshal(meta)
	if err := bs.objects.Put(ctx, prefix+"meta.json", strings.NewReader(string(raw))); err != nil {
		bs.objDeleteQuietly(dataKey)
		return PutResult{}, fmt.Errorf("store blob metadata: %w", err)
	}
	if prev != nil && prev.Generation != gen {
		bs.objDeleteQuietly(prefix + "data-" + prev.Generation)
	}
	bs.triggerReplication(tenantID, repositoryID, artifactID)
	return PutResult{Size: meta.Size, SHA256: meta.SHA256}, nil
}

func (bs *BlobStorage) objDeleteQuietly(key string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := bs.objects.Delete(ctx, key); err != nil {
		slog.WarnContext(ctx, "object delete failed", "component", "storage", "key", key, "store", fmt.Sprint(bs.objects), "error", err)
	}
}

func (bs *BlobStorage) objOpen(ctx context.Context, tenantID, repositoryID, artifactID string) (*Object, error) {
	prefix := objectPrefix(tenantID, repositoryID, artifactID)
	m, err := bs.objReadMeta(ctx, prefix)
	if err != nil {
		if errors.Is(err, ErrObjectNotFound) {
			return nil, fmt.Errorf("%w: %s", ErrBlobNotFound, artifactID)
		}
		return nil, err
	}
	return &Object{
		meta:   bs.objBlobMetadata(artifactID, m),
		size:   m.Size,
		name:   artifactID,
		remote: &remoteBlob{ctx: ctx, store: bs.objects, key: prefix + "data-" + m.Generation, size: m.Size},
		hasher: sha256.New(),
	}, nil
}

func (bs *BlobStorage) objBlobMetadata(artifactID string, m *objectMeta) *BlobMetadata {
	return &BlobMetadata{
		ArtifactID:   artifactID,
		OriginalSize: int(m.Size),
		Checksum:     m.SHA256,
		UploadedAt:   m.UploadedAt,
		Format:       FormatObject,
		Generation:   m.Generation,
	}
}

func (bs *BlobStorage) objDelete(ctx context.Context, tenantID, repositoryID, artifactID string) error {
	prefix := objectPrefix(tenantID, repositoryID, artifactID)
	// Remove every generation directly under the blob's prefix (an interrupted
	// upload can leave one behind), then the metadata. Keys deeper down belong
	// to other blobs whose id extends this one (upload chunks).
	var keys []string
	err := bs.objects.List(ctx, prefix, func(key string, _ int64) error {
		if rest := strings.TrimPrefix(key, prefix); strings.HasPrefix(rest, "data-") && !strings.Contains(rest, "/") {
			keys = append(keys, key)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("list blob: %w", err)
	}
	for _, k := range keys {
		if err := bs.objects.Delete(ctx, k); err != nil {
			return fmt.Errorf("delete blob: %w", err)
		}
	}
	if err := bs.objects.Delete(ctx, prefix+"meta.json"); err != nil {
		return fmt.Errorf("delete blob metadata: %w", err)
	}
	return nil
}

func (bs *BlobStorage) objStats(ctx context.Context) (*StorageStats, error) {
	stats := &StorageStats{}
	err := bs.objects.List(ctx, "blobs/", func(key string, size int64) error {
		switch base := key[strings.LastIndex(key, "/")+1:]; {
		case base == "meta.json":
			stats.ArtifactCount++
		case strings.HasPrefix(base, "data-"):
			stats.TotalSize += size
			stats.ShardCount++
		}
		return nil
	})
	return stats, err
}

func (bs *BlobStorage) objList(ctx context.Context) ([]string, error) {
	var ids []string
	err := bs.objects.List(ctx, "blobs/", func(key string, _ int64) error {
		if strings.HasSuffix(key, "/meta.json") {
			ids = append(ids, strings.TrimSuffix(strings.TrimPrefix(key, "blobs/"), "/meta.json"))
		}
		return nil
	})
	return ids, err
}

// remoteBlob reads an object with ranged GETs. It keeps the current response
// open while reads continue where the last one ended, and starts a new
// request from the wanted offset otherwise.
type remoteBlob struct {
	ctx   context.Context
	store ObjectStore
	key   string
	size  int64
	body  io.ReadCloser
	pos   int64
}

func (r *remoteBlob) readAt(p []byte, off int64) (int, error) {
	if off >= r.size {
		return 0, io.EOF
	}
	want := p
	if rem := r.size - off; int64(len(want)) > rem {
		want = want[:rem]
	}
	if r.body == nil || r.pos != off {
		r.close()
		body, err := r.store.Get(r.ctx, r.key, off, -1)
		if err != nil {
			return 0, err
		}
		r.body, r.pos = body, off
	}
	n, err := io.ReadFull(r.body, want)
	r.pos += int64(n)
	if err != nil {
		r.close()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return n, fmt.Errorf("%s ended at %d of %d bytes", r.key, off+int64(n), r.size)
		}
		return n, err
	}
	if len(want) < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (r *remoteBlob) close() {
	if r.body != nil {
		r.body.Close()
		r.body = nil
	}
}

// ObjectReader reads one object at any position, for objects that are not
// blobs. Use it from one goroutine at a time.
type ObjectReader struct{ r remoteBlob }

// NewObjectReader reads the object key, which has size bytes. ctx covers all reads.
func NewObjectReader(ctx context.Context, store ObjectStore, key string, size int64) *ObjectReader {
	return &ObjectReader{remoteBlob{ctx: ctx, store: store, key: key, size: size}}
}

// ReadAt implements io.ReaderAt.
func (o *ObjectReader) ReadAt(p []byte, off int64) (int, error) { return o.r.readAt(p, off) }

// Size is the length of the object.
func (o *ObjectReader) Size() int64 { return o.r.size }

// Close ends the request that is open.
func (o *ObjectReader) Close() error {
	o.r.close()
	return nil
}
