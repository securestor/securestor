package storage

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"sync"
	"time"
)

const (
	mirrorWorkers  = 4
	mirrorAttempts = 3
	// Copies that fail one after the other before the store counts as down.
	mirrorGiveUp = 20
	// How far the clocks of the servers that write blobs may be apart.
	mirrorClockSkew = 10 * time.Minute
	mirrorExamples  = 20
)

// MirrorOptions control one pass of Mirror.
type MirrorOptions struct {
	// Since is when an earlier complete pass began. Blobs stored before it
	// that the destination has are not compared again.
	Since time.Time
	// Final also removes blobs from the destination that the source no longer
	// has. Nothing may write to the source meanwhile.
	Final bool
	// Progress is called now and then, from one goroutine at a time.
	Progress func(MirrorResult)
}

// MirrorResult counts what a pass did.
type MirrorResult struct {
	Seen, Copied, Removed int
	Bytes                 int64
	// Unreadable blobs are damaged in the source: they cannot be downloaded
	// today, either.
	Unreadable         int
	UnreadableExamples []string
	// Failed blobs could not be stored in the destination.
	Failed    int
	LastError error
}

type blobHash [16]byte

func hashKey(k string) (h blobHash) {
	sum := sha256.Sum256([]byte(k))
	copy(h[:], sum[:])
	return h
}

func (k BlobKey) path() string { return k.TenantID + "/" + k.RepositoryID + "/" + k.ArtifactID }

// CountLocal counts the blobs on local disk.
func (bs *BlobStorage) CountLocal(ctx context.Context) (n int, err error) {
	err = bs.WalkLocal(ctx, func(BlobKey) error { n++; return nil })
	return n, err
}

// Mirror makes dst, which is backed by an object store, hold the blobs that
// src keeps on local disk. It checks the SHA-256 of every copy and may be run
// again at any time. The error is set when the pass could not be completed.
func Mirror(ctx context.Context, src, dst *BlobStorage, opt MirrorOptions) (MirrorResult, error) {
	if src.objects != nil || dst.objects == nil {
		return MirrorResult{}, errors.New("mirror: the source must be local disk and the destination an object store")
	}
	have := map[blobHash]bool{} // in the destination; true: also in the source
	if err := dst.walkObjects(ctx, func(k BlobKey) error { have[hashKey(k.path())] = false; return nil }); err != nil {
		return MirrorResult{}, fmt.Errorf("list the destination: %w", err)
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var mu sync.Mutex
	var res MirrorResult
	inARow := 0
	type job struct {
		key    BlobKey
		listed bool
	}
	jobs := make(chan job)
	var wg sync.WaitGroup
	for range mirrorWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				out := mirrorOne(ctx, src, dst, j.key, j.listed, opt.Since)
				if ctx.Err() != nil {
					continue
				}
				mu.Lock()
				res.Seen++
				switch {
				case out.unreadable != nil:
					res.Unreadable++
					if len(res.UnreadableExamples) < mirrorExamples {
						res.UnreadableExamples = append(res.UnreadableExamples, j.key.path())
					}
				case out.failed != nil:
					res.Failed++
					res.LastError = out.failed
					if inARow++; inARow >= mirrorGiveUp {
						cancel(fmt.Errorf("the object store keeps refusing files: %w", out.failed))
					}
				default:
					inARow = 0
					if out.copied {
						res.Copied++
						res.Bytes += out.size
					}
				}
				if opt.Progress != nil {
					opt.Progress(res)
				}
				mu.Unlock()
			}
		}()
	}
	err := src.WalkLocal(ctx, func(k BlobKey) error {
		h := hashKey(k.path())
		_, listed := have[h]
		if listed {
			have[h] = true
		}
		select {
		case jobs <- job{k, listed}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	close(jobs)
	wg.Wait()
	if cause := context.Cause(ctx); cause != nil {
		return res, cause
	}
	if err != nil {
		return res, fmt.Errorf("read the local storage: %w", err)
	}
	if !opt.Final || res.Failed > 0 {
		return res, nil
	}

	// Deleted from the source after they were copied
	var gone []BlobKey
	err = dst.walkObjects(ctx, func(k BlobKey) error {
		if inSource, known := have[hashKey(k.path())]; known && !inSource {
			gone = append(gone, k)
		}
		return nil
	})
	if err != nil {
		return res, fmt.Errorf("list the destination: %w", err)
	}
	for _, k := range gone {
		if err := dst.objDelete(ctx, k.TenantID, k.RepositoryID, k.ArtifactID); err != nil {
			return res, fmt.Errorf("remove a deleted file from the destination: %w", err)
		}
		res.Removed++
	}
	return res, nil
}

type mirrored struct {
	copied             bool
	size               int64
	unreadable, failed error
}

func mirrorOne(ctx context.Context, src, dst *BlobStorage, k BlobKey, listed bool, since time.Time) (out mirrored) {
	for attempt := 1; ; attempt++ {
		out = mirrored{}
		meta, err := src.GetMetadata(ctx, k.TenantID, k.RepositoryID, k.ArtifactID)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return out // deleted meanwhile
		case err != nil:
			out.unreadable = err
		default:
			if listed && attempt == 1 {
				if !since.IsZero() && meta.UploadedAt.Before(since.Add(-mirrorClockSkew)) {
					return out
				}
				if got, err := dst.GetMetadata(ctx, k.TenantID, k.RepositoryID, k.ArtifactID); err == nil && got.Checksum == meta.Checksum {
					return out
				}
			}
			out.size = int64(meta.OriginalSize)
			out.unreadable, out.failed = mirrorBytes(ctx, src, dst, k, meta.Checksum)
			if out.unreadable == nil && out.failed == nil {
				out.copied = true
				return out
			}
		}
		// The blob may have been replaced or deleted while it was read
		if attempt == mirrorAttempts || ctx.Err() != nil {
			return out
		}
		select {
		case <-ctx.Done():
			return out
		case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
		}
	}
}

// sourceReader remembers that reading failed, to tell a damaged source from a
// destination that refuses the copy.
type sourceReader struct {
	r   io.Reader
	err error
}

func (s *sourceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && err != io.EOF {
		s.err = err
	}
	return n, err
}

func mirrorBytes(ctx context.Context, src, dst *BlobStorage, k BlobKey, want string) (unreadable, failed error) {
	obj, err := src.Open(ctx, k.TenantID, k.RepositoryID, k.ArtifactID)
	if err != nil {
		return err, nil
	}
	defer obj.Close()
	r := &sourceReader{r: obj}
	put, err := dst.Put(ctx, k.TenantID, k.RepositoryID, k.ArtifactID, r)
	if r.err != nil {
		return r.err, nil
	}
	if err != nil {
		return nil, err
	}
	if put.SHA256 != want {
		_ = dst.objDelete(ctx, k.TenantID, k.RepositoryID, k.ArtifactID)
		return nil, errors.New("checksum of the copy does not match the source")
	}
	return nil, nil
}

// walkObjects calls fn for every blob in the object store.
func (bs *BlobStorage) walkObjects(ctx context.Context, fn func(BlobKey) error) error {
	return bs.objects.List(ctx, "blobs/", func(key string, _ int64) error {
		id, ok := strings.CutSuffix(strings.TrimPrefix(key, "blobs/"), "/meta.json")
		if !ok {
			return nil
		}
		parts := strings.SplitN(id, "/", 3)
		if len(parts) != 3 {
			return nil
		}
		return fn(BlobKey{TenantID: parts[0], RepositoryID: parts[1], ArtifactID: parts[2]})
	})
}
