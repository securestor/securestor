package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMirror(t *testing.T) {
	ctx := context.Background()
	base, volume := t.TempDir(), t.TempDir()
	local, err := NewBlobStorage(StorageConfig{BasePath: base, DataShards: 2, ParityShards: 1, ShardPaths: []string{volume, t.TempDir(), t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	gate := &WriteGate{}
	local.SetWriteGate(gate)
	dst := newObjectBlobStorage(t, NewMemoryStore())
	tenant, repo := uuid.NewString(), uuid.NewString()
	put := func(id string, data []byte) {
		t.Helper()
		if _, err := local.Put(ctx, tenant, repo, id, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
	}
	same := func(id string, data []byte) {
		t.Helper()
		if got, err := dst.DownloadArtifact(ctx, tenant, repo, id); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s: %d bytes, %v", id, len(got), err)
		}
	}
	big := randomBytes(t, 700_000)
	put("big", big)
	put("replaced", []byte("old"))
	put("deleted", []byte("x"))
	put("up/chunk-0", []byte("chunk"))
	put("damaged", randomBytes(t, 5000))
	// Its metadata is left on the shard volumes only
	if err := os.RemoveAll(filepath.Join(base, tenant, repo, "big")); err != nil {
		t.Fatal(err)
	}
	for _, root := range local.shardRoots {
		shards, _ := filepath.Glob(filepath.Join(root, tenant, repo, "damaged", "shard-*"))
		for _, s := range shards {
			_ = os.Truncate(s, 3)
		}
	}

	start := time.Now()
	res, err := Mirror(ctx, local, dst, MirrorOptions{})
	if err != nil || res.Copied != 4 || res.Seen != 5 || res.Unreadable != 1 || res.Failed != 0 {
		t.Fatalf("first pass: %+v %v", res, err)
	}
	if len(res.UnreadableExamples) != 1 || !strings.HasSuffix(res.UnreadableExamples[0], "/damaged") {
		t.Fatalf("%v", res.UnreadableExamples)
	}
	same("big", big)

	put("replaced", []byte("new"))
	put("added", []byte("added"))
	if err := local.DeleteArtifact(ctx, tenant, repo, "deleted"); err != nil {
		t.Fatal(err)
	}
	gate.Set(true)
	if !gate.Drained() {
		t.Fatal("not drained")
	}
	if _, err := local.Put(ctx, tenant, repo, "late", strings.NewReader("x")); !errors.Is(err, ErrWritesPaused) {
		t.Fatalf("upload while paused: %v", err)
	}
	if err := local.DeleteArtifact(ctx, tenant, repo, "added"); !errors.Is(err, ErrWritesPaused) {
		t.Fatalf("deletion while paused: %v", err)
	}
	if err := local.DeleteTenant(ctx, uuid.MustParse(tenant)); !errors.Is(err, ErrWritesPaused) {
		t.Fatalf("tenant deletion while paused: %v", err)
	}
	res, err = Mirror(ctx, local, dst, MirrorOptions{Since: start, Final: true})
	if err != nil || res.Copied != 2 || res.Removed != 1 || res.Unreadable != 1 {
		t.Fatalf("final pass: %+v %v", res, err)
	}
	same("replaced", []byte("new"))
	same("added", []byte("added"))
	same("up/chunk-0", []byte("chunk"))
	if _, err := dst.Open(ctx, tenant, repo, "deleted"); !errors.Is(err, ErrBlobNotFound) {
		t.Fatalf("deleted file still there: %v", err)
	}
}

func TestWriteGateWaitsForRunningUploads(t *testing.T) {
	local, err := NewBlobStorage(StorageConfig{BasePath: t.TempDir(), DataShards: 2, ParityShards: 1})
	if err != nil {
		t.Fatal(err)
	}
	gate := &WriteGate{}
	local.SetWriteGate(gate)
	pr, pw := io.Pipe()
	done := make(chan error)
	go func() {
		_, err := local.Put(context.Background(), uuid.NewString(), uuid.NewString(), "slow", pr)
		done <- err
	}()
	_, _ = pw.Write([]byte("x")) // the upload is running once this returns
	gate.Set(true)
	if gate.Drained() {
		t.Fatal("drained during an upload")
	}
	pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("a running upload must finish: %v", err)
	}
	if !gate.Drained() {
		t.Fatal("not drained after the upload")
	}
}

type refusingStore struct{ *MemoryStore }

func (refusingStore) Put(context.Context, string, io.Reader) error { return errors.New("no space") }

func TestMirrorStopsWhenTheStoreRefuses(t *testing.T) {
	ctx := context.Background()
	local, err := NewBlobStorage(StorageConfig{BasePath: t.TempDir(), DataShards: 2, ParityShards: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := local.Put(ctx, uuid.NewString(), uuid.NewString(), "a", strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	res, err := Mirror(ctx, local, newObjectBlobStorage(t, refusingStore{NewMemoryStore()}), MirrorOptions{Final: true})
	if err != nil || res.Failed != 1 || res.Unreadable != 0 || res.LastError == nil {
		t.Fatalf("%+v %v", res, err)
	}
}

// After the move a deletion also removes the copy left on the old disk.
func TestDeleteAfterMoveRemovesOldCopy(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	cfg := StorageConfig{BasePath: dir, DataShards: 2, ParityShards: 1}
	local, err := NewBlobStorage(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tenant, repo := uuid.NewString(), uuid.NewString()
	if _, err := local.Put(ctx, tenant, repo, "a", strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	cfg.Objects = NewMemoryStore()
	moved, err := NewBlobStorage(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := moved.DeleteArtifact(ctx, tenant, repo, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := local.GetMetadata(ctx, tenant, repo, "a"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the old copy is still there: %v", err)
	}
}
