package storage

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/uuid"
)

func TestCopyLocalBlobsToObjectStore(t *testing.T) {
	ctx := context.Background()
	local, err := NewBlobStorage(StorageConfig{BasePath: t.TempDir(), DataShards: 4, ParityShards: 2})
	if err != nil {
		t.Fatal(err)
	}
	tenant, repo := uuid.NewString(), uuid.NewString()
	blobs := map[string][]byte{
		"artifact-1":         randomBytes(t, 700_000),
		"upload-9/chunk-0":   randomBytes(t, 10),
		"sha256-abc/layer.x": []byte("small"),
	}
	for id, data := range blobs {
		if _, err := local.Put(ctx, tenant, repo, id, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
	}
	dst := newObjectBlobStorage(t, NewMemoryStore())

	res, err := Copy(ctx, local, dst, true, nil, func(BlobKey, error) {})
	if err != nil || res.Copied != 3 || len(res.Failed) != 0 {
		t.Fatalf("dry run: %+v %v", res, err)
	}
	if _, err := dst.Open(ctx, tenant, repo, "artifact-1"); err == nil {
		t.Fatal("dry run copied data")
	}

	res, err = Copy(ctx, local, dst, false, nil, func(BlobKey, error) {})
	if err != nil || res.Copied != 3 || len(res.Failed) != 0 {
		t.Fatalf("copy: %+v %v", res, err)
	}
	for id, data := range blobs {
		got, err := dst.DownloadArtifact(ctx, tenant, repo, id)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s copied wrong: %v", id, err)
		}
	}
	res, err = Copy(ctx, local, dst, false, nil, func(BlobKey, error) {})
	if err != nil || res.Copied != 0 || res.Skipped != 3 {
		t.Fatalf("second run should skip everything: %+v %v", res, err)
	}
}
