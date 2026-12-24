package storage

import (
	"bytes"
	"context"
	"testing"
)

// A blob written with one shard layout must stay readable after the
// configured layout changes (e.g. ERASURE_DATA_SHARDS 4 -> 8).
func TestBlobStorageReadsBlobsWrittenWithOtherLayout(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	payload := bytes.Repeat([]byte("securestor-erasure-"), 4096)

	writer, err := NewBlobStorage(StorageConfig{BasePath: dir, DataShards: 4, ParityShards: 2})
	if err != nil {
		t.Fatalf("writer: %v", err)
	}
	if err := writer.UploadArtifact(ctx, "t1", "r1", "a1", bytes.NewReader(payload), int64(len(payload))); err != nil {
		t.Fatalf("upload: %v", err)
	}

	reader, err := NewBlobStorage(StorageConfig{BasePath: dir, DataShards: 8, ParityShards: 4})
	if err != nil {
		t.Fatalf("reader: %v", err)
	}
	got, err := reader.DownloadArtifact(ctx, "t1", "r1", "a1")
	if err != nil {
		t.Fatalf("download with different layout: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
	}
}
