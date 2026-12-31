package storage

import (
	"bytes"
	"context"
	"testing"
)

// Ported from test/blob_storage_test.go (TestBlobStorage_LargeFile), which
// was removed because it no longer compiled. The case it covered, a 1 MiB
// blob with 10+4 erasure coding, had no equivalent here.
func TestBlobStorageLargeFileTenPlusFour(t *testing.T) {
	ctx := context.Background()
	bs, err := NewBlobStorage(StorageConfig{BasePath: t.TempDir(), DataShards: 10, ParityShards: 4})
	if err != nil {
		t.Fatal(err)
	}

	data := make([]byte, 1024*1024)
	for i := range data {
		data[i] = byte(i % 256)
	}
	if err := bs.UploadArtifact(ctx, "t", "r", "large", bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatalf("upload: %v", err)
	}

	got, err := bs.DownloadArtifact(ctx, "t", "r", "large")
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	if !bytes.Equal(data, got) {
		t.Fatal("1 MiB round trip with 10+4 erasure coding changed the data")
	}

	meta, err := bs.GetMetadata(ctx, "t", "r", "large")
	if err != nil {
		t.Fatalf("metadata: %v", err)
	}
	if meta.OriginalSize != len(data) || meta.DataShards != 10 || meta.ParityShards != 4 || meta.TotalShards != 14 {
		t.Fatalf("metadata = size %d, shards %d+%d total %d; want %d, 10+4 total 14",
			meta.OriginalSize, meta.DataShards, meta.ParityShards, meta.TotalShards, len(data))
	}
}
