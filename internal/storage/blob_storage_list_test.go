package storage

import (
	"bytes"
	"context"
	"reflect"
	"testing"
)

// ListArtifacts must see artifacts stored under the current
// {tenant}/{repository}/{artifact} layout, not only the legacy metadata directory.
func TestBlobStorageListArtifactsFindsCurrentLayout(t *testing.T) {
	ctx := context.Background()
	bs, err := NewBlobStorage(StorageConfig{BasePath: t.TempDir(), DataShards: 4, ParityShards: 2})
	if err != nil {
		t.Fatalf("storage: %v", err)
	}
	payload := []byte("listed artifact")
	if err := bs.UploadArtifact(ctx, "t", "r", "a1", bytes.NewReader(payload), int64(len(payload))); err != nil {
		t.Fatalf("upload: %v", err)
	}

	got, err := bs.ListArtifacts(ctx)
	if err != nil {
		t.Fatalf("ListArtifacts: %v", err)
	}
	if want := []string{"a1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ListArtifacts = %v, want %v", got, want)
	}
}
