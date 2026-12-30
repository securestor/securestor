package storage

import (
	"bytes"
	"context"
	"path/filepath"
	"reflect"
	"testing"
)

const (
	listTenantID     = "6f1c2a3e-4b5d-4e6f-8a9b-0c1d2e3f4a5b"
	listRepositoryID = "7a2d3b4f-5c6e-4f70-9b8c-1d2e3f4a5b6c"
)

// ListArtifacts must see artifacts stored under the current
// {tenant}/{repository}/{artifact} layout, not only the legacy metadata directory.
func TestBlobStorageListArtifactsFindsCurrentLayout(t *testing.T) {
	tests := []struct {
		name       string
		shardPaths func(base string) []string
	}{
		{name: "single base path", shardPaths: func(string) []string { return nil }},
		{name: "shard folders inside base path", shardPaths: func(base string) []string {
			return []string{filepath.Join(base, "disk1"), filepath.Join(base, "disk2"), filepath.Join(base, "disk3")}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			base := t.TempDir()
			bs, err := NewBlobStorage(StorageConfig{
				BasePath:     base,
				ShardPaths:   tt.shardPaths(base),
				DataShards:   4,
				ParityShards: 2,
			})
			if err != nil {
				t.Fatalf("storage: %v", err)
			}
			payload := []byte("listed artifact")
			if err := bs.UploadArtifact(ctx, listTenantID, listRepositoryID, "a1", bytes.NewReader(payload), int64(len(payload))); err != nil {
				t.Fatalf("upload: %v", err)
			}

			got, err := bs.ListArtifacts(ctx)
			if err != nil {
				t.Fatalf("ListArtifacts: %v", err)
			}
			if want := []string{"a1"}; !reflect.DeepEqual(got, want) {
				t.Fatalf("ListArtifacts = %v, want %v", got, want)
			}
		})
	}
}
