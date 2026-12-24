package api

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/artifactdata"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/storage"
)

// Charts pushed through the Helm API go to the erasure-coded blob store; the download path
// reads them back through the same store. Charts stored earlier as plain files have no
// storage_id and keep being served from disk.
func TestHelmChartBlobRoundTrip(t *testing.T) {
	blobs, err := storage.NewBlobStorage(storage.StorageConfig{BasePath: t.TempDir(), DataShards: 4, ParityShards: 2})
	if err != nil {
		t.Fatal(err)
	}
	store := &artifactdata.Store{Blobs: blobs}
	tenant, repo := uuid.New(), uuid.New()
	chart := bytes.Repeat([]byte("chart-bytes"), 10_000)

	stored, err := store.Write(context.Background(), tenant, repo, "helm-app-1.0.0-abcd1234", bytes.NewReader(chart), uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &models.Artifact{TenantID: tenant, RepositoryID: repo, Name: "app", Version: "1.0.0", Type: "helm",
		Metadata: map[string]interface{}{"filename": "app-1.0.0.tgz"}}
	stored.Apply(a)
	if !blobStored(a) {
		t.Fatal("a chart written to the store must be recognised as blob-stored")
	}
	r, err := store.Open(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, _ := io.ReadAll(r)
	if !bytes.Equal(got, chart) {
		t.Fatal("chart content changed in storage")
	}
	if a.Checksum[:7] != "sha256:" {
		t.Fatalf("checksum = %q", a.Checksum)
	}

	legacy := &models.Artifact{Metadata: map[string]interface{}{"filename": "old-1.0.0.tgz"}}
	if blobStored(legacy) {
		t.Fatal("a chart without storage_id is a legacy file and must be served from disk")
	}
}
