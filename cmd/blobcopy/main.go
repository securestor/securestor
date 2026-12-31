// Command blobcopy copies the blobs kept on local disk into the object store
// named by the BLOB_* settings, for moving an installation to S3, GCS or
// Azure Blob Storage:
//
//	BLOB_BACKEND=s3 BLOB_BUCKET=artifacts BLOB_S3_REGION=eu-west-1 \
//	  blobcopy -storage /app/data/storage -dry-run
//
// It reads the erasure-coded local store (ERASURE_* settings, as the server
// does), checks the SHA-256 of every copy, and skips blobs the bucket already
// holds, so it can be run again after an interruption. Run it with the API
// stopped, or run it twice: once live and once after stopping writes, then
// start the API with the BLOB_* settings. DATABASE_URL must lead to the
// installation's database: repositories in a confined storage zone are listed
// and stay on the disk.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/logger"
	"github.com/securestor/securestor/internal/storage"
	"github.com/securestor/securestor/internal/zones"
)

func main() {
	logger.SetupFromEnv("blobcopy")
	storagePath := flag.String("storage", os.Getenv("STORAGE_PATH"), "local blob storage directory (default $STORAGE_PATH)")
	dryRun := flag.Bool("dry-run", false, "list what would be copied without copying")
	verbose := flag.Bool("v", false, "print every blob")
	flag.Parse()
	if *storagePath == "" {
		fail("set -storage or STORAGE_PATH")
	}

	cfg, err := config.Load()
	if err != nil {
		fail("configuration: %v", err)
	}
	oc := storage.ObjectStoreConfigFromEnv()
	if !oc.Enabled() {
		fail("set BLOB_BACKEND (s3, gcs or azure) and BLOB_BUCKET for the destination")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	src, err := storage.NewBlobStorage(storage.StorageConfig{
		BasePath:     *storagePath,
		DataShards:   cfg.ErasureDataShards,
		ParityShards: cfg.ErasureParityShards,
		ShardPaths:   cfg.ErasureShardPaths,
	})
	if err != nil {
		fail("local storage: %v", err)
	}
	store, err := storage.NewObjectStore(ctx, oc)
	if err != nil {
		fail("object store: %v", err)
	}
	tmp, err := os.MkdirTemp("", "blobcopy-")
	if err != nil {
		fail("%v", err)
	}
	defer os.RemoveAll(tmp)
	dst, err := storage.NewBlobStorage(storage.StorageConfig{BasePath: tmp, DataShards: cfg.ErasureDataShards, ParityShards: cfg.ErasureParityShards, Objects: store})
	if err != nil {
		fail("object storage: %v", err)
	}

	// Repositories whose files may not leave their storage zone stay
	db, err := database.NewPostgresDB(cfg.DatabaseURL)
	if err != nil {
		fail("database (it says which repositories may be copied): %v", err)
	}
	confined, err := zones.ConfinedRepositories(ctx, db)
	db.Close()
	if err != nil {
		fail("%v", err)
	}
	for id, name := range confined {
		fmt.Printf("not copied, because files may not leave the storage zone: repository %s (%s)\n", name, id)
	}

	verb := "copying"
	if *dryRun {
		verb = "would copy"
	}
	fmt.Printf("%s blobs from %s to %s\n", verb, *storagePath, store)
	res, err := storage.Copy(ctx, src, dst, *dryRun, func(k storage.BlobKey) bool {
		id, err := uuid.Parse(k.RepositoryID)
		_, stays := confined[id]
		return err != nil || stays
	}, func(k storage.BlobKey, err error) {
		switch {
		case err != nil:
			fmt.Fprintf(os.Stderr, "FAILED %s/%s/%s: %v\n", k.TenantID, k.RepositoryID, k.ArtifactID, err)
		case *verbose:
			fmt.Printf("%s %s/%s/%s\n", verb, k.TenantID, k.RepositoryID, k.ArtifactID)
		}
	})
	fmt.Printf("%d copied (%d bytes), %d already present, %d left in their storage zone, %d failed\n", res.Copied, res.Bytes, res.Skipped, res.Left, len(res.Failed))
	if err != nil {
		fail("%v", err)
	}
	if len(res.Failed) > 0 {
		fmt.Fprintln(os.Stderr, strings.Join(res.Failed, "\n"))
		os.Exit(1)
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "blobcopy: "+format+"\n", args...)
	os.Exit(2)
}
