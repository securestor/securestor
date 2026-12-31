package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/api"
	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/logger"
	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/storage"
)

func main() {
	logger.SetupFromEnv("replicate-s3")
	slog.Info("starting S3 replication tool")

	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		fatal("failed to load configuration", err)
	}

	// Initialize database
	db, err := database.NewPostgresDB(cfg.DatabaseURL)
	if err != nil {
		fatal("failed to connect to database", err)
	}
	defer db.Close()

	// Get tenant ID (default to admin-org)
	tenantID := os.Getenv("TENANT_ID")
	if tenantID == "" {
		tenantID = "00000000-0000-0000-0000-000000000001" // admin-org
	}

	// The storage nodes' secret keys are encrypted with the KMS
	kms, err := api.NewKMSClient(context.Background(), cfg)
	if err != nil {
		fatal("failed to create the KMS client", err)
	}
	replicate.SetSecretKeys(kms, cfg.AWSKMSKeyID)

	// Initialize replication service with database
	rs := replicate.InitReplicationServiceWithDB(db, tenantID)

	// Get all artifacts from database
	artifacts, err := getArtifacts(db, tenantID)
	if err != nil {
		fatal("failed to get artifacts", err)
	}

	slog.Info("found artifacts to replicate", "tenant_id", tenantID, "count", len(artifacts))

	// Initialize blob storage
	blobStorage, err := storage.NewBlobStorage(storage.StorageConfig{
		BasePath:     cfg.StoragePath,
		DataShards:   6,
		ParityShards: 3,
	})
	if err != nil {
		fatal("failed to initialize blob storage", err)
	}

	// Replicate each artifact
	successCount := 0
	failCount := 0
	skipCount := 0

	for i, artifact := range artifacts {
		slog.Info("replicating artifact", "index", i+1, "total", len(artifacts), "artifact_id", artifact.ArtifactID, "artifact_name", artifact.Name, "artifact_version", artifact.Version)

		repositoryID, err := uuid.Parse(artifact.RepositoryID)
		if err != nil {
			slog.Error("invalid repository", "artifact_id", artifact.ArtifactID, "error", err)
			failCount++
			continue
		}

		// Download artifact from blob storage
		data, err := blobStorage.DownloadArtifact(context.Background(), tenantID, artifact.RepositoryID, artifact.ArtifactID)
		if err != nil {
			slog.Error("failed to download artifact", "artifact_id", artifact.ArtifactID, "error", err)
			failCount++
			continue
		}

		// Replicate to all nodes (including S3)
		bucketName := fmt.Sprintf("%s/%s", artifact.RepositoryID, artifact.Type)
		filename := fmt.Sprintf("%s-%s", artifact.Name, artifact.Version)

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		result, err := rs.ReplicateFile(ctx, repositoryID, bucketName, filename, data)
		cancel()

		if errors.Is(err, replicate.ErrCopiesOff) {
			slog.Info("not copied: copies are turned off for this tenant or repository", "artifact_id", artifact.ArtifactID, "repository_id", artifact.RepositoryID)
			skipCount++
		} else if err != nil {
			slog.Error("replication failed", "artifact_id", artifact.ArtifactID, "error", err)
			failCount++
		} else {
			slog.Info("artifact replicated", "artifact_id", artifact.ArtifactID, "replicas", result.ActualReplicas, "checksum", result.Checksum)
			successCount++
		}
	}

	slog.Info("replication finished", "succeeded", successCount, "failed", failCount, "copies_off", skipCount, "total", len(artifacts))
}

// fatal logs err and exits.
func fatal(msg string, err error) {
	slog.Error(msg, "error", err)
	os.Exit(1)
}

type Artifact struct {
	ArtifactID   string
	RepositoryID string
	Name         string
	Version      string
	Type         string
}

func getArtifacts(db *sql.DB, tenantID string) ([]Artifact, error) {
	query := `
		SELECT artifact_id, repository_id, name, version, type
		FROM artifacts
		WHERE tenant_id = $1
		ORDER BY uploaded_at DESC
	`

	rows, err := db.Query(query, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to query artifacts: %w", err)
	}
	defer rows.Close()

	artifacts := []Artifact{}
	for rows.Next() {
		var a Artifact
		if err := rows.Scan(&a.ArtifactID, &a.RepositoryID, &a.Name, &a.Version, &a.Type); err != nil {
			return nil, fmt.Errorf("failed to scan artifact: %w", err)
		}
		artifacts = append(artifacts, a)
	}

	return artifacts, nil
}
