package test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestBlobStorage_UploadAndDownload(t *testing.T) {
	// Create temporary directory for testing
	tempDir := t.TempDir()

	// Create blob storage
	config := StorageConfig{
		BasePath:     tempDir,
		DataShards:   4,
		ParityShards: 2,
	}

	bs, err := NewBlobStorage(config)
	if err != nil {
		t.Fatalf("Failed to create blob storage: %v", err)
	}

	ctx := context.Background()
	artifactID := "test-artifact-1"
	originalData := []byte("Hello, SecureStor! This is a test artifact with some data.")

	// Upload artifact
	reader := bytes.NewReader(originalData)
	err = bs.UploadArtifact(ctx, artifactID, reader, int64(len(originalData)))
	if err != nil {
		t.Fatalf("Failed to upload artifact: %v", err)
	}

	// Download artifact
	downloadedData, err := bs.DownloadArtifact(ctx, artifactID)
	if err != nil {
		t.Fatalf("Failed to download artifact: %v", err)
	}

	// Verify data matches
	if !bytes.Equal(originalData, downloadedData) {
		t.Errorf("Downloaded data doesn't match original.\nExpected: %s\nGot: %s",
			string(originalData), string(downloadedData))
	}

	t.Logf("✓ Successfully uploaded and downloaded artifact")
}

func TestBlobStorage_ErasureCodedRecovery(t *testing.T) {
	tempDir := t.TempDir()

	config := StorageConfig{
		BasePath:     tempDir,
		DataShards:   4,
		ParityShards: 2,
	}

	bs, err := NewBlobStorage(config)
	if err != nil {
		t.Fatalf("Failed to create blob storage: %v", err)
	}

	ctx := context.Background()
	artifactID := "test-artifact-recovery"
	originalData := []byte("This data should be recoverable even after losing some shards!")

	// Upload artifact
	reader := bytes.NewReader(originalData)
	err = bs.UploadArtifact(ctx, artifactID, reader, int64(len(originalData)))
	if err != nil {
		t.Fatalf("Failed to upload artifact: %v", err)
	}

	// Simulate shard loss by deleting 2 shards (within tolerance)
	artifactPath := bs.getArtifactPath(artifactID)
	os.Remove(filepath.Join(artifactPath, "shard-0.bin"))
	os.Remove(filepath.Join(artifactPath, "shard-3.bin"))
	t.Logf("Deleted shards 0 and 3 to simulate failure")

	// Download artifact (should still work with erasure coding)
	downloadedData, err := bs.DownloadArtifact(ctx, artifactID)
	if err != nil {
		t.Fatalf("Failed to download artifact after shard loss: %v", err)
	}

	// Verify data matches
	if !bytes.Equal(originalData, downloadedData) {
		t.Errorf("Downloaded data doesn't match after shard loss")
	}

	t.Logf("✓ Successfully recovered data after losing 2 shards")
}

func TestBlobStorage_MetadataRetrieval(t *testing.T) {
	tempDir := t.TempDir()

	config := StorageConfig{
		BasePath:     tempDir,
		DataShards:   4,
		ParityShards: 2,
	}

	bs, err := NewBlobStorage(config)
	if err != nil {
		t.Fatalf("Failed to create blob storage: %v", err)
	}

	ctx := context.Background()
	artifactID := "test-artifact-metadata"
	originalData := []byte("Testing metadata storage and retrieval")

	// Upload artifact
	reader := bytes.NewReader(originalData)
	err = bs.UploadArtifact(ctx, artifactID, reader, int64(len(originalData)))
	if err != nil {
		t.Fatalf("Failed to upload artifact: %v", err)
	}

	// Get metadata
	metadata, err := bs.GetMetadata(ctx, artifactID)
	if err != nil {
		t.Fatalf("Failed to get metadata: %v", err)
	}

	// Verify metadata
	if metadata.ArtifactID != artifactID {
		t.Errorf("Expected artifact ID %s, got %s", artifactID, metadata.ArtifactID)
	}

	if metadata.OriginalSize != len(originalData) {
		t.Errorf("Expected size %d, got %d", len(originalData), metadata.OriginalSize)
	}

	if metadata.DataShards != 4 {
		t.Errorf("Expected 4 data shards, got %d", metadata.DataShards)
	}

	if metadata.ParityShards != 2 {
		t.Errorf("Expected 2 parity shards, got %d", metadata.ParityShards)
	}

	if metadata.TotalShards != 6 {
		t.Errorf("Expected 6 total shards, got %d", metadata.TotalShards)
	}

	if len(metadata.ShardChecksums) != 6 {
		t.Errorf("Expected 6 shard checksums, got %d", len(metadata.ShardChecksums))
	}

	t.Logf("✓ Metadata retrieved correctly")
}

func TestBlobStorage_DeleteArtifact(t *testing.T) {
	tempDir := t.TempDir()

	config := StorageConfig{
		BasePath:     tempDir,
		DataShards:   4,
		ParityShards: 2,
	}

	bs, err := NewBlobStorage(config)
	if err != nil {
		t.Fatalf("Failed to create blob storage: %v", err)
	}

	ctx := context.Background()
	artifactID := "test-artifact-delete"
	originalData := []byte("This artifact will be deleted")

	// Upload artifact
	reader := bytes.NewReader(originalData)
	err = bs.UploadArtifact(ctx, artifactID, reader, int64(len(originalData)))
	if err != nil {
		t.Fatalf("Failed to upload artifact: %v", err)
	}

	// Verify artifact exists
	_, err = bs.GetMetadata(ctx, artifactID)
	if err != nil {
		t.Fatalf("Artifact should exist: %v", err)
	}

	// Delete artifact
	err = bs.DeleteArtifact(ctx, artifactID)
	if err != nil {
		t.Fatalf("Failed to delete artifact: %v", err)
	}

	// Verify artifact is deleted
	_, err = bs.GetMetadata(ctx, artifactID)
	if err == nil {
		t.Errorf("Artifact should be deleted")
	}

	// Verify shards are deleted
	artifactPath := bs.getArtifactPath(artifactID)
	if _, err := os.Stat(artifactPath); !os.IsNotExist(err) {
		t.Errorf("Artifact directory should be deleted")
	}

	t.Logf("✓ Artifact deleted successfully")
}

func TestBlobStorage_ListArtifacts(t *testing.T) {
	tempDir := t.TempDir()

	config := StorageConfig{
		BasePath:     tempDir,
		DataShards:   4,
		ParityShards: 2,
	}

	bs, err := NewBlobStorage(config)
	if err != nil {
		t.Fatalf("Failed to create blob storage: %v", err)
	}

	ctx := context.Background()

	// Upload multiple artifacts
	artifacts := []string{"artifact-1", "artifact-2", "artifact-3"}
	for _, artifactID := range artifacts {
		data := []byte("Test data for " + artifactID)
		reader := bytes.NewReader(data)
		err = bs.UploadArtifact(ctx, artifactID, reader, int64(len(data)))
		if err != nil {
			t.Fatalf("Failed to upload %s: %v", artifactID, err)
		}
	}

	// List artifacts
	list, err := bs.ListArtifacts(ctx)
	if err != nil {
		t.Fatalf("Failed to list artifacts: %v", err)
	}

	// Verify count
	if len(list) != len(artifacts) {
		t.Errorf("Expected %d artifacts, got %d", len(artifacts), len(list))
	}

	// Verify all artifacts are in the list
	artifactMap := make(map[string]bool)
	for _, id := range list {
		artifactMap[id] = true
	}

	for _, expected := range artifacts {
		if !artifactMap[expected] {
			t.Errorf("Expected artifact %s not found in list", expected)
		}
	}

	t.Logf("✓ Listed %d artifacts correctly", len(list))
}

func TestBlobStorage_VerifyIntegrity(t *testing.T) {
	tempDir := t.TempDir()

	config := StorageConfig{
		BasePath:     tempDir,
		DataShards:   4,
		ParityShards: 2,
	}

	bs, err := NewBlobStorage(config)
	if err != nil {
		t.Fatalf("Failed to create blob storage: %v", err)
	}

	ctx := context.Background()
	artifactID := "test-artifact-integrity"
	originalData := []byte("Testing integrity verification")

	// Upload artifact
	reader := bytes.NewReader(originalData)
	err = bs.UploadArtifact(ctx, artifactID, reader, int64(len(originalData)))
	if err != nil {
		t.Fatalf("Failed to upload artifact: %v", err)
	}

	// Verify integrity (should be valid)
	isValid, corrupted, err := bs.VerifyIntegrity(ctx, artifactID)
	if err != nil {
		t.Fatalf("Failed to verify integrity: %v", err)
	}

	if !isValid {
		t.Errorf("Expected valid integrity, got invalid")
	}

	if len(corrupted) != 0 {
		t.Errorf("Expected no corrupted shards, got %d", len(corrupted))
	}

	// Corrupt a shard
	shardPath := bs.getShardPath(artifactID, 0)
	err = os.WriteFile(shardPath, []byte("corrupted data"), 0644)
	if err != nil {
		t.Fatalf("Failed to corrupt shard: %v", err)
	}

	// Verify integrity (should be invalid)
	isValid, corrupted, err = bs.VerifyIntegrity(ctx, artifactID)
	if err != nil {
		t.Fatalf("Failed to verify integrity after corruption: %v", err)
	}

	if isValid {
		t.Errorf("Expected invalid integrity after corruption")
	}

	if len(corrupted) != 1 {
		t.Errorf("Expected 1 corrupted shard, got %d", len(corrupted))
	}

	if corrupted[0] != 0 {
		t.Errorf("Expected shard 0 to be corrupted, got shard %d", corrupted[0])
	}

	t.Logf("✓ Integrity verification works correctly")
}

func TestBlobStorage_GetStorageStats(t *testing.T) {
	tempDir := t.TempDir()

	config := StorageConfig{
		BasePath:     tempDir,
		DataShards:   4,
		ParityShards: 2,
	}

	bs, err := NewBlobStorage(config)
	if err != nil {
		t.Fatalf("Failed to create blob storage: %v", err)
	}

	ctx := context.Background()

	// Upload multiple artifacts
	artifacts := map[string][]byte{
		"artifact-1": []byte("Small data"),
		"artifact-2": []byte("Medium sized data for testing"),
		"artifact-3": []byte("Larger data with more content to test storage statistics"),
	}

	totalSize := int64(0)
	for artifactID, data := range artifacts {
		reader := bytes.NewReader(data)
		err = bs.UploadArtifact(ctx, artifactID, reader, int64(len(data)))
		if err != nil {
			t.Fatalf("Failed to upload %s: %v", artifactID, err)
		}
		totalSize += int64(len(data))
	}

	// Get storage stats
	stats, err := bs.GetStorageStats(ctx)
	if err != nil {
		t.Fatalf("Failed to get storage stats: %v", err)
	}

	// Verify stats
	if stats.ArtifactCount != len(artifacts) {
		t.Errorf("Expected %d artifacts, got %d", len(artifacts), stats.ArtifactCount)
	}

	if stats.TotalSize != totalSize {
		t.Errorf("Expected total size %d, got %d", totalSize, stats.TotalSize)
	}

	expectedShards := len(artifacts) * 6 // Each artifact has 6 shards (4 data + 2 parity)
	if stats.ShardCount != expectedShards {
		t.Errorf("Expected %d shards, got %d", expectedShards, stats.ShardCount)
	}

	t.Logf("✓ Storage stats: %d artifacts, %d bytes, %d shards",
		stats.ArtifactCount, stats.TotalSize, stats.ShardCount)
}

func TestBlobStorage_LargeFile(t *testing.T) {
	tempDir := t.TempDir()

	config := StorageConfig{
		BasePath:     tempDir,
		DataShards:   10,
		ParityShards: 4,
	}

	bs, err := NewBlobStorage(config)
	if err != nil {
		t.Fatalf("Failed to create blob storage: %v", err)
	}

	ctx := context.Background()
	artifactID := "large-artifact"

	// Create 1MB of data
	originalData := make([]byte, 1024*1024)
	for i := range originalData {
		originalData[i] = byte(i % 256)
	}

	// Upload
	reader := bytes.NewReader(originalData)
	err = bs.UploadArtifact(ctx, artifactID, reader, int64(len(originalData)))
	if err != nil {
		t.Fatalf("Failed to upload large artifact: %v", err)
	}

	// Download
	downloadedData, err := bs.DownloadArtifact(ctx, artifactID)
	if err != nil {
		t.Fatalf("Failed to download large artifact: %v", err)
	}

	// Verify
	if !bytes.Equal(originalData, downloadedData) {
		t.Errorf("Large file data mismatch")
	}

	t.Logf("✓ Successfully handled 1MB file with 10+4 erasure coding")
}
