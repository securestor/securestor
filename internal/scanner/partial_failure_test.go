package scanner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type stubScanner struct {
	name string
	err  error
}

func (s *stubScanner) Name() string             { return s.name }
func (s *stubScanner) SupportedTypes() []string { return []string{"docker"} }
func (s *stubScanner) IsAvailable() bool        { return true }
func (s *stubScanner) Supports(t string) bool   { return t == "docker" }
func (s *stubScanner) Scan(ctx context.Context, path, artifactType string) (*ScanResult, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &ScanResult{ScannerName: s.name, ArtifactType: artifactType}, nil
}

func TestExecutorKeepsFailedScannerMarkers(t *testing.T) {
	exec := NewParallelExecutor()
	request := &ScanRequest{ArtifactPath: "/tmp/x", ArtifactType: "docker", Timeout: 10e9}
	scanners := []Scanner{
		&stubScanner{name: "ok"},
		&stubScanner{name: "broken", err: errors.New("boom")},
	}

	results, err := exec.Execute(context.Background(), request, scanners)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	aggregated := NewResultAggregator().Aggregate(results)
	if aggregated.FailedScans != 1 || aggregated.SuccessfulScans != 1 {
		t.Fatalf("expected 1 success and 1 failure, got %d/%d", aggregated.SuccessfulScans, aggregated.FailedScans)
	}
}

func TestExecutorAllScannersFailedStillErrors(t *testing.T) {
	exec := NewParallelExecutor()
	request := &ScanRequest{ArtifactPath: "/tmp/x", ArtifactType: "docker", Timeout: 10e9}

	if _, err := exec.Execute(context.Background(), request, []Scanner{&stubScanner{name: "broken", err: errors.New("boom")}}); err == nil {
		t.Fatal("expected error when every scanner fails")
	}
}

func TestIsTarArchive(t *testing.T) {
	dir := t.TempDir()

	tarHeader := make([]byte, 512)
	copy(tarHeader[257:], "ustar")
	tarPath := filepath.Join(dir, "image.tar")
	if err := os.WriteFile(tarPath, tarHeader, 0600); err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(jsonPath, []byte(`{"schemaVersion":2}`), 0600); err != nil {
		t.Fatal(err)
	}

	if !isTarArchive(tarPath) {
		t.Error("expected tar archive to be detected")
	}
	if isTarArchive(jsonPath) {
		t.Error("JSON manifest must not be detected as tar")
	}
}
