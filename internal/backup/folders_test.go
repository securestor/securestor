package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Folders on drives are in the backup, and are never restored to the wrong disk.
func TestFoldersOnDrives(t *testing.T) {
	e, _, _ := newTestEngine(t)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "zone")
	if err := os.MkdirAll(filepath.Join(dir, "t", "r"), 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "t", "r", "blob")
	if err := os.WriteFile(file, []byte("plan"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.cfg.More = func(context.Context) ([]Root, error) { return []Root{{Name: "folder-nas", Path: dir}}, nil }
	e.cfg.Locate = func(name string) (string, bool, error) { return dir, name == "folder-nas", nil }
	m, err := e.Create(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if m.Parts[1].Files != 3 {
		t.Errorf("%d files", m.Parts[1].Files)
	}

	// Without the drive nothing is restored, not even the database
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	target := RestoreOptions{DatabaseURL: "postgres://owner@newdb:5432/restored", Blobs: true}
	if err := e.Restore(ctx, m.ID, target); err == nil || !strings.Contains(err.Error(), "mount the drive") {
		t.Errorf("restore without the drive: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the folder of the drive was created: %v", err)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := e.Restore(ctx, m.ID, target); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "plan" {
		t.Errorf("%q, %v", data, err)
	}

	// A missing drive fails the backup instead of leaving files out
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Create(ctx); err == nil {
		t.Error("a backup without the drive was made")
	}
	e.cfg.More = func(context.Context) ([]Root, error) { return nil, errors.New("not mounted") }
	if _, err := e.Create(ctx); err == nil || !strings.Contains(err.Error(), "not mounted") {
		t.Errorf("got %v", err)
	}
}
