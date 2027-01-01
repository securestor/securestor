package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseFolders(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data, nas := filepath.Join(root, "data"), filepath.Join(root, "nas")
	for _, d := range []string{filepath.Join(data, "x"), nas} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(data, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	taken := [][2]string{{"STORAGE_PATH", data}, {"BACKUP_DIR", filepath.Join(root, "backups")}, {"PROXY_CACHE_DIR", ""}}

	got, err := parseFolders(" nas="+nas+" , archive="+filepath.Join(root, "not-there")+",", taken)
	if err != nil || len(got) != 2 || got[0] != (Folder{"nas", nas}) || got[1] != (Folder{"archive", filepath.Join(root, "not-there")}) {
		t.Errorf("%v, %v", got, err)
	}
	if got, err := parseFolders("", taken); err != nil || len(got) != 0 {
		t.Errorf("empty: %v, %v", got, err)
	}
	for s, want := range map[string]string{
		"nas": "not name=/path", "NAS=/x": "not name=/path", "nas=relative": "must start with /", "nas=/": "whole disk",
		"nas=" + data:                         "overlaps with STORAGE_PATH",
		"nas=" + data + "/x":                  "overlaps with STORAGE_PATH",
		"nas=" + root:                         "overlaps with",
		"nas=" + root + "/link/x":             "overlaps with STORAGE_PATH",
		"nas=" + root + "/link/new":           "overlaps with STORAGE_PATH",
		"nas=" + root + "/backups/a":          "overlaps with BACKUP_DIR",
		"a=" + nas + ",b=" + nas + "/in":      `overlaps with the folder "a"`,
		"a=" + nas + ",a=" + root + "/other1": "twice",
	} {
		if _, err := parseFolders(s, taken); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", s, err, want)
		}
	}
}
