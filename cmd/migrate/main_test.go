package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateNumbersAfterTheHighestVersion(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"0002_a.up.sql", "0007_b.up.sql", "0007_b.down.sql", "README.md"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("--"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	up, down, err := create(dir, "add_owner")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(up) != "0008_add_owner.up.sql" || filepath.Base(down) != "0008_add_owner.down.sql" {
		t.Fatalf("created %s, %s", up, down)
	}
	if _, _, err := create(dir, "Bad-Name"); err == nil {
		t.Fatal("invalid name accepted")
	}
}

func TestCreateStartsAfterBaseline(t *testing.T) {
	up, _, err := create(t.TempDir(), "first")
	if err != nil || filepath.Base(up) != "0002_first.up.sql" {
		t.Fatalf("got %s err %v", up, err)
	}
}

func TestRedactHidesPassword(t *testing.T) {
	if got := redact("postgres://u:secret@h/db"); got == "" || strings.Contains(got, "secret") {
		t.Fatalf("redact: %s", got)
	}
}
