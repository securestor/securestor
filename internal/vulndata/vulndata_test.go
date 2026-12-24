package vulndata

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func folder(t *testing.T, root, name string, complete bool, at time.Time) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if complete {
		mark := filepath.Join(dir, CompleteMark)
		if err := os.WriteFile(mark, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(mark, at, at)
	}
	_ = os.Chtimes(dir, at, at)
}

func count(root string) int { left, _ := os.ReadDir(root); return len(left) }

func TestOldFolders(t *testing.T) {
	root, old := t.TempDir(), time.Now().Add(-3*time.Hour)
	folder(t, root, "20260101T000000.000", false, old)
	folder(t, root, "20260102T000000.000", false, time.Now()) // may still be running
	RemoveOld(root, "", time.Time{})
	if count(root) != 1 {
		t.Error("an interrupted first download was kept, or a running one removed")
	}
	folder(t, root, "20260101T000000.000", true, old)
	folder(t, root, "20260102T000000.000", true, old)
	folder(t, root, "20260103T000000.000", false, old) // interrupted
	newest, at := Current(root)
	if filepath.Base(newest) != "20260102T000000.000" {
		t.Fatalf("current is %s", newest)
	}
	RemoveOld(root, newest, time.Now())
	if count(root) != 3 {
		t.Error("the previous database was removed while scans may use it")
	}
	RemoveOld(root, newest, at)
	if count(root) != 1 {
		t.Error("old folders were kept")
	}
}

func TestUpdate(t *testing.T) {
	bin, root := t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	set := Set{Name: "x", Program: "fetch", Every: time.Hour, Env: "X_HOME", Fetch: [][]string{{"a"}, {"b"}}}
	program := func(script string) {
		if err := os.WriteFile(filepath.Join(bin, "fetch"), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	for _, broken := range []string{"exit 1", "true", `[ "$1" = a ] && head -c 2000000 /dev/zero > "$X_HOME/a"`} {
		program(broken)
		if ok, err := Update(ctx, root, set); ok || err == nil || count(root) != 0 {
			t.Errorf("%q: %v %v, %d folders", broken, ok, err, count(root))
		}
	}
	program(`head -c 1000000 /dev/zero > "$X_HOME/$1"`)
	if ok, err := Update(ctx, root, set); !ok || err != nil {
		t.Fatal(ok, err)
	}
	program("exit 1")
	if ok, err := Update(ctx, root, set); ok || err != nil {
		t.Errorf("a recent database was updated: %v %v", ok, err)
	}
	set.Every = 0
	if _, err := Update(ctx, root, set); err == nil {
		t.Error("no error")
	}
	if dir, _ := Current(root); dir == "" {
		t.Error("a failed update removed the current database")
	}
}
