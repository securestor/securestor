package replicate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNoDefaultNodes(t *testing.T) {
	t.Setenv("REPLICATION_BUCKETS", "")
	if n := parseStorageNodes(); len(n) != 0 {
		t.Fatalf("nodes that nobody set up: %+v", n)
	}
}

func TestTemporaryNodes(t *testing.T) {
	t.Setenv("STORAGE_PATH", "/app/storage")
	local := func(p string) StorageNode { return StorageNode{Path: p, NodeType: "local"} }
	if local("/app/storage/node1").Temporary() {
		t.Error("temporary without STORAGE_TEMPORARY")
	}
	t.Setenv("STORAGE_TEMPORARY", "true")
	for p, want := range map[string]bool{
		"/app/storage/node1": true, "/app/storage": true,
		"/app/storage2/node1": false, "/mnt/copies": false, "/app/storage/../other": false,
	} {
		if got := local(p).Temporary(); got != want {
			t.Errorf("%s: temporary %v, want %v", p, got, want)
		}
	}
	if (StorageNode{NodeType: "s3"}).Temporary() {
		t.Error("a bucket is never temporary")
	}
}

func TestSameDisk(t *testing.T) {
	dir := t.TempDir()
	if !SameDisk(filepath.Join(dir, "not", "made", "yet"), []string{dir}) {
		t.Error("a folder beside the files is on their disk, also before its first copy")
	}
	if SameDisk(dir, nil) {
		t.Error("no originals on a disk")
	}
	if a, ok := device("/dev/shm"); ok {
		if b, _ := device(dir); a != b && SameDisk("/dev/shm", []string{dir}) {
			t.Error("another filesystem is another disk")
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "not")); err == nil {
		t.Error("the check made a folder")
	}
}
