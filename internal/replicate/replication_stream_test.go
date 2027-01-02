package replicate

import (
	"bytes"
	"context"
	"github.com/google/uuid"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func testService(t *testing.T, nodes []StorageNode) *ReplicationService {
	return &ReplicationService{storageNodes: nodes, healthStatus: map[string]NodeHealth{}}
}

type countingReader struct {
	*bytes.Reader
	opens *int32
}

func (countingReader) Close() error { return nil }

// Every node gets its own reader of the source (nothing is buffered), results
// are collected without data races, and a failing node is reported.
func TestReplicateStreamToNodes(t *testing.T) {
	data := make([]byte, 3<<20)
	rand.New(rand.NewSource(1)).Read(data)
	dirs := []string{t.TempDir(), t.TempDir()}
	blocked := filepath.Join(t.TempDir(), "file")
	os.WriteFile(blocked, nil, 0o600) // a node whose path is a file cannot be written
	rs := testService(t, []StorageNode{
		{ID: "a", Path: dirs[0], NodeType: "local"},
		{ID: "b", Path: dirs[1], NodeType: "local"},
		{ID: "bad", Path: blocked, NodeType: "local"},
	})
	var opens int32
	open := func() (io.ReadSeekCloser, error) {
		atomic.AddInt32(&opens, 1)
		return countingReader{bytes.NewReader(data), &opens}, nil
	}
	res, err := rs.ReplicateStream(context.Background(), uuid.New(), "repo/art", "art", open)
	if err != nil {
		t.Fatal(err)
	}
	if res.ActualReplicas != 2 || len(res.FailedNodes) != 1 || res.FailedNodes[0] != "bad" || opens != 4 {
		t.Fatalf("result %+v, opens %d", res, opens)
	}
	for _, d := range dirs {
		got, err := os.ReadFile(filepath.Join(d, "repo", "art", "art"))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("replica in %s wrong: %v", d, err)
		}
	}
	// Fewer than two good replicas is an error
	rs = testService(t, []StorageNode{{ID: "a", Path: dirs[0]}, {ID: "bad", Path: blocked}})
	if _, err := rs.ReplicateStream(context.Background(), uuid.New(), "x", "y", open); err == nil || !strings.Contains(err.Error(), "insufficient replicas") {
		t.Fatalf("got %v", err)
	}
}

// A copy never lands outside the folder of its node.
func TestReplicateStaysInNode(t *testing.T) {
	top := t.TempDir()
	node := StorageNode{ID: "a", Path: filepath.Join(top, "node"), NodeType: "local"}
	rs := testService(t, []StorageNode{node})
	for _, name := range [][2]string{{"../out", "x"}, {"repo", "../../x"}, {"repo/../..", "x"}, {"repo", "/x"}, {"", "x"}, {"repo", ""}} {
		if err := rs.replicateToNode(context.Background(), node, name[0], name[1], strings.NewReader("data")); err == nil || !strings.Contains(err.Error(), "invalid name") {
			t.Errorf("%q: got %v", name, err)
		}
	}
	if files, err := os.ReadDir(top); err != nil || len(files) != 0 {
		t.Errorf("files were written: %v %v", files, err)
	}
}

// Cached public packages keep the path that they have in their registry.
func TestReplicateNestedPath(t *testing.T) {
	node := StorageNode{ID: "a", Path: t.TempDir(), NodeType: "local"}
	rs := testService(t, []StorageNode{node})
	const name = "@acme/tool/-/tool-1.0.0.tgz"
	// A version list that an earlier version left where the folder has to be
	old := filepath.Join(node.Path, "repo/proxy/npm/@acme/tool")
	if err := os.MkdirAll(filepath.Dir(old), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"first", "second"} { // the second replaces the first
		if err := rs.replicateToLocal(context.Background(), node, "repo/proxy/npm", name, strings.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(filepath.Join(node.Path, "repo/proxy/npm", name)); err != nil || string(got) != data {
			t.Fatalf("copy: %q, %v", got, err)
		}
	}
	// Only files below the folder of the copies are replaced
	if err := rs.replicateToLocal(context.Background(), node, "repo/proxy/npm/"+name, "x/y", strings.NewReader("z")); err == nil {
		t.Error("a file in place of the folder was replaced")
	}
}
