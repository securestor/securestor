package api

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/service"
)

// Without nodes that somebody set up nothing is copied, and none is saved.
func TestNoNodesNoCopies(t *testing.T) {
	f := newRecallFixture(t)
	t.Setenv("REPLICATION_BUCKETS", "")
	f.exec(`DELETE FROM replication_nodes WHERE tenant_id = $1`, f.tenant)
	svc := replicate.InitReplicationServiceWithDB(f.db, f.tenant.String())
	if _, err := svc.ReplicateFile(f.ctx, uuid.Nil, "proxy/npm", "x", []byte("x")); !errors.Is(err, replicate.ErrCopiesOff) {
		t.Fatalf("without nodes: %v", err)
	}
	var n int
	if f.scan(&n, `SELECT count(*) FROM replication_nodes WHERE tenant_id = $1`, f.tenant); n != 0 {
		t.Fatalf("%d nodes appeared", n)
	}
	if got := f.call("GET", "/copies", "", 200); got["enabled"] != true || got["nodes"] != 0.0 {
		t.Fatal(got)
	}

	// One node is enough
	dir := t.TempDir()
	f.exec(`INSERT INTO replication_nodes (tenant_id, node_name, node_path, priority) VALUES ($1, 'nas', $2, 1)`, f.tenant, dir)
	res, err := svc.ReplicateFile(f.ctx, uuid.Nil, "proxy/npm", "x", []byte("x"))
	if err != nil || !res.Success || f.on(dir, "x") != 1 {
		t.Fatalf("one node: %+v, %v", res, err)
	}
	if got := f.call("GET", "/copies", "", 200); got["nodes"] != 1.0 {
		t.Fatal(got)
	}

	cfg := service.NewReplicationConfigService(f.db)
	cfg.Originals = []string{f.base}
	nodes, err := cfg.GetReplicationNodes(f.tenant)
	if err != nil || len(nodes) != 1 || !nodes[0].SameDisk || nodes[0].Temporary {
		t.Fatalf("%+v, %v", nodes, err)
	}
}

// A pod's own folder is empty again after a restart. That must neither hold up
// removals and recalls nor get new copies.
func TestTemporaryNodesDoNotHoldUpRemovals(t *testing.T) {
	f := newRecallFixture(t)
	repo := f.repo()
	f.put(repo, "one")
	var marked int
	f.wait("marked nodes", func() bool {
		f.scan(&marked, `SELECT count(*) FROM replication_nodes WHERE tenant_id = $1 AND marked_path = node_path`, f.tenant)
		return marked == 2
	})
	for _, dir := range []string{f.node, f.disabled} {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.blobs.DeleteCopies(f.ctx, f.tenant, repo, "one", uuid.Nil); err == nil {
		t.Fatal("a missing disk must hold up the removal")
	}
	t.Setenv("STORAGE_TEMPORARY", "true")
	t.Setenv("STORAGE_PATH", filepath.Dir(filepath.Dir(f.node)))
	if err := f.blobs.DeleteCopies(f.ctx, f.tenant, repo, "one", uuid.Nil); err != nil {
		t.Fatal(err)
	}
	if got := f.call("GET", "/copies", "", 200); got["nodes"] != 1.0 { // the bucket
		t.Fatal(got)
	}
	svc := replicate.InitReplicationServiceWithDB(f.db, f.tenant.String())
	if _, err := svc.ReplicateFile(f.ctx, uuid.Nil, "proxy/npm", "two", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if n := f.on(f.node, "two") + f.on(f.disabled, "two"); n != 0 {
		t.Fatalf("%d copies in temporary storage", n)
	}

	f.call("PUT", "/copies", `{"enabled":false}`, 200)
	f.call("POST", "/copies/recalls", `{"all":true}`, 202)
	f.due()
	r := f.latest()
	if r.State == "open" {
		t.Fatalf("%+v", r)
	}
	notes := 0
	for _, target := range r.Targets {
		if target.Note != "" {
			notes++
		}
	}
	if notes != 2 {
		t.Errorf("the receipt must say that two folders were not checked: %+v", r.Targets)
	}
}
