package zones

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/replicate"
)

func addNode(t *testing.T, m *Manager, tenant uuid.UUID, name, kind, path, endpoint, bucket, prefix string) string {
	t.Helper()
	id := uuid.NewString()
	_, err := m.DB.Exec(`INSERT INTO replication_nodes (id, tenant_id, node_name, node_path, priority, node_type, is_active, s3_endpoint, s3_bucket, s3_path_prefix, s3_region, s3_access_key, s3_secret_key)
		VALUES ($1, $2, $3, $4, 1, $5, true, $6, $7, $8, 'us-east-1', $9, $10)`, id, tenant, name, path, kind, endpoint, bucket, prefix,
		os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"))
	must(t, err)
	return id
}

func TestIntegrationConvertNodes(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	dir, drive, elsewhere := t.TempDir(), t.TempDir(), t.TempDir()
	m := folderServer(t, db, dir, drive)
	recalls := &replicate.Recalls{DB: db, Copies: replicate.NewCopies(db), Zones: m}
	m.RetireNode = recalls.Retire
	m.Default.SetDatabase(db)
	a, b := newRepo(t, db), newRepo(t, db)
	c := testStore(t)
	folder := m.Folders[0].Path
	one := addNode(t, m, a.tenant, "disk", "local", folder, "", "", "")
	addNode(t, m, b.tenant, "the same disk", "local", folder+"/", "", "", "")
	two := addNode(t, m, a.tenant, "bucket", "s3", "", c.Endpoint, c.Bucket, c.Prefix)
	three := addNode(t, m, a.tenant, "unapproved", "local", elsewhere, "", "", "")

	nodeFile := func(r repo, id string) string { return filepath.Join(folder, r.id.String(), id, id) }
	arrive := func(path string) {
		t.Helper()
		for i := 0; ; i++ {
			if _, err := os.Stat(path); err == nil {
				return
			}
			if i > 200 {
				t.Fatalf("no copy on the node: %s", path)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	data := random(5000)
	put(t, m, a.key("x"), data)
	put(t, m, b.key("y"), data)
	arrive(nodeFile(a, "x"))
	arrive(nodeFile(b, "y"))
	settled := func() {
		t.Helper()
		for i := 0; rows(t, db, `SELECT count(*) FROM copies_in_progress`) > 0; i++ {
			if i > 300 {
				t.Fatal("copies to nodes do not end")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	settled()
	if n := len(objects(t, c)); n != 1 {
		t.Fatalf("%d copies in the node's bucket, want 1", n)
	}

	_, _, err := m.ConvertNode(ctx, three, "", "admin")
	wantRefused(t, err, "STORAGE_ZONE_DIRS")
	_, err = replicate.SetTenant(ctx, db, b.tenant, false)
	must(t, err)
	_, _, err = m.ConvertNode(ctx, one, "", "admin")
	wantRefused(t, err, "turned off")
	_, err = replicate.SetTenant(ctx, db, b.tenant, true)
	must(t, err)

	zone, _, err := m.ConvertNode(ctx, one, "Second disk", "admin")
	must(t, err)
	_, _, err = m.ConvertNode(ctx, one, "", "admin")
	wantRefused(t, err, "already")
	must(t, m.FinishNodes(ctx))
	if _, err := os.Stat(nodeFile(a, "x")); err != nil {
		t.Fatal("the old copy is gone before the zone has one")
	}
	bucket, res, err := m.ConvertNode(ctx, two, "", "admin")
	if err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	must(t, m.RecordOldFiles(ctx))
	nodes, err := m.Nodes(ctx)
	must(t, err)
	if len(nodes) != 4 || nodes[0].Converting == nil && nodes[1].Converting == nil {
		t.Fatalf("nodes %+v", nodes)
	}
	copied(t, db, m)
	settled()
	must(t, m.FinishNodes(ctx))
	for _, p := range []string{nodeFile(a, "x"), nodeFile(b, "y")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("the old copy is left on the node: %v", err)
		}
	}
	if n := rows(t, db, `SELECT count(*) FROM replication_nodes WHERE tenant_id IN ($1, $2)`, a.tenant, b.tenant); n != 1 {
		t.Errorf("%d nodes left, want the one that was not converted", n)
	}
	if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE zone_id = $1 AND state = 'stored'`, zone); n != 2 {
		t.Errorf("%d copies in the folder zone, want 2", n)
	}
	if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE zone_id = $1 AND state = 'stored'`, bucket); n != 1 {
		t.Errorf("%d copies in the bucket zone, want 1", n)
	}
	if n := len(objects(t, c)); n != 2 { // the copy, and the marker of the zone
		t.Errorf("%d objects in the bucket, want 2", n)
	}
	must(t, os.RemoveAll(filepath.Join(dir, a.tenant.String())))
	want(t, m, a.key("x"), data)
}

// A node that is down gets its copies later, and the other node not again.
func TestIntegrationNodeRetries(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m := newServer(t, db, t.TempDir(), nil)
	m.Default.SetDatabase(db)
	r := newRepo(t, db)
	works, c := t.TempDir(), testStore(t)
	g := gated(t, c)
	addNode(t, m, r.tenant, "works", "local", works, "", "", "")
	down := addNode(t, m, r.tenant, "down", "s3", "", c.Endpoint, c.Bucket, c.Prefix)
	g.set(true)
	put(t, m, r.key("x"), random(100))
	for i := 0; rows(t, db, `SELECT count(*) FROM node_copies_waiting WHERE node_ids = ARRAY[$1]`, down) == 0; i++ {
		if i > 600 {
			t.Fatal("a failed copy was not written down")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if n, err := replicate.CountWaiting(ctx, db, r.tenant); err != nil || n != 1 {
		t.Errorf("%d files waiting, %v", n, err)
	}
	g.set(false)
	file := filepath.Join(works, r.id.String(), "x", "x")
	must(t, os.Remove(file))
	_, err := db.Exec(`UPDATE node_copies_waiting SET next_attempt_at = now()`)
	must(t, err)
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go m.Default.RetryNodeCopies(rctx)
	for i := 0; rows(t, db, `SELECT count(*) FROM node_copies_waiting`) > 0; i++ {
		if i > 200 {
			t.Fatal("the copy was not made again")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if n := len(objects(t, c)); n != 1 {
		t.Errorf("%d copies on the node that was down, want 1", n)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Errorf("the file was copied again to the node that had it: %v", err)
	}
}
