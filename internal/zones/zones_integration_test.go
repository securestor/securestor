package zones

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/storage"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	if u, err := url.Parse(raw); err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatal(`refusing to run: database name in TEST_DATABASE_URL must contain "test"`)
	}
	db, err := database.Open(raw)
	must(t, err)
	db.SetMaxOpenConns(40)
	t.Cleanup(func() { db.Close() })
	must(t, database.RunMigrations(db))
	for _, q := range []string{"DELETE FROM tenants WHERE slug LIKE 'zt-%'", "DELETE FROM zone_moves", "DELETE FROM storage_zone_targets", "DELETE FROM zone_checks", "DELETE FROM blob_copies", "DELETE FROM blob_pending", "DELETE FROM blob_locations",
		"UPDATE repositories SET zone_id = NULL", "UPDATE tenants SET default_zone_id = NULL", "DELETE FROM storage_zones WHERE kind <> 'default'",
		"DELETE FROM storage_statements",
		"UPDATE storage_zones SET confined = false, all_tenants = true", "DELETE FROM storage_servers", "DELETE FROM cluster_nodes"} {
		_, err := db.Exec(q)
		must(t, err)
	}
	return db
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantRefused(t *testing.T, err error, text string) {
	t.Helper()
	var r *Refused
	if !errors.As(err, &r) || !strings.Contains(r.Message, text) {
		t.Fatalf("got %v, want a refusal with %q", err, text)
	}
}

func testStore(t *testing.T) *storage.ObjectStoreCheck {
	t.Helper()
	endpoint := os.Getenv("TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("TEST_S3_ENDPOINT not set")
	}
	return &storage.ObjectStoreCheck{
		ObjectStoreConfig: storage.ObjectStoreConfig{Backend: "s3", Bucket: os.Getenv("TEST_S3_BUCKET"), Prefix: "zone-" + uuid.NewString(),
			Region: "us-east-1", Endpoint: endpoint, ForcePathStyle: true, PartSizeMB: 5},
		AccessKeyID: os.Getenv("AWS_ACCESS_KEY_ID"), SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
	}
}

var masterKey = bytes.Repeat([]byte{7}, 32)

// newServer is an API server with its own state on a shared disk.
func newServer(t *testing.T, db *sql.DB, dir string, objects storage.ObjectStore) *Manager {
	t.Helper()
	conf := storage.StorageConfig{BasePath: dir, DataShards: 2, ParityShards: 1, Objects: objects}
	blobs, err := storage.NewBlobStorage(conf)
	must(t, err)
	kms, err := encrypt.NewLocalKMSClient(masterKey)
	must(t, err)
	m := &Manager{DB: db, NodeID: uuid.New(), Default: blobs, DiskDir: dir, Seal: Sealer{KMS: kms, KeyID: "k"}, ReadGrace: time.Nanosecond}
	if objects != nil {
		m.Disk = sync.OnceValues(func() (*storage.BlobStorage, error) { return storage.OnDisk(conf) })
	}
	blobs.SetRouter(m)
	must(t, m.Start(context.Background()))
	return m
}

// down goes back to the version before zones (migration 0060), whatever was
// added after them.
func down(db *sql.DB) error {
	m := database.NewMigrator(db)
	status, err := m.Status(context.Background())
	if err != nil {
		return err
	}
	steps := 0
	for _, v := range status {
		if v.Version >= 60 && v.Applied {
			steps++
		}
	}
	if _, err = m.Down(context.Background(), steps); err != nil {
		err = errors.Join(err, database.RunMigrations(db))
	}
	return err
}

type repo struct{ tenant, id uuid.UUID }

func (r repo) key(id string) storage.BlobKey {
	return storage.BlobKey{TenantID: r.tenant.String(), RepositoryID: r.id.String(), ArtifactID: id}
}

func newRepo(t *testing.T, db *sql.DB) repo {
	t.Helper()
	r := repo{uuid.New(), uuid.New()}
	_, err := db.Exec(`INSERT INTO tenants (tenant_id, name, slug) VALUES ($1::uuid, 'zt-' || $1::text, 'zt-' || $1::text)`, r.tenant)
	must(t, err)
	_, err = db.Exec(`INSERT INTO repositories (repository_id, tenant_id, name, type) VALUES ($1, $2, 'files', 'generic')`, r.id, r.tenant)
	must(t, err)
	return r
}

func put(t *testing.T, m *Manager, k storage.BlobKey, data []byte) {
	t.Helper()
	res, err := m.Default.Put(context.Background(), k.TenantID, k.RepositoryID, k.ArtifactID, bytes.NewReader(data))
	must(t, err)
	if sum := sha256.Sum256(data); res.SHA256 != hex.EncodeToString(sum[:]) || res.Size != int64(len(data)) {
		t.Fatalf("stored %+v", res)
	}
}

func read(m *Manager, k storage.BlobKey) ([]byte, error) {
	obj, err := m.Default.Open(context.Background(), k.TenantID, k.RepositoryID, k.ArtifactID)
	if err != nil {
		return nil, err
	}
	defer obj.Close()
	return io.ReadAll(obj)
}

func want(t *testing.T, m *Manager, k storage.BlobKey, data []byte) {
	t.Helper()
	got, err := read(m, k)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%s: read %d bytes, %v; want %d", k.ArtifactID, len(got), err, len(data))
	}
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func ptr[T any](v T) *T { return &v }

// dead is an address at which nothing answers.
func dead(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer l.Close()
	return "http://" + l.Addr().String()
}

func addZone(t *testing.T, m *Manager, name string, confined bool, c *storage.ObjectStoreCheck) uuid.UUID {
	t.Helper()
	in := Input{Name: &name, Kind: KindObjectStore, Confined: &confined, AllTenants: ptr(true), Connection: c, By: "admin"}
	if c == nil {
		in.Kind = KindDisk
	}
	id, res, err := m.Create(context.Background(), in)
	must(t, err)
	if res != nil && !res.OK {
		t.Fatalf("check: %+v", res)
	}
	return id
}

func move(t *testing.T, m *Manager, r repo, zone uuid.UUID, by Actor) {
	t.Helper()
	_, _, err := m.MoveRepository(context.Background(), r.tenant, r.id, zone, by)
	must(t, err)
}

// finish works on the open moves until they are done.
func finish(t *testing.T, db *sql.DB, servers ...*Manager) {
	t.Helper()
	ctx := context.Background()
	for i := range 200 {
		_, err := db.Exec(`UPDATE zone_moves SET next_attempt_at = now() WHERE state = 'open'`)
		must(t, err)
		must(t, servers[i%len(servers)].RunMoves(ctx))
		must(t, servers[i%len(servers)].Sweep(ctx))
		var open int
		must(t, db.QueryRow(`SELECT count(*) FROM zone_moves WHERE state = 'open'`).Scan(&open))
		if open == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	var waiting string
	_ = db.QueryRow(`SELECT string_agg(waiting_for, ',') FROM zone_moves WHERE state = 'open'`).Scan(&waiting)
	t.Fatalf("the moves did not finish: waiting for %q", waiting)
}

func objects(t *testing.T, c *storage.ObjectStoreCheck) map[string][]byte {
	t.Helper()
	store, err := c.Open(context.Background())
	must(t, err)
	out := map[string][]byte{}
	must(t, store.List(context.Background(), "", func(key string, _ int64) error { out[key] = nil; return nil }))
	for key := range out {
		rc, err := store.Get(context.Background(), key, 0, -1)
		must(t, err)
		out[key], err = io.ReadAll(rc)
		rc.Close()
		must(t, err)
	}
	delete(out, ownerKey)
	return out
}

// filesUnder counts the files of a repository on disk.
func filesUnder(t *testing.T, dir string, r repo) (n int) {
	t.Helper()
	must(t, filepath.WalkDir(filepath.Join(dir, r.tenant.String(), r.id.String()), func(_ string, d os.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err == nil && !d.IsDir() {
			n++
		}
		return err
	}))
	return n
}

func rows(t *testing.T, db *sql.DB, query string, args ...any) (n int) {
	t.Helper()
	must(t, db.QueryRow(query, args...).Scan(&n))
	return n
}

func TestIntegrationNothingChangesWithoutZones(t *testing.T) {
	db := testDB(t)
	dir := t.TempDir()
	m := newServer(t, db, dir, nil)
	r := newRepo(t, db)
	put(t, m, r.key("a"), []byte("one"))
	put(t, m, r.key("a"), []byte("two"))
	want(t, m, r.key("a"), []byte("two"))
	if n := rows(t, db, `SELECT (SELECT count(*) FROM blob_locations) + (SELECT count(*) FROM blob_pending)`); n != 0 {
		t.Fatalf("%d rows were written without zones", n)
	}
	// An older version reads the same files
	old, err := storage.NewBlobStorage(storage.StorageConfig{BasePath: dir, DataShards: 2, ParityShards: 1})
	must(t, err)
	if data, err := old.DownloadArtifact(context.Background(), r.tenant.String(), r.id.String(), "a"); err != nil || string(data) != "two" {
		t.Fatal(string(data), err)
	}
	must(t, m.Default.DeleteBlob(context.Background(), r.tenant, r.id, "a"))
	if _, err := read(m, r.key("a")); !errors.Is(err, storage.ErrBlobNotFound) {
		t.Fatal(err)
	}
	must(t, down(db))
	must(t, database.RunMigrations(db))
}

func TestIntegrationCloudZone(t *testing.T) {
	db := testDB(t)
	dir := t.TempDir()
	a, b := newServer(t, db, dir, nil), newServer(t, db, dir, nil)
	r, other := newRepo(t, db), newRepo(t, db)
	before := random(700_000)
	put(t, a, r.key("old-file"), before)
	put(t, a, r.key("up/chunk-1"), []byte("chunk"))
	put(t, a, other.key("stays"), []byte("stays here"))

	c := testStore(t)
	zone := addZone(t, a, "Cloud", false, c)
	want(t, b, r.key("old-file"), before) // not recorded yet
	move(t, a, r, zone, Actor{Name: "admin"})
	secret := []byte("the content of a very secret file")
	put(t, b, r.key("secret-name"), secret)
	if n := filesUnder(t, dir, r); n == 0 {
		t.Fatal("old files moved without the job")
	}
	finish(t, db, a, b)
	big := random(12 << 20) // several parts
	put(t, a, r.key("big"), big)
	put(t, a, r.key("empty"), nil)

	for _, m := range []*Manager{a, b} {
		want(t, m, r.key("old-file"), before)
		want(t, m, r.key("secret-name"), secret)
		want(t, m, r.key("up/chunk-1"), []byte("chunk"))
		want(t, m, r.key("big"), big)
		want(t, m, r.key("empty"), []byte{})
		want(t, m, other.key("stays"), []byte("stays here"))
	}
	obj, err := b.Open(context.Background(), r.key("big"))
	must(t, err)
	part := make([]byte, 5000)
	if _, err := obj.ReadAt(part, 7<<20); err != nil || !bytes.Equal(part, big[7<<20:7<<20+5000]) {
		t.Fatal("range:", err)
	}
	obj.Close()
	if n := filesUnder(t, dir, r); n != 0 {
		t.Fatalf("%d files are still on the disk", n)
	}
	stored := objects(t, c)
	if len(stored) != 5 {
		t.Fatalf("%d objects, want 5", len(stored))
	}
	for key, data := range stored {
		for _, known := range []string{"secret", "old-file", "chunk", r.id.String(), r.tenant.String()} {
			if strings.Contains(key, known) || bytes.Contains(data, []byte(known)) {
				t.Fatalf("object %s shows %q", key, known)
			}
		}
	}

	// An exchanged object does not open
	ctx := context.Background()
	store, err := c.Open(ctx)
	must(t, err)
	var k1, k2 string
	must(t, db.QueryRow(`SELECT object_key FROM blob_locations WHERE storage_id = 'secret-name'`).Scan(&k1))
	must(t, db.QueryRow(`SELECT object_key FROM blob_locations WHERE storage_id = 'up/chunk-1'`).Scan(&k2))
	must(t, store.Put(ctx, k1, bytes.NewReader(stored[k2])))
	if _, err := read(a, r.key("secret-name")); !errors.Is(err, errNotSealed) {
		t.Fatalf("an exchanged object was read: %v", err)
	}
	if ok, _, err := a.Verify(ctx, r.key("secret-name")); ok || err != nil {
		t.Fatal(ok, err)
	}
	must(t, store.Put(ctx, k1, bytes.NewReader(stored[k1])))

	// The down migration refuses
	if err := down(db); err == nil || !strings.Contains(err.Error(), "older version") {
		t.Fatalf("migrated down: %v", err)
	}
	_, err = a.DeleteZone(ctx, zone)
	wantRefused(t, err, "1 repositories")

	// Overwrite and delete
	put(t, a, r.key("big"), []byte("small now"))
	want(t, b, r.key("big"), []byte("small now"))
	must(t, b.Default.DeleteBlob(ctx, r.tenant, r.id, "empty"))
	if _, err := read(a, r.key("empty")); !errors.Is(err, storage.ErrBlobNotFound) {
		t.Fatal(err)
	}
	must(t, a.Sweep(ctx))
	if n := len(objects(t, c)); n != 4 {
		t.Fatalf("%d objects, want 4", n)
	}

	// And back, as an older version needs it
	move(t, a, r, DefaultID, Actor{Name: "admin"})
	finish(t, db, a, b)
	if n := len(objects(t, c)); n != 0 {
		t.Fatalf("%d objects left", n)
	}
	want(t, b, r.key("old-file"), before)
	_, err = b.DeleteZone(ctx, zone)
	must(t, err)
	must(t, a.RecordOldFiles(ctx))
	must(t, a.Sweep(ctx))
	must(t, down(db))
	must(t, database.RunMigrations(db))
	want(t, a, r.key("old-file"), before)
}

func TestIntegrationMoveUnderLoad(t *testing.T) {
	db := testDB(t)
	dir := t.TempDir()
	a, b := newServer(t, db, dir, nil), newServer(t, db, dir, nil)
	r := newRepo(t, db)
	const files = 12 // few, so that everything happens to them at once
	// next is what a writer is storing: readers may see it before current says so
	var current, next [files]atomic.Pointer[[]byte]
	for i := range files {
		data := random(1000 + mrand.IntN(30_000))
		put(t, a, r.key(fmt.Sprint("f", i)), data)
		current[i].Store(&data)
	}
	c := testStore(t)
	zone := addZone(t, a, "Cloud", false, c)

	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	var wg sync.WaitGroup
	var requests, version atomic.Int64
	var old sync.Map
	// One writer for each group of files
	for w := range 4 {
		wg.Go(func() {
			m := []*Manager{a, b}[w%2]
			for ctx.Err() == nil {
				i := w*3 + mrand.IntN(3)
				k := r.key(fmt.Sprint("f", i))
				data := random(500 + mrand.IntN(30_000))
				next[i].Store(&data)
				old.Store(int(version.Add(1)), data)
				if mrand.IntN(5) == 0 {
					current[i].Store(nil)
					if err := m.Default.DeleteBlob(context.Background(), r.tenant, r.id, k.ArtifactID); err != nil && !errors.Is(err, errBusy) {
						t.Errorf("delete: %v", err)
					}
				}
				if _, _, err := m.Put(context.Background(), k, bytes.NewReader(data)); err != nil {
					t.Errorf("put: %v", err)
				}
				current[i].Store(&data)
				if got, err := read([]*Manager{b, a}[w%2], k); err != nil || !bytes.Equal(got, data) {
					t.Errorf("read after write of %s: %d bytes, want %d: %v", k.ArtifactID, len(got), len(data), err)
				}
				requests.Add(2)
			}
		})
	}
	for range 3 {
		wg.Go(func() {
			for ctx.Err() == nil {
				i := mrand.IntN(files)
				was := current[i].Load()
				got, err := read(b, r.key(fmt.Sprint("f", i)))
				coming := next[i].Load()
				if was == nil || was != current[i].Load() {
					continue // written meanwhile
				}
				// So coming is what was current, or the one version after it
				if err != nil {
					t.Errorf("read: %v", err)
				} else if !bytes.Equal(got, *was) && (coming == nil || !bytes.Equal(got, *coming)) {
					same := 0
					for same < len(got) && same < len(*was) && got[same] == (*was)[same] {
						same++
					}
					known := -1
					old.Range(func(n, d any) bool {
						if bytes.Equal(d.([]byte), got) {
							known = n.(int)
							return false
						}
						return true
					})
					l, _ := locate(database.WithTenantScope(context.Background(), r.tenant), db, file{BlobKey: r.key(fmt.Sprint("f", i)), tenant: r.tenant, repo: r.id})
					t.Errorf("read other bytes of f%d: %d bytes, current %d, coming %v, same up to %d, version %d of %d, now at %+v", i, len(got), len(*was), coming != nil, same, known, version.Load(), l)
				}
				requests.Add(1)
			}
		})
	}
	// Move there and back; the server that moves is stopped again and again
	for round := range 4 {
		to := zone
		if round%2 == 1 {
			to = DefaultID
		}
		move(t, a, r, to, Actor{Name: "admin"})
		for try := 0; ; try++ {
			if try > 300 {
				var state string
				_ = db.QueryRow(`SELECT string_agg(waiting_for || ' lease ' || COALESCE(lease_until::text, '-') || ' attempts ' || attempts, ';') || ' pending ' ||
					COALESCE((SELECT string_agg(state || ' ' || object_key || ' ' || COALESCE(last_error, ''), ',') FROM blob_pending), '-') FROM zone_moves WHERE state = 'open'`).Scan(&state)
				stop()
				wg.Wait()
				t.Fatalf("round %d: the move does not finish: %s", round, state)
			}
			mctx, cancel := context.WithTimeout(context.Background(), time.Duration(20+mrand.IntN(400)+try*20)*time.Millisecond)
			// A server stopped just when it took the move leaves its lease, which
			// ends by itself after a while
			_, err := db.Exec(`UPDATE zone_moves SET next_attempt_at = now(), lease_until = NULL WHERE state = 'open'`)
			must(t, err)
			_ = []*Manager{a, b}[try%2].RunMoves(mctx)
			cancel()
			must(t, b.Sweep(context.Background()))
			if rows(t, db, `SELECT count(*) FROM zone_moves WHERE state = 'open'`) == 0 {
				break
			}
			if try > 20 { // let it breathe: under constant writes only pauses finish it
				time.Sleep(20 * time.Millisecond)
			}
		}
	}
	stop()
	wg.Wait()
	finish(t, db, a, b)
	must(t, a.Sweep(context.Background()))
	for i := range files {
		want(t, a, r.key(fmt.Sprint("f", i)), *current[i].Load())
	}
	if n := len(objects(t, c)); n != 0 {
		t.Errorf("%d objects left in the cloud", n)
	}
	if n := rows(t, db, `SELECT count(*) FROM blob_pending`); n != 0 {
		t.Errorf("%d pending rows left", n)
	}
	if n := rows(t, db, `SELECT count(*) FROM blob_locations WHERE zone_id = $1`, DefaultID); n != files {
		t.Errorf("%d files recorded, want %d", n, files)
	}
	t.Logf("%d requests", requests.Load())
}

func TestIntegrationConfined(t *testing.T) {
	db := testDB(t)
	dir := t.TempDir()
	c := testStore(t)
	bucket := testStore(t)
	def, err := bucket.Open(context.Background())
	must(t, err)
	m := newServer(t, db, dir, def) // the installation uses a bucket
	r := newRepo(t, db)
	put(t, m, r.key("a"), []byte("was in the bucket"))
	disk := addZone(t, m, "Our disks", true, nil)
	cloud := addZone(t, m, "Cloud", false, c)
	_, _, err = m.Create(context.Background(), Input{Name: ptr("Again"), Kind: KindDisk})
	wantRefused(t, err, "already")

	recalled := false
	m.RecallCopies = func(context.Context, uuid.UUID, uuid.UUID, time.Time) (bool, error) {
		done := recalled
		recalled = true
		return done, nil
	}
	move(t, m, r, disk, Actor{Name: "tenant admin"})
	put(t, m, r.key("b"), []byte("new"))
	finish(t, db, m)
	if !recalled {
		t.Error("the copies were not recalled")
	}
	want(t, m, r.key("a"), []byte("was in the bucket"))
	if n := len(objects(t, bucket)); n != 0 {
		t.Fatalf("%d objects left in the bucket", n)
	}
	if filesUnder(t, filepath.Join(dir, "disk-zone"), r) == 0 {
		t.Fatal("nothing on the disk")
	}

	ctx := context.Background()
	_, _, err = m.MoveRepository(ctx, r.tenant, r.id, cloud, Actor{Name: "tenant admin"})
	wantRefused(t, err, "Only a platform administrator")
	_, _, err = m.MoveRepository(ctx, r.tenant, r.id, cloud, Actor{Name: "root", Platform: true})
	wantRefused(t, err, "reason")
	_, _, err = m.Update(ctx, disk, Input{Confined: ptr(false)})
	wantRefused(t, err, "reason")

	// The cloud is down: the disk zone goes on working, and nothing falls back
	r2 := newRepo(t, db)
	move(t, m, r2, cloud, Actor{})
	put(t, m, r2.key("x"), []byte("x"))
	_, err = db.Exec(`UPDATE storage_zones SET settings = settings || jsonb_build_object('endpoint', $2::text), revision = revision + 1 WHERE zone_id = $1`, cloud, dead(t))
	must(t, err)
	if _, err := read(m, r2.key("x")); err == nil || errors.Is(err, storage.ErrBlobNotFound) {
		t.Fatalf("read from a dead zone: %v", err)
	}
	if _, _, err := m.Put(ctx, r2.key("y"), strings.NewReader("y")); err == nil {
		t.Fatal("stored in a dead zone")
	}
	if n := filesUnder(t, dir, r2) + filesUnder(t, filepath.Join(dir, "disk-zone"), r2) + len(objects(t, bucket)); n != 0 {
		t.Fatalf("%d files are somewhere else", n)
	}
	want(t, m, r.key("a"), []byte("was in the bucket"))
	put(t, m, r.key("c"), []byte("works"))
	list, err := m.List(ctx)
	must(t, err)
	states := map[string]string{}
	for _, z := range list {
		states[z.Name] = z.State
	}
	if states["Cloud"] != "unavailable" || states["Our disks"] != "ok" || states["Default"] != "ok" {
		t.Errorf("states: %v", states)
	}
	_, err = db.Exec(`UPDATE storage_zones SET settings = settings || jsonb_build_object('endpoint', $2::text), revision = revision + 1 WHERE zone_id = $1`, cloud, c.Endpoint)
	must(t, err)
	want(t, m, r2.key("x"), []byte("x"))

	// Another server that does not have the disk refuses instead of losing files
	stranger := newServer(t, db, t.TempDir(), def)
	var u *Unavailable
	if _, err := read(stranger, r.key("a")); !errors.As(err, &u) {
		t.Fatalf("a server without the disk: %v", err)
	}

	// A deleted repository leaves nothing, also of an upload that still runs
	pr, pw := io.Pipe()
	res := make(chan error)
	go func() {
		_, _, err := m.Put(ctx, r2.key("late"), pr)
		res <- err
	}()
	_, _ = pw.Write([]byte("beg"))
	_ = m.Default.DeleteRepository(ctx, r2.tenant, r2.id)
	_, err = db.Exec(`DELETE FROM repositories WHERE repository_id = $1`, r2.id)
	must(t, err)
	pw.Close()
	if err := <-res; err == nil {
		t.Error("an upload to a deleted repository succeeded")
	}
	must(t, m.Default.DeleteRepository(ctx, r2.tenant, r2.id))
	must(t, m.Default.DeleteTenant(ctx, r.tenant))
	if n := len(objects(t, c)) + filesUnder(t, filepath.Join(dir, "disk-zone"), r); n != 0 {
		t.Errorf("%d files left", n)
	}
	if _, _, err := m.Put(ctx, r2.key("z"), strings.NewReader("z")); !errors.Is(err, ErrNoRepository) {
		t.Errorf("stored for a deleted repository: %v", err)
	}
}

func TestIntegrationStaging(t *testing.T) {
	db := testDB(t)
	m := newServer(t, db, t.TempDir(), nil)
	r := newRepo(t, db)
	c := testStore(t)
	zone := addZone(t, m, "Cloud", false, c)
	move(t, m, r, zone, Actor{})
	ctx := context.Background()
	s := m.Staging(r.tenant, r.id)
	must(t, s.Put(ctx, "u_1/session", strings.NewReader("s")))
	must(t, s.Put(ctx, "u_1/part-2", strings.NewReader("two")))
	must(t, s.Put(ctx, "u_1/part-1", strings.NewReader("first")))
	must(t, s.Put(ctx, "ux1/part-1", strings.NewReader("other")))
	var got []string
	must(t, s.List(ctx, "u_1/", func(k string, n int64) error { got = append(got, fmt.Sprint(k, n)); return nil }))
	if fmt.Sprint(got) != "[u_1/part-15 u_1/part-23 u_1/session1]" {
		t.Fatal(got)
	}
	rc, err := s.Get(ctx, "u_1/part-1", 1, 3)
	must(t, err)
	if data, err := io.ReadAll(rc); err != nil || string(data) != "irs" {
		t.Fatal(string(data), err)
	}
	rc.Close()
	if _, err := s.Get(ctx, "u_2/session", 0, -1); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatal(err)
	}
	if tenant, id, ok, err := m.FindStaged(ctx, "u_1/session"); err != nil || !ok || tenant != r.tenant || id != r.id {
		t.Fatal(ok, err)
	}
	_, err = db.Exec(`UPDATE blob_locations SET stored_at = now() - interval '3 days' WHERE storage_id LIKE '%/u\_1/%'`)
	must(t, err)
	must(t, m.Sweep(ctx))
	if n := len(objects(t, c)); n != 1 {
		t.Fatalf("%d objects, want 1", n)
	}
}

func TestIntegrationManageZones(t *testing.T) {
	db := testDB(t)
	m := newServer(t, db, t.TempDir(), nil)
	ctx := context.Background()
	c := testStore(t)
	old := uuid.New()
	_, err := db.Exec(`INSERT INTO cluster_nodes (node_id, hostname, version, last_heartbeat) VALUES ($1, 'old-server', '0.2.0', now())`, old)
	must(t, err)
	_, _, err = m.Create(ctx, Input{Name: ptr("Cloud"), Kind: KindObjectStore, Connection: c})
	wantRefused(t, err, "old-server")
	_, err = db.Exec(`DELETE FROM cluster_nodes`)
	must(t, err)

	zone := addZone(t, m, "Cloud", false, c)
	_, _, err = m.Create(ctx, Input{Name: ptr("Second"), Kind: KindObjectStore, Connection: c})
	wantRefused(t, err, `"Cloud" uses this bucket`)
	_, _, err = m.Create(ctx, Input{Name: ptr("cloud"), Kind: KindObjectStore, Connection: testStore(t)})
	wantRefused(t, err, "with this name")
	bad := testStore(t)
	bad.Bucket = "missing"
	if _, res, err := m.Create(ctx, Input{Name: ptr("Bad"), Kind: KindObjectStore, Connection: bad}); err != nil || res == nil || res.OK {
		t.Fatal(res, err)
	}
	var settings, secrets, key string
	must(t, db.QueryRow(`SELECT settings::text, secrets, zone_key FROM storage_zones WHERE zone_id = $1`, zone).Scan(&settings, &secrets, &key))
	for _, s := range []string{settings, secrets, key} {
		if strings.Contains(s, c.SecretAccessKey) {
			t.Fatal("the secret key is readable in the database")
		}
	}

	r := newRepo(t, db)
	_, _, err = m.Update(ctx, zone, Input{AllTenants: ptr(false)})
	must(t, err)
	_, _, err = m.MoveRepository(ctx, r.tenant, r.id, zone, Actor{Platform: true})
	wantRefused(t, err, "may not use it")
	_, err = m.ForNewRepository(ctx, r.tenant, &zone)
	wantRefused(t, err, "may not use it")
	if got, err := m.ForNewRepository(ctx, r.tenant, nil); err != nil || got != DefaultID {
		t.Fatal(got, err)
	}
	_, _, err = m.Update(ctx, zone, Input{TenantIDs: &[]uuid.UUID{r.tenant}})
	must(t, err)
	must(t, m.SetTenantDefault(ctx, r.tenant, zone))
	if got, err := m.ForNewRepository(ctx, r.tenant, nil); err != nil || got != zone {
		t.Fatal(got, err)
	}
	choices, err := m.Choices(ctx, r.tenant)
	must(t, err)
	if len(choices) != 2 || !choices[1].Default || !choices[1].Allowed || !choices[1].Remote || choices[0].Remote {
		t.Fatalf("%+v", choices)
	}

	// Other keys: tested, used by the open zone, and refused for another bucket
	move(t, m, r, zone, Actor{})
	put(t, m, r.key("a"), []byte("a"))
	next := *c
	next.SecretAccessKey = "wrong"
	if _, res, err := m.Update(ctx, zone, Input{Connection: &next}); err != nil || res.OK {
		t.Fatal(res, err)
	}
	if _, res, err := m.Update(ctx, zone, Input{Connection: c}); err != nil || !res.OK {
		t.Fatal(res, err)
	}
	want(t, m, r.key("a"), []byte("a"))
	next = *c
	next.Endpoint, next.AccessKeyID, next.SecretAccessKey = "http://localhost:19000", "", ""
	_, _, err = m.Update(ctx, zone, Input{Connection: &next, KeepKeys: true})
	wantRefused(t, err, "Enter the keys again")
	_, err = m.DeleteZone(ctx, DefaultID)
	wantRefused(t, err, "cannot be deleted")
}

// A move that has read a file must not put it over a version stored since.
func TestIntegrationMoveKeepsNewerVersion(t *testing.T) {
	db := testDB(t)
	m := newServer(t, db, t.TempDir(), nil)
	r := newRepo(t, db)
	c := testStore(t)
	zone := addZone(t, m, "Cloud", false, c)
	move(t, m, r, zone, Actor{Name: "admin"})
	finish(t, db, m)
	k := r.key("f")
	put(t, m, k, []byte("old version"))

	ctx := database.WithTenantScope(context.Background(), r.tenant)
	f := file{BlobKey: k, tenant: r.tenant, repo: r.id}
	was, err := locate(ctx, db, f) // what the move saw
	must(t, err)
	_, err = db.Exec(`UPDATE repositories SET zone_id = NULL WHERE repository_id = $1`, r.id)
	must(t, err)
	put(t, m, k, []byte("the newer version")) // to Default, under the usual key
	if _, err := m.store(ctx, ctx, f, m.defaultPlace(), strings.NewReader("old version"), was, nil); !errors.Is(err, errChanged) {
		t.Errorf("error = %v", err)
	}
	want(t, m, k, []byte("the newer version"))
}

// A storage with a certificate of the company's own authority works only with
// that certificate, for the check and for the files.
func TestIntegrationPrivateCertificate(t *testing.T) {
	db := testDB(t)
	m := newServer(t, db, t.TempDir(), nil)
	r := newRepo(t, db)
	c := testStore(t)
	to, err := url.Parse(c.Endpoint)
	must(t, err)
	tls := httptest.NewTLSServer(&httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.Out.URL.Scheme, p.Out.URL.Host = to.Scheme, to.Host
		p.Out.Host = p.In.Host // it is signed
	}})
	t.Cleanup(tls.Close)
	c.Endpoint = tls.URL
	name := "Own authority"
	in := Input{Name: &name, Kind: KindObjectStore, AllTenants: ptr(true), Connection: c}
	id, res, err := m.Create(context.Background(), in)
	if err != nil || res.OK || id != uuid.Nil {
		t.Fatalf("without the certificate: %v %+v %v", id, res, err)
	}
	c.CACert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tls.Certificate().Raw}))
	zone := addZone(t, m, name, false, c)
	move(t, m, r, zone, Actor{Name: "admin"})
	data := random(20 << 20) // in parts
	put(t, m, r.key("f"), data)
	want(t, m, r.key("f"), data)
}

// BenchmarkRows compares a small file with and without rows in the database.
func BenchmarkRows(b *testing.B) {
	for _, zones := range []bool{false, true} {
		b.Run(fmt.Sprintf("zones=%v", zones), func(b *testing.B) {
			t := &testing.T{}
			db := testDB(t)
			dir := b.TempDir()
			m := newServer(t, db, dir, nil)
			r := newRepo(t, db)
			if zones {
				_, err := db.Exec(`INSERT INTO storage_zones (zone_id, name, kind) VALUES ($1, 'Other', 'disk')`, uuid.New())
				if err != nil {
					b.Fatal(err)
				}
			}
			ctx, data := context.Background(), random(10_000)
			b.Run("put", func(b *testing.B) {
				for i := range b.N {
					if _, _, err := m.Put(ctx, r.key(fmt.Sprint(i)), bytes.NewReader(data)); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("get", func(b *testing.B) {
				for range b.N {
					if _, err := read(m, r.key("0")); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}
