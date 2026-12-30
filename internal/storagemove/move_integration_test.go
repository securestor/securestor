package storagemove

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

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
	db, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := database.RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"storage_connection", "storage_servers", "cluster_nodes"} {
		if _, err := db.Exec("DELETE FROM " + table); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func testStore(t *testing.T) storage.ObjectStoreCheck {
	t.Helper()
	endpoint := os.Getenv("TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("TEST_S3_ENDPOINT not set")
	}
	return storage.ObjectStoreCheck{
		ObjectStoreConfig: storage.ObjectStoreConfig{Backend: "s3", Bucket: os.Getenv("TEST_S3_BUCKET"), Prefix: "move-" + uuid.NewString(),
			Region: "us-east-1", Endpoint: endpoint, ForcePathStyle: true},
		AccessKeyID: os.Getenv("AWS_ACCESS_KEY_ID"), SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
	}
}

// server is an API server with its own process state on a shared disk.
func server(t *testing.T, db *sql.DB, dir string) *Manager {
	t.Helper()
	blobs, err := storage.NewBlobStorage(storage.StorageConfig{BasePath: dir, DataShards: 2, ParityShards: 1})
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{DB: db, NodeID: uuid.New(), Blobs: blobs, Gate: &storage.WriteGate{}, Dir: dir, Store: OnDisk,
		Seal: Sealer{KMS: encrypt.NewMockKMSClient(), KeyID: "k"}, PollEvery: 50 * time.Millisecond}
	blobs.SetWriteGate(m.Gate)
	ctx, stop := context.WithCancel(context.Background())
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(); m.Wait() })
	return m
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
		t.Fatalf("want refusal with %q, got %v", text, err)
	}
}

func (m *Manager) state(t *testing.T) *Status {
	t.Helper()
	s, err := m.Status(context.Background())
	must(t, err)
	return s
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("not within 5 s: %s", what)
}

func TestMove(t *testing.T) {
	db, store := testDB(t), testStore(t)
	t.Setenv("BLOB_BACKEND", "")
	ctx, dir := context.Background(), t.TempDir()
	a, b := server(t, db, dir), server(t, db, dir)
	tenant, repo := uuid.NewString(), uuid.NewString()
	put := func(m *Manager, id, data string) error {
		_, err := m.Blobs.Put(ctx, tenant, repo, id, strings.NewReader(data))
		return err
	}
	must(t, put(a, "one", "one"))
	must(t, put(a, "two", "two"))

	wantRefused(t, a.Copy(ctx), "No object store")
	wrong := store
	wrong.Bucket = "missing-bucket"
	if res, err := a.Connect(ctx, wrong, "ops"); err != nil || res.OK || a.state(t) != nil {
		t.Fatalf("a store that does not work must not be saved: %+v %v", res, err)
	}
	res, err := a.Connect(ctx, store, "ops")
	must(t, err)
	if !res.OK || a.state(t).State != StateConnected {
		t.Fatalf("%+v", res)
	}
	var row string
	must(t, db.QueryRow(`SELECT row_to_json(c)::text FROM storage_connection c`).Scan(&row))
	if strings.Contains(row, store.SecretAccessKey) {
		t.Fatal("the secret is in the database in clear text")
	}
	if _, err := b.Connect(ctx, store, "ops"); err == nil {
		t.Fatal("connected twice")
	}
	wantRefused(t, a.Switch(ctx, 0), "Copy the files first")

	eventually(t, "both servers see the disk", func() bool { s, err := a.servers(ctx); return err == nil && unfit(s) == nil })
	must(t, a.Copy(ctx))
	must(t, a.RunDue(ctx))
	if s := a.state(t); s.State != StateReady || s.FilesCopied != 2 || s.FilesTotal != 2 || s.Error != "" {
		t.Fatalf("after copying: %+v", s)
	}
	if a.Paused() || b.Paused() {
		t.Fatal("copying must not pause uploads")
	}
	// Changes after the copy
	must(t, put(b, "three", "three"))
	must(t, a.Blobs.DeleteArtifact(ctx, tenant, repo, "two"))

	// An upload that is running holds the switch up and is copied, too
	pr, pw := io.Pipe()
	uploaded := make(chan error, 1)
	go func() {
		_, err := b.Blobs.Put(ctx, tenant, repo, "slow", pr)
		uploaded <- err
	}()
	_, _ = pw.Write([]byte("slow "))
	must(t, a.Switch(ctx, 0))
	switched := make(chan error, 1)
	go func() { switched <- a.RunDue(ctx) }()
	eventually(t, "uploads are refused", func() bool { return errors.Is(put(b, "late", "x"), storage.ErrWritesPaused) && a.Paused() })
	time.Sleep(200 * time.Millisecond)
	if s := a.state(t); s.State != StateSwitching || !s.Paused {
		t.Fatalf("must wait for the running upload: %+v", s)
	}
	_, _ = pw.Write([]byte("upload"))
	pw.Close()
	must(t, <-uploaded)
	must(t, <-switched)
	if s := a.state(t); s.State != StateSwitched || s.Error != "" || s.SwitchedAt == nil {
		t.Fatalf("after the switch: %+v", s)
	}
	// Servers that still use the disk serve downloads and take nothing new
	if _, err := b.Blobs.DownloadArtifact(ctx, tenant, repo, "one"); err != nil {
		t.Fatal(err)
	}
	if err := put(b, "late", "x"); !errors.Is(err, storage.ErrWritesPaused) {
		t.Fatalf("upload to the old store: %v", err)
	}
	wantRefused(t, a.Disconnect(ctx), "Restart")

	// The next start
	active, err := Active(ctx, db, a.Seal)
	must(t, err)
	objects, err := active.Open(ctx)
	must(t, err)
	after, err := storage.NewBlobStorage(storage.StorageConfig{BasePath: t.TempDir(), DataShards: 2, ParityShards: 1, Objects: objects})
	must(t, err)
	for id, want := range map[string]string{"one": "one", "three": "three", "slow": "slow upload"} {
		if got, err := after.DownloadArtifact(ctx, tenant, repo, id); err != nil || !bytes.Equal(got, []byte(want)) {
			t.Errorf("%s: %q %v", id, got, err)
		}
	}
	if _, err := after.Open(ctx, tenant, repo, "two"); !errors.Is(err, storage.ErrBlobNotFound) {
		t.Errorf("a deleted file is in the bucket: %v", err)
	}
	if _, err := Active(ctx, db, Sealer{}); err == nil {
		t.Error("without the key service the start must fail, not use the disk")
	}
	t.Setenv("BLOB_BACKEND", "local")
	if active, err := Active(ctx, db, Sealer{}); err != nil || active != nil {
		t.Errorf("BLOB_BACKEND=local must override: %v %v", active, err)
	}

	// Another installation cannot take the bucket
	other := testInstallation(t, db)
	wantRefused(t, other.claim(ctx, store), "Another SecureStor installation")
}

// testInstallation changes the installation's ID until the test ends.
func testInstallation(t *testing.T, db *sql.DB) *Manager {
	t.Helper()
	var id uuid.UUID
	must(t, db.QueryRow(`SELECT installation_id FROM storage_installation`).Scan(&id))
	_, err := db.Exec(`UPDATE storage_installation SET installation_id = gen_random_uuid()`)
	must(t, err)
	t.Cleanup(func() { _, _ = db.Exec(`UPDATE storage_installation SET installation_id = $1`, id) })
	return &Manager{DB: db, Store: OnDisk, Gate: &storage.WriteGate{}}
}

func TestMoveIsRefusedWhenServersDiffer(t *testing.T) {
	db, store := testDB(t), testStore(t)
	ctx, dir := context.Background(), t.TempDir()
	a := server(t, db, dir)
	_, err := a.Connect(ctx, store, "ops")
	must(t, err)

	// A server with a disk of its own
	other := server(t, db, t.TempDir())
	wantRefused(t, a.Copy(ctx), "does not see the same local storage")
	_, err = db.Exec(`DELETE FROM storage_servers WHERE node_id = $1`, other.NodeID)
	must(t, err)
	set := func(store, dir string) { other.mu.Lock(); other.Store, other.Dir = store, dir; other.mu.Unlock() }
	set(BySettings, dir)
	eventually(t, "the other server reports", func() bool { s, err := a.servers(ctx); return err == nil && len(s) == 2 })
	wantRefused(t, a.Copy(ctx), "stores artifacts elsewhere")
	wantRefused(t, other.Copy(ctx), "BLOB_ settings")
	set(OnDisk, dir)
	eventually(t, "it has the disk now", func() bool { s, err := a.servers(ctx); return err == nil && unfit(s) == nil })

	// A server that crashed is waited for before uploads are paused, not after
	must(t, a.Copy(ctx))
	must(t, a.RunDue(ctx))
	crashed := uuid.New()
	_, err = db.Exec(`INSERT INTO storage_servers (node_id, hostname, store, sees_disk, paused, seen_at) VALUES ($1, 'crashed', 'disk', true, false, now() - interval '30 seconds')`, crashed)
	must(t, err)
	wantRefused(t, a.Switch(ctx, 0), "crashed has not answered")
	// or when it crashes during the pause: uploads go on
	_, err = db.Exec(`UPDATE storage_servers SET seen_at = now() + interval '1 second' WHERE node_id = $1`, crashed)
	must(t, err)
	must(t, a.Switch(ctx, 0))
	wantRefused(t, a.RunDue(ctx), "crashed has not answered")
	if s := a.state(t); s.State != StateReady || s.Paused || a.Paused() {
		t.Fatalf("uploads must go on: %+v", s)
	}
	_, err = db.Exec(`DELETE FROM storage_servers WHERE node_id = $1`, crashed)
	must(t, err)

	// A server of an older version is only on the platform's list
	_, err = db.Exec(`INSERT INTO cluster_nodes (node_id, hostname) VALUES ($1, 'old-server')`, uuid.New())
	must(t, err)
	wantRefused(t, a.Copy(ctx), "old-server does not take part")
}

func TestMoveCancelAndFailures(t *testing.T) {
	db, store := testDB(t), testStore(t)
	ctx, dir := context.Background(), t.TempDir()
	a := server(t, db, dir)
	tenant, repo := uuid.NewString(), uuid.NewString()
	_, err := a.Blobs.Put(ctx, tenant, repo, "good", strings.NewReader("good"))
	must(t, err)
	_, err = a.Blobs.Put(ctx, tenant, repo, "damaged", strings.NewReader("damaged"))
	must(t, err)
	shards, _ := filepath.Glob(filepath.Join(dir, tenant, repo, "damaged", "shard-*"))
	for _, s := range shards {
		must(t, os.Truncate(s, 1))
	}
	_, err = a.Connect(ctx, store, "ops")
	must(t, err)

	// Cancelled before it ran: the run that comes too late changes nothing
	must(t, a.Copy(ctx))
	late, err := load(ctx, db)
	must(t, err)
	must(t, a.Cancel(ctx))
	if err := a.finish(database.WithSystemScope(ctx), late, `state = 'ready'`); !errors.Is(err, errStopped) {
		t.Fatalf("a cancelled run finished: %v", err)
	}

	must(t, a.Copy(ctx))
	must(t, a.RunDue(ctx))
	if s := a.state(t); s.State != StateReady || s.Unreadable != 1 || len(s.UnreadableExamples) != 1 {
		t.Fatalf("%+v", s)
	}
	wantRefused(t, a.Switch(ctx, 0), "1 damaged files")

	// The disk is gone at the switch: nothing may be taken for deleted
	must(t, a.Switch(ctx, 1))
	c, err := load(ctx, db)
	must(t, err)
	must(t, os.Remove(a.marker(c.ID)))
	wantRefused(t, a.RunDue(ctx), "disk mounted")
	if s := a.state(t); s.State != StateReady || s.Paused || !strings.Contains(s.Error, "disk mounted") {
		t.Fatalf("%+v", s)
	}
	must(t, os.WriteFile(a.marker(c.ID), nil, 0o600))
	must(t, a.poll(ctx))

	// Cancelled while uploads are paused
	pr, pw := io.Pipe()
	go func() { _, _ = a.Blobs.Put(ctx, tenant, repo, "slow", pr) }()
	_, _ = pw.Write([]byte("x"))
	must(t, a.Switch(ctx, 1))
	done := make(chan error, 1)
	go func() { done <- a.RunDue(ctx) }()
	eventually(t, "paused", a.Paused)
	must(t, a.Cancel(ctx))
	must(t, <-done)
	pw.Close()
	if s := a.state(t); s.State != StateReady || s.Paused || a.Paused() {
		t.Fatalf("after cancelling: %+v", s)
	}

	// New credentials: tested first
	bad := store
	bad.SecretAccessKey = "wrong"
	if res, err := a.SetCredentials(ctx, bad); err != nil || res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	if res, err := a.SetCredentials(ctx, store); err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	must(t, a.Switch(ctx, 1))
	must(t, a.RunDue(ctx))
	if s := a.state(t); s.State != StateSwitched {
		t.Fatalf("%+v", s)
	}
}

// A server that cannot read the state must not go on taking uploads during a
// move that it may have missed.
func TestServerPausesWithoutDatabase(t *testing.T) {
	db := testDB(t)
	dir := t.TempDir()
	gate := &storage.WriteGate{}
	m := &Manager{DB: db, NodeID: uuid.New(), Gate: gate, Dir: dir, Store: OnDisk, StaleAfter: time.Millisecond}
	ctx := context.Background()
	must(t, m.poll(ctx))
	dead, cancel := context.WithCancel(ctx)
	cancel()
	time.Sleep(5 * time.Millisecond)
	if m.poll(dead) == nil || gate.Closed() {
		t.Fatal("without a connection an outage does not pause uploads")
	}
	m.current = &connection{ID: uuid.New(), State: StateReady}
	if m.poll(dead) == nil || !gate.Closed() {
		t.Fatal("must pause")
	}
	must(t, m.poll(ctx))
	if gate.Closed() {
		t.Fatal("must resume")
	}
}

func TestKeysNeedAKeyService(t *testing.T) {
	_, err := Sealer{}.seal(secrets{SecretAccessKey: "x"})
	wantRefused(t, err, "ENCRYPTION_MODE=mock")
	if s, err := (Sealer{}).seal(secrets{}); err != nil || s != "" {
		t.Fatalf("the server's identity needs none: %q %v", s, err)
	}
}
