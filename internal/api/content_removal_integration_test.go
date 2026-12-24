package api

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/storage"
)

// fakeS3 keeps objects in memory and can be switched off.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	down    bool
}

func (f *fakeS3) set(down bool) { f.mu.Lock(); f.down = down; f.mu.Unlock() }

func (f *fakeS3) with(part string) (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k := range f.objects {
		if strings.Contains(k, part) {
			n++
		}
	}
	return n
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		http.Error(w, "down", http.StatusForbidden) // not retried by the SDK
		return
	}
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if bucket != "copies" {
		http.Error(w, "NoSuchBucket", http.StatusNotFound)
		return
	}
	switch {
	case r.Method == http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		f.objects[key] = b
	case r.Method == http.MethodDelete:
		delete(f.objects, key)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && key == "":
		fmt.Fprint(w, `<ListBucketResult><IsTruncated>false</IsTruncated>`)
		for k := range f.objects {
			if strings.HasPrefix(k, r.URL.Query().Get("prefix")) {
				fmt.Fprintf(w, `<Contents><Key>%s</Key></Contents>`, k)
			}
		}
		fmt.Fprint(w, `</ListBucketResult>`)
	}
}

type removalFixture struct {
	t                    *testing.T
	db                   *sql.DB
	ctx                  context.Context
	blobs                *storage.BlobStorage
	remover              *service.ContentRemover
	s3                   *fakeS3
	base, node, disabled string
	tenant, user         uuid.UUID
}

func newRemovalFixture(t *testing.T) *removalFixture {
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
	f := &removalFixture{t: t, db: db, ctx: database.WithSystemScope(context.Background()), base: t.TempDir(),
		node: filepath.Join(t.TempDir(), "n"), disabled: filepath.Join(t.TempDir(), "d"), s3: &fakeS3{objects: map[string][]byte{}}}
	slug := "rm-" + uuid.NewString()[:8]
	f.scan(&f.tenant, `INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, f.tenant) })
	f.scan(&f.user, `INSERT INTO users (tenant_id, username, email, password_hash) VALUES ($1, $2::text, $2::text || '@example.test', 'x') RETURNING user_id`, f.tenant, slug)

	srv := httptest.NewServer(f.s3)
	t.Cleanup(srv.Close)
	t.Setenv("REPLICATION_BUCKETS", f.node+string(os.PathListSeparator)+f.disabled)
	f.exec(`DELETE FROM replication_nodes WHERE tenant_id = $1`, f.tenant)
	f.exec(`INSERT INTO replication_nodes (tenant_id, node_name, node_path, priority, node_type, s3_endpoint, s3_region, s3_bucket, s3_access_key, s3_secret_key, s3_use_ssl, s3_path_prefix)
		VALUES ($1, 's3', '', 5, 'minio', $2, 'us-east-1', 'copies', 'k', 's', false, 'pre/fix')`, f.tenant, srv.URL)
	f.blobs, err = storage.NewBlobStorage(storage.StorageConfig{BasePath: f.base, DataShards: 2, ParityShards: 1})
	if err != nil {
		t.Fatal(err)
	}
	f.blobs.SetDatabase(db)
	f.remover = newContentRemover(db, f.blobs, f.base)
	return f
}

func (f *removalFixture) scan(dst interface{}, q string, args ...interface{}) {
	f.t.Helper()
	if err := f.db.QueryRowContext(f.ctx, q, args...).Scan(dst); err != nil {
		f.t.Fatal(err)
	}
}

func (f *removalFixture) exec(q string, args ...interface{}) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, q, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *removalFixture) repo() (id uuid.UUID) {
	f.t.Helper()
	f.scan(&id, `INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, f.tenant, "r-"+uuid.NewString()[:8])
	return id
}

func (f *removalFixture) record(repo uuid.UUID, storageID string) (id uuid.UUID) {
	f.t.Helper()
	f.scan(&id, `INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, metadata)
		VALUES ($1, $2, $3, '1', 'generic', 3, 'x', jsonb_build_object('storage_id', $4::text)) RETURNING artifact_id`,
		f.tenant, repo, "a-"+uuid.NewString()[:8], storageID)
	return id
}

// put stores a file and waits for its copies on all three nodes.
func (f *removalFixture) put(repo uuid.UUID, storageID string) {
	f.t.Helper()
	if _, err := f.blobs.Put(f.ctx, f.tenant.String(), repo.String(), storageID, bytes.NewReader([]byte("content"))); err != nil {
		f.t.Fatal(err)
	}
	f.wait("copies of "+storageID, func() bool {
		return f.on(f.node, storageID) > 0 && f.on(f.disabled, storageID) > 0 && f.s3.with(storageID) > 0
	})
}

func (f *removalFixture) wait(what string, ok func() bool) {
	f.t.Helper()
	for i := 0; i < 200; i++ {
		if ok() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	f.t.Fatalf("timed out waiting for %s", what)
}

// on counts the files below root whose path contains part.
func (f *removalFixture) on(root, part string) (n int) {
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.HasSuffix(p, ".tmp") && strings.Contains(p, part) {
			n++
		}
		return nil
	})
	return n
}

func (f *removalFixture) left(part string) string {
	return fmt.Sprintf("main %d, node %d, disabled %d, s3 %d", f.on(f.base, part), f.on(f.node, part), f.on(f.disabled, part), f.s3.with(part))
}

const nothingLeft = "main 0, node 0, disabled 0, s3 0"

func (f *removalFixture) run() {
	f.t.Helper()
	if _, err := f.remover.RunDue(f.ctx); err != nil {
		f.t.Fatal(err)
	}
}

// again makes failed removals due, on nodes that may be asked again.
func (f *removalFixture) again() {
	f.t.Helper()
	f.exec(`UPDATE content_deletions SET next_attempt_at = NOW() WHERE tenant_id = $1`, f.tenant)
	f.blobs.SetDatabase(f.db) // forgets which nodes are paused
	f.run()
}

func (f *removalFixture) queued() (n int) {
	f.t.Helper()
	f.scan(&n, `SELECT count(*) FROM content_deletions WHERE tenant_id = $1`, f.tenant)
	return n
}

func TestDeletedArtifactsLeaveNoCopies(t *testing.T) {
	f := newRemovalFixture(t)
	repo := f.repo()
	artifacts := repository.NewArtifactRepository(f.db)
	f.put(repo, "gone")
	f.put(repo, "gone-too") // shares the prefix, and two records use it
	first, second, third := f.record(repo, "gone"), f.record(repo, "gone-too"), f.record(repo, "gone-too")
	f.exec(`UPDATE replication_nodes SET is_active = false WHERE tenant_id = $1 AND node_path = $2`, f.tenant, f.disabled)

	for _, id := range []uuid.UUID{first, second} {
		if err := artifacts.DeleteByTenant(id, f.tenant); err != nil {
			t.Fatal(err)
		}
	}
	f.run()
	if got := f.left("gone/"); got != nothingLeft || f.queued() != 0 {
		t.Errorf("after the delete: %s, %d queued", got, f.queued())
	}
	if f.on(f.base, "gone-too") == 0 || f.on(f.node, "gone-too") == 0 || f.s3.with("gone-too") == 0 {
		t.Fatalf("content another artifact uses was removed: %s", f.left("gone-too"))
	}
	if err := artifacts.Delete(third); err != nil {
		t.Fatal(err)
	}
	f.run()
	if got := f.left("gone-too"); got != nothingLeft {
		t.Errorf("after the last use: %s", got)
	}

	// Stored again after the delete was queued, as a re-pushed Docker manifest is
	f.exec(`UPDATE replication_nodes SET is_active = true WHERE tenant_id = $1`, f.tenant)
	f.put(repo, "again")
	if err := artifacts.Delete(f.record(repo, "again")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	f.put(repo, "again")
	f.run()
	if f.on(f.base, "again") == 0 || f.queued() != 0 {
		t.Errorf("content stored after the delete was removed: %s", f.left("again"))
	}
}

// Nodes that cannot be reached keep the removal open until they are back.
func TestRemovalWaitsForNodes(t *testing.T) {
	f := newRemovalFixture(t)
	repo := f.repo()
	artifacts := repository.NewArtifactRepository(f.db)
	f.put(repo, "one")
	var marked int
	f.wait("marked nodes", func() bool {
		f.scan(&marked, `SELECT count(*) FROM replication_nodes WHERE tenant_id = $1 AND marked_path = node_path`, f.tenant)
		return marked == 2
	})
	f.s3.set(true)
	if err := os.Rename(f.node, f.node+".unmounted"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.node, 0o700); err != nil { // the empty mount point
		t.Fatal(err)
	}
	if err := artifacts.Delete(f.record(repo, "one")); err != nil {
		t.Fatal(err)
	}
	f.run()
	var cause string
	f.scan(&cause, `SELECT last_error FROM content_deletions WHERE tenant_id = $1`, f.tenant)
	if f.on(f.base, "one") != 0 || f.on(f.disabled, "one") != 0 || !strings.Contains(cause, "not mounted") || !strings.Contains(cause, "node s3") {
		t.Fatalf("%s; %s", f.left("one"), cause)
	}
	if err := os.Remove(f.node); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.node+".unmounted", f.node); err != nil {
		t.Fatal(err)
	}
	f.s3.set(false)
	f.again()
	if got := f.left("one"); got != nothingLeft || f.queued() != 0 {
		t.Errorf("after they are back: %s, %d queued", got, f.queued())
	}
}

func TestDeletedRepositoryAndTenantLeaveNoCopies(t *testing.T) {
	f := newRemovalFixture(t)
	gone, stays := f.repo(), f.repo()
	f.put(gone, "layer") // no record points at it, like a Docker layer
	f.put(stays, "kept")
	if err := os.MkdirAll(filepath.Join(f.base, "helm", gone.String()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.base, "helm", gone.String(), "c.tgz"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := repository.NewRepositoryRepository(f.db).Delete(f.tenant, gone); err != nil {
		t.Fatal(err)
	}
	f.run()
	if got := f.left(gone.String()); got != nothingLeft {
		t.Errorf("repository: %s", got)
	}
	if f.on(f.node, "kept") == 0 || f.s3.with("kept") == 0 || f.on(f.base, "kept") == 0 {
		t.Fatalf("the other repository lost content: %s", f.left("kept"))
	}

	purge := (&Server{db: f.db, config: &config.Config{StoragePath: f.base}}).tenantContentPurge(f.blobs)
	f.s3.set(true)
	if err := purge(f.ctx, f.tenant); err == nil {
		t.Error("the purge must fail while a node is down, so that the tenant and its node settings stay")
	}
	f.s3.set(false)
	f.blobs.SetDatabase(f.db)
	if err := purge(f.ctx, f.tenant); err != nil {
		t.Fatal(err)
	}
	if got := f.left(stays.String()); got != nothingLeft {
		t.Errorf("tenant: %s", got)
	}
}

// An erasure does not claim that content is gone while a node may hold a copy.
func TestErasureWaitsForCopies(t *testing.T) {
	f := newRemovalFixture(t)
	repo := f.repo()
	f.put(repo, "personal")
	artifact := f.record(repo, "personal")
	erasures := repository.NewErasureRepository(f.db)
	svc := &service.ErasureService{Repo: erasures, Audit: service.NewAuditLogService(f.db), Purge: f.remover.Purge}
	f.remover.ErasureDone = svc.ContentRemoved
	var approver uuid.UUID
	f.scan(&approver, `INSERT INTO users (tenant_id, username, email, password_hash) VALUES ($1, $2::text, $2::text || '@example.test', 'x') RETURNING user_id`, f.tenant, "ap-"+uuid.NewString()[:8])
	req, err := erasures.Create(f.ctx, repository.NewErasureRequest{TenantID: f.tenant, CreatedBy: f.user, RequestType: "gdpr_right_to_erasure",
		ScopeType: "artifact", ArtifactIDs: []uuid.UUID{artifact}, Reason: "asked", RequestSource: "admin", Priority: "normal"})
	if err != nil {
		t.Fatal(err)
	}
	if err := erasures.Approve(f.ctx, f.tenant, req, approver, "", nil); err != nil {
		t.Fatal(err)
	}
	f.s3.set(true)
	done, err := svc.Execute(f.ctx, f.tenant, req, service.Actor{UserID: approver})
	if err != nil || done.CertificateID == nil {
		t.Fatalf("%+v %v", done, err)
	}
	cert, err := erasures.Certificate(f.ctx, f.tenant, *done.CertificateID)
	if err != nil {
		t.Fatal(err)
	}
	if done.ContentPurgedAt != nil || done.ContentPurgeFailed != 1 || !strings.Contains(cert.CertificateData, "removal pending") {
		t.Errorf("a copy is left: purged %v, failed %d, %s", done.ContentPurgedAt, done.ContentPurgeFailed, cert.CertificateData)
	}
	f.s3.set(false)
	f.again()
	after, err := erasures.Get(f.ctx, f.tenant, req)
	if err != nil {
		t.Fatal(err)
	}
	var purges int
	f.scan(&purges, `SELECT count(*) FROM erasure_audit WHERE request_id = $1 AND action = 'content_purged'`, req)
	if after.ContentPurgedAt == nil || after.ContentPurgeFailed != 0 || purges != 2 || f.left("personal") != nothingLeft {
		t.Errorf("node is back: %+v, %d purge entries, %s", after, purges, f.left("personal"))
	}
}

// A blob deleted while its copies are still being made leaves none behind.
func TestDeleteDuringReplication(t *testing.T) {
	f := newRemovalFixture(t)
	repo := f.repo()
	for i := 0; i < 15; i++ {
		id := fmt.Sprintf("quick-%d", i)
		if _, err := f.blobs.Put(f.ctx, f.tenant.String(), repo.String(), id, bytes.NewReader([]byte("content"))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Duration(i) * 3 * time.Millisecond) // before, during and after the copying
		if err := f.blobs.DeleteArtifact(f.ctx, f.tenant.String(), repo.String(), id); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(time.Second)
	f.again()
	if got := f.left("quick-"); got != nothingLeft {
		t.Error(got)
	}
}
