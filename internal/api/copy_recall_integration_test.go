package api

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/replicate/receipt"
	"github.com/securestor/securestor/internal/service"
)

type recallFixture struct {
	*removalFixture
	recalls *replicate.Recalls
	key     ed25519.PublicKey
	router  *gin.Engine
}

func newRecallFixture(t *testing.T) *recallFixture {
	f := &recallFixture{removalFixture: newRemovalFixture(t)}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.key = pub
	audit := service.NewAuditLogService(f.db)
	f.recalls = newRecalls(f.db, f.blobs, auditchain.NewSigner(priv), audit)
	gin.SetMode(gin.TestMode)
	f.router = gin.New()
	f.router.Use(func(c *gin.Context) {
		c.Set("tenant_id", f.tenant)
		c.Set("user_id", f.user)
	})
	handlers.NewCopiesHandler(f.db, f.recalls, audit).RegisterRoutes(f.router.Group(""))
	return f
}

func (f *recallFixture) call(method, path, body string, want int) map[string]any {
	f.t.Helper()
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	if w.Code != want {
		f.t.Fatalf("%s %s: %d, want %d: %s", method, path, w.Code, want, w.Body)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

// store writes a file without waiting for copies.
func (f *recallFixture) store(repo uuid.UUID, id string) {
	f.t.Helper()
	if _, err := f.blobs.Put(f.ctx, f.tenant.String(), repo.String(), id, bytes.NewReader([]byte("content"))); err != nil {
		f.t.Fatal(err)
	}
}

func (f *recallFixture) copies(part string) int {
	return f.on(f.node, part) + f.on(f.disabled, part) + f.s3.with(part)
}

func (f *recallFixture) due() {
	f.t.Helper()
	f.wait("copies to finish", func() bool {
		var n int
		f.scan(&n, `SELECT count(*) FROM copies_in_progress WHERE tenant_id = $1`, f.tenant)
		return n == 0
	})
	f.exec(`UPDATE copy_recalls SET next_attempt_at = now() WHERE tenant_id = $1`, f.tenant)
	if err := f.recalls.RunDue(f.ctx); err != nil {
		f.t.Fatal(err)
	}
}

func (f *recallFixture) latest() replicate.Recall {
	f.t.Helper()
	l, err := f.recalls.List(f.ctx, f.tenant, uuid.Nil, 1)
	if err != nil || len(l) != 1 {
		f.t.Fatal(l, err)
	}
	return l[0]
}

func TestCopySwitches(t *testing.T) {
	f := newRecallFixture(t)
	secret, open := f.repo(), f.repo()
	f.call("PUT", "/repositories/"+secret.String()+"/copies", `{"policy":"never"}`, 200)
	f.store(secret, "secret-file")
	f.put(open, "open-file") // waits for its copies, which start later
	if n := f.copies("secret-file"); n != 0 {
		t.Fatalf("%d copies of a repository that is never copied", n)
	}
	got := f.call("GET", "/copies", "", 200)
	if got["enabled"] != true || len(got["never"].([]any)) != 1 {
		t.Fatal(got)
	}

	// The tenant's switch, also when it is saved with the other settings
	f.call("PUT", "/copies", `{"enabled":false}`, 200)
	f.store(open, "second-file")
	svc := replicate.InitReplicationServiceWithDB(f.db, f.tenant.String())
	if _, err := svc.ReplicateFile(f.ctx, uuid.Nil, "proxy/npm", "x", []byte("x")); !errors.Is(err, replicate.ErrCopiesOff) {
		t.Fatalf("a proxied file with copies off: %v", err)
	}
	if _, err := svc.ReplicateFile(f.ctx, open, open.String(), "third-file", []byte("x")); !errors.Is(err, replicate.ErrCopiesOff) {
		t.Fatalf("copies off: %v", err)
	}
	if _, err := svc.ReplicateFile(f.ctx, uuid.New(), "other", "x", []byte("x")); !errors.Is(err, replicate.ErrCopiesOff) {
		t.Fatalf("an unknown repository: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if n := f.copies("second-file") + f.copies("third-file") + f.copies("proxy/"); n != 0 {
		t.Fatalf("%d copies with the switch off", n)
	}
	f.call("PUT", "/copies", `{"enabled":true}`, 200)
	f.put(open, "fourth-file")

	for _, bad := range []string{`{}`, `{"enabled":"no"}`} {
		f.call("PUT", "/copies", bad, 400)
	}
	f.call("PUT", "/repositories/"+open.String()+"/copies", `{"policy":"sometimes"}`, 400)
	f.call("GET", "/repositories/"+uuid.NewString()+"/copies", "", 404)
	var n int
	f.scan(&n, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action IN ('copies_switched', 'copy_policy_changed')`, f.tenant)
	if n != 3 {
		t.Errorf("%d changes in the audit log, want 3", n)
	}
}

func TestRecallOfATenant(t *testing.T) {
	f := newRecallFixture(t)
	a, b := f.repo(), f.repo()
	f.put(a, "file-a")
	f.put(b, "file-b")
	if _, err := replicate.InitReplicationServiceWithDB(f.db, f.tenant.String()).ReplicateFile(f.ctx, uuid.Nil, "proxy/npm", "fetched", []byte("x")); err != nil {
		t.Fatal(err)
	}
	f.call("POST", "/copies/recalls", `{"all":true}`, 409) // copying is on
	f.call("PUT", "/copies", `{"enabled":false}`, 200)
	for _, bad := range []string{``, `{}`, `{"all":true,"repository_id":"` + a.String() + `"}`} {
		f.call("POST", "/copies/recalls", bad, 400)
	}
	id := f.call("POST", "/copies/recalls", `{"all":true}`, 202)["id"].(string)
	if again := f.call("POST", "/copies/recalls", `{"all":true}`, 202)["id"]; again != id {
		t.Errorf("a second recall %v beside the open one", again)
	}
	f.call("PUT", "/copies", `{"enabled":true}`, 409)

	// One disk is not mounted and the bucket is down: the recall stays open
	f.s3.set(true)
	if err := os.Rename(f.node, f.node+".unmounted"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.node, 0o700); err != nil {
		t.Fatal(err)
	}
	f.due()
	r := f.latest()
	if r.State != "open" || r.HasReceipt || !strings.Contains(r.WaitingFor, "s3") || f.on(f.disabled, "file-") != 0 {
		t.Fatalf("%+v", r)
	}
	f.call("GET", "/copies/recalls/"+id+"/receipt", "", 404)

	// The bucket's node is taken out of the settings: its copies are still there
	var node string
	f.scan(&node, `UPDATE replication_nodes SET s3_path_prefix = 'elsewhere' WHERE tenant_id = $1 AND node_name = 's3' RETURNING id::text`, f.tenant)
	f.s3.set(false)
	if err := os.Remove(f.node); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.node+".unmounted", f.node); err != nil {
		t.Fatal(err)
	}
	f.due()
	if r = f.latest(); r.State != "open" || f.on(f.node, "file-") != 0 || !strings.Contains(r.WaitingFor, "s3") {
		t.Fatalf("a target that was changed before it was clean must keep the recall open: %+v", r)
	}
	f.exec(`UPDATE replication_nodes SET s3_path_prefix = 'pre/fix' WHERE id::text = $1`, node)
	f.due()
	if r = f.latest(); r.State != "done" || !r.HasReceipt {
		t.Fatalf("%+v", r)
	}
	if n := f.copies("file-") + f.copies("fetched"); n != 0 {
		t.Fatalf("%d copies are left", n)
	}
	if f.on(f.base, "file-a") == 0 || f.on(f.base, "file-b") == 0 {
		t.Fatal("the original files are gone")
	}

	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, httptest.NewRequest("GET", "/copies/recalls/"+id+"/receipt", nil))
	rec, _, err := receipt.Verify(w.Body.Bytes(), []ed25519.PublicKey{f.key})
	if w.Code != http.StatusOK || err != nil {
		t.Fatal(w.Code, err)
	}
	files := 0
	for _, target := range rec.Targets {
		files += target.FilesRemoved
		if target.CheckedAt.IsZero() || strings.Contains(target.Location, "s3_") {
			t.Errorf("%+v", target)
		}
	}
	if rec.TenantID != f.tenant || rec.RepositoryID != nil || len(rec.Targets) != 3 || files < 9 {
		t.Errorf("%d files; %+v", files, rec)
	}
	var n int
	f.scan(&n, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action IN ('copy_recall_requested', 'copies_recalled')`, f.tenant)
	if n != 3 { // two requests
		t.Errorf("%d audit events", n)
	}
	f.call("PUT", "/copies", `{"enabled":true}`, 200)
	f.put(a, "copied-again")
}

func TestRecallOfARepository(t *testing.T) {
	f := newRecallFixture(t)
	secret, open := f.repo(), f.repo()
	f.put(secret, "secret-file")
	f.put(open, "open-file")
	if _, err := replicate.InitReplicationServiceWithDB(f.db, f.tenant.String()).ReplicateFile(f.ctx, uuid.Nil, "proxy/npm", "fetched", []byte("x")); err != nil {
		t.Fatal(err)
	}
	body := `{"repository_id":"` + secret.String() + `"}`
	f.call("POST", "/copies/recalls", body, 409)
	f.call("PUT", "/repositories/"+secret.String()+"/copies", `{"policy":"never"}`, 200)
	if targets := f.call("POST", "/copies/recalls", body, 202)["targets"].([]any); len(targets) != 3 {
		t.Errorf("the recall starts with %d targets: one that is taken out now would be forgotten", len(targets))
	}
	f.call("PUT", "/repositories/"+secret.String()+"/copies", `{"policy":"inherit"}`, 409)

	// A copy that began before the change is waited for
	f.exec(`INSERT INTO copies_in_progress (copy_id, tenant_id, repository_id, expires_at) VALUES ($1, $2, $3, now() + interval '1 minute')`, uuid.New(), f.tenant, secret)
	if err := f.recalls.RunDue(f.ctx); err != nil {
		t.Fatal(err)
	}
	if r := f.latest(); r.State != "open" || f.copies("secret-file") == 0 {
		t.Fatalf("it did not wait for a copy in progress: %+v", r)
	}
	f.exec(`UPDATE copies_in_progress SET expires_at = now() - interval '1 second' WHERE tenant_id = $1`, f.tenant)
	f.exec(`UPDATE copy_recalls SET next_attempt_at = now() WHERE tenant_id = $1`, f.tenant)
	if err := f.recalls.RunDue(f.ctx); err != nil { // its server stopped
		t.Fatal(err)
	}
	r := f.latest()
	if r.State != "done" || f.copies("secret-file") != 0 || f.copies("open-file") != 3 || f.copies("fetched") != 3 {
		t.Fatalf("%+v; %d %d %d", r, f.copies("secret-file"), f.copies("open-file"), f.copies("fetched"))
	}
	for _, target := range r.Targets {
		if !strings.Contains(target.Note, "proxy/") {
			t.Errorf("the receipt does not mention the common folder: %+v", target)
		}
	}
}

func TestCancelledAndSharedRecalls(t *testing.T) {
	f := newRecallFixture(t)
	repo := f.repo()
	f.put(repo, "a-file")
	if _, err := replicate.InitReplicationServiceWithDB(f.db, f.tenant.String()).ReplicateFile(f.ctx, uuid.Nil, "proxy/npm", "fetched", []byte("x")); err != nil {
		t.Fatal(err)
	}
	// Another tenant copies to the same disk
	var other uuid.UUID
	f.scan(&other, `INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, "o-"+uuid.NewString()[:8])
	t.Cleanup(func() { _, _ = f.db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, other) })
	f.exec(`DELETE FROM replication_nodes WHERE tenant_id = $1`, other)
	f.exec(`INSERT INTO replication_nodes (tenant_id, node_name, node_path, priority, node_type) VALUES ($1, 'same', $2, 5, 'local')`, other, f.node+"/")

	f.call("PUT", "/copies", `{"enabled":false}`, 200)
	id := f.call("POST", "/copies/recalls", `{"all":true}`, 202)["id"].(string)
	f.call("POST", "/copies/recalls/"+id+"/cancel", "", 204)
	f.call("POST", "/copies/recalls/"+id+"/cancel", "", 404)
	f.due()
	if r := f.latest(); r.State != "cancelled" || f.copies("a-file") != 3 {
		t.Fatalf("%+v", r)
	}
	f.call("POST", "/copies/recalls", `{"all":true}`, 202)
	f.due()
	if f.copies("a-file") != 0 || f.on(f.node, "fetched") != 1 || f.on(f.disabled, "fetched") != 0 || f.s3.with("fetched") != 0 {
		t.Errorf("a-file %d, fetched %d %d %d", f.copies("a-file"), f.on(f.node, "fetched"), f.on(f.disabled, "fetched"), f.s3.with("fetched"))
	}
	notes := 0
	for _, target := range f.latest().Targets {
		if strings.Contains(target.Note, "another tenant") {
			notes++
		}
	}
	if notes != 1 {
		t.Errorf("%d targets are said to be shared, want 1", notes)
	}
}

func TestReplicationSettingsKeepTheSwitch(t *testing.T) {
	f := newRecallFixture(t)
	was, err := replicate.SetTenant(f.ctx, f.db, f.tenant, false)
	if err != nil || !was {
		t.Fatal(was, err)
	}
	cfg, err := service.NewReplicationConfigService(f.db).GetGlobalConfig(f.tenant)
	if err != nil || cfg.EnableReplicationDefault || cfg.DefaultQuorumSize < 1 {
		t.Fatalf("%+v %v", cfg, err)
	}
}
