package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/backup"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/service"
)

// The page's whole path: start a backup, see it run, find it in the list,
// check it, and learn that it is damaged.
func TestBackupEndpoints(t *testing.T) {
	f := newRemovalFixture(t)
	files, dir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(files, "one"), []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := backup.New(backup.Config{Roots: []backup.Root{{Name: "storage", Path: files}}, Dir: dir, KMS: encrypt.NewMockKMSClient(), KEKID: "k"})
	if err != nil {
		t.Fatal(err)
	}
	svc := service.NewEncryptedBackupService(f.db, 30)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	handlers.NewEncryptionAdminHandler("local", true, svc).RegisterRoutes(router.Group("/e"))
	call := func(method, path string, want int) map[string]interface{} {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(method, "/e"+path, nil))
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		out := map[string]interface{}{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}

	svc.SetOff(service.BackupsOffTestKey)
	if st := call("GET", "/status", 200)["backups"].(map[string]interface{}); st["configured"] != false || st["off_reason"] != "test_key" {
		t.Fatalf("off: %v", st)
	}
	call("POST", "/backups/create", http.StatusServiceUnavailable)
	if status, _, err := svc.Health(f.ctx); err != nil || status != "not_configured" {
		t.Errorf("health while off: %s %v", status, err)
	}

	svc.SetScheduler(backup.NewScheduler(engine, f.db, 24*time.Hour))
	settle := func() map[string]interface{} {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if st := call("GET", "/status", 200)["backups"].(map[string]interface{}); st["running"] == nil {
				return st
			}
		}
		t.Fatal("still running")
		return nil
	}
	call("POST", "/backups/create", http.StatusAccepted)
	if st := settle(); st["last"].(map[string]interface{})["status"] != "succeeded" || st["interval_hours"] != 24.0 {
		t.Fatalf("status: %v", st)
	}
	if status, msg, err := svc.Health(f.ctx); err != nil || status != "healthy" {
		t.Errorf("health: %s %s %v", status, msg, err)
	}
	item := func() map[string]interface{} {
		t.Helper()
		l := call("GET", "/backups", 200)["backups"].([]interface{})
		if len(l) != 1 {
			t.Fatalf("list: %v", l)
		}
		return l[0].(map[string]interface{})
	}
	b := item()
	id := b["backup_id"].(string)
	if b["files"] != 1.0 || b["check"] != nil {
		t.Errorf("backup: %v", b)
	}
	call("POST", "/backups/nonsense/verify", http.StatusBadRequest)
	call("POST", "/backups/"+uuid.NewString()+"/verify", http.StatusNotFound)
	call("POST", "/backups/"+id+"/verify", http.StatusAccepted)
	settle()
	if c := item()["check"].(map[string]interface{}); c["status"] != "succeeded" || c["blob_files"] != 1.0 {
		t.Errorf("check: %v", c)
	}
	parts, _ := filepath.Glob(filepath.Join(dir, "*", "blobs.tar.enc"))
	if err := os.WriteFile(parts[0], []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	call("POST", "/backups/"+id+"/verify", http.StatusAccepted)
	settle()
	if c := item()["check"].(map[string]interface{}); c["status"] != "failed" || c["error"] == nil {
		t.Errorf("check of a damaged backup: %v", c)
	}

	// Backups that fail are reported
	if err := os.RemoveAll(files); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO backup_runs (run_id, started_at, finished_at, status, error) VALUES (gen_random_uuid(), NOW() + interval '1 second', NOW(), 'failed', 'disk full')`)
	if status, msg, err := svc.Health(f.ctx); err != nil || status != "degraded" {
		t.Errorf("health after a failure: %s %s %v", status, msg, err)
	}
	f.exec(`DELETE FROM backup_runs`)
}
