package zones

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net/http"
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
	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/storage"
)

// gate is a store that can go down and come back.
type gate struct {
	srv  *httptest.Server
	down atomic.Bool
	puts atomic.Int64
}

func (g *gate) set(down bool) {
	g.down.Store(down)
	if down {
		g.srv.CloseClientConnections()
	}
}

func gated(t *testing.T, c *storage.ObjectStoreCheck) *gate {
	t.Helper()
	to, err := url.Parse(c.Endpoint)
	must(t, err)
	g := &gate{}
	proxy := &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.Out.URL.Scheme, p.Out.URL.Host = to.Scheme, to.Host
		p.Out.Host = p.In.Host // it is signed
	}, ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { panic(http.ErrAbortHandler) }}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.down.Load() {
			panic(http.ErrAbortHandler)
		}
		if r.Method == http.MethodPut || r.Method == http.MethodPost {
			g.puts.Add(1)
		}
		proxy.ServeHTTP(w, r)
	}))
	g.srv.Config.ErrorLog = nil
	t.Cleanup(g.srv.Close)
	c.Endpoint = g.srv.URL
	return g
}

func copyTo(t *testing.T, m *Manager, zone uuid.UUID, targets ...uuid.UUID) {
	t.Helper()
	if targets == nil {
		targets = []uuid.UUID{}
	}
	_, err := m.SetTargets(context.Background(), zone, targets, "admin")
	must(t, err)
}

// again makes everything due and forgets what was down.
func again(t *testing.T, db *sql.DB, servers ...*Manager) {
	t.Helper()
	_, err := db.Exec(`UPDATE blob_copies SET next_attempt_at = now(), lease_until = NULL WHERE state = 'waiting'`)
	must(t, err)
	_, err = db.Exec(`UPDATE blob_pending SET due_at = now() WHERE state = 'removing'`)
	must(t, err)
	for _, m := range servers {
		m.zonesDown.mu.Lock()
		m.zonesDown.of = nil
		m.zonesDown.mu.Unlock()
		m.targetsDown.mu.Lock()
		m.targetsDown.of = nil
		m.targetsDown.mu.Unlock()
	}
}

// copied waits until every file has its copies.
func copied(t *testing.T, db *sql.DB, servers ...*Manager) {
	t.Helper()
	ctx := context.Background()
	for i := range 200 {
		m := servers[i%len(servers)]
		again(t, db, m)
		must(t, m.SyncCopies(ctx))
		must(t, m.RunCopies(ctx))
		must(t, m.Sweep(ctx))
		if rows(t, db, `SELECT (SELECT count(*) FROM blob_copies WHERE state = 'waiting') + (SELECT count(*) FROM blob_pending)`) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	var why string
	_ = db.QueryRow(`SELECT string_agg(storage_id || ': ' || last_error, '; ') FROM blob_copies WHERE state = 'waiting'`).Scan(&why)
	t.Fatalf("the copies are not finished: %s", why)
}

func TestIntegrationCopies(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	dir := t.TempDir()
	m := newServer(t, db, dir, nil)
	r, other := newRepo(t, db), newRepo(t, db)
	before := random(9000)
	put(t, m, r.key("before"), before)
	c := testStore(t)
	cloud := addZone(t, m, "Cloud", false, c)
	must(t, m.RecordOldFiles(ctx))

	copyTo(t, m, DefaultID, cloud)
	first := random(3 << 20)
	put(t, m, r.key("a"), first)
	put(t, m, other.key("b"), random(10))
	if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE state = 'waiting' AND NOT behind`); n != 2 {
		t.Fatalf("%d copies planned with the uploads, want 2", n)
	}
	// Files that were there are copied too, after new ones
	must(t, m.SyncCopies(ctx))
	if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE behind`); n != 1 {
		t.Fatalf("%d copies of earlier files planned, want 1", n)
	}
	copied(t, db, m)
	if n := len(objects(t, c)); n != 3 {
		t.Fatalf("%d objects, want 3", n)
	}
	p, err := m.Progress(ctx, DefaultID)
	if err != nil || len(p) != 1 || p[0].Files != 3 || p[0].Copied != 3 || p[0].Waiting != 0 || p[0].OldestWait != nil {
		t.Fatalf("progress %+v %v", p, err)
	}

	// An overwritten file is copied again, and its old copy goes
	second := random(2000)
	put(t, m, r.key("a"), second)
	if n := len(objects(t, c)); n != 3 {
		t.Fatalf("the old copy is gone before the new one is there: %d objects", n)
	}
	copied(t, db, m)
	if n := len(objects(t, c)); n != 3 {
		t.Fatalf("%d objects after an overwrite, want 3", n)
	}
	// The same bytes again need no new copy
	put(t, m, r.key("a"), second)
	if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE state = 'waiting'`); n != 0 {
		t.Error("a file that did not change is copied again")
	}

	// A repository that is never copied, and an organisation that has it off
	_, err = replicate.SetRepository(ctx, db, r.tenant, r.id, replicate.PolicyNever)
	must(t, err)
	_, err = replicate.SetTenant(ctx, db, other.tenant, false)
	must(t, err)
	put(t, m, r.key("never"), random(10))
	put(t, m, other.key("off"), random(10))
	copied(t, db, m)
	if n := len(objects(t, c)); n != 3 {
		t.Errorf("%d objects: a file was copied although copies are off", n)
	}
	// An outdated copy of a repository that wants none goes
	put(t, m, r.key("a"), random(50))
	copied(t, db, m)
	if n := len(objects(t, c)); n != 2 {
		t.Errorf("%d objects, want 2", n)
	}
	// Turned on again: what was left out is copied
	_, err = replicate.SetRepository(ctx, db, r.tenant, r.id, replicate.PolicyInherit)
	must(t, err)
	_, err = replicate.SetTenant(ctx, db, other.tenant, true)
	must(t, err)
	copied(t, db, m)
	if n := len(objects(t, c)); n != 5 {
		t.Errorf("%d objects, want 5", n)
	}
	// Parts of unfinished uploads are not copied
	put(t, m, r.key("registry-uploads/x/0"), random(10))
	if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE storage_id LIKE 'registry-uploads/%'`); n != 0 {
		t.Error("a part of an upload is copied")
	}
	// A tenant that may not use the target
	_, _, err = m.Update(ctx, cloud, Input{AllTenants: ptr(false), TenantIDs: &[]uuid.UUID{r.tenant}})
	must(t, err)
	put(t, m, other.key("not-allowed"), random(10))
	copied(t, db, m)
	if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE storage_id = 'not-allowed'`); n != 0 {
		t.Error("a file was copied to a zone its organisation may not use")
	}

	// A deleted file has no copies, and neither has a deleted repository
	must(t, m.Default.DeleteBlob(ctx, r.tenant, r.id, "a"))
	if n := len(objects(t, c)); n != 4 {
		t.Errorf("%d objects after deleting a file, want 4", n)
	}
	must(t, m.Default.DeleteRepository(ctx, r.tenant, r.id))
	if n := len(objects(t, c)); n != 2 {
		t.Errorf("%d objects after deleting a repository, want 2", n)
	}

	// A zone in use as a target stays, and a former target is emptied
	_, err = m.DeleteZone(ctx, cloud)
	wantRefused(t, err, "copy to this zone")
	copyTo(t, m, DefaultID)
	copied(t, db, m)
	if n := len(objects(t, c)); n != 0 {
		t.Errorf("%d objects in a former target", n)
	}
	want(t, m, other.key("not-allowed"), func() []byte { b, _ := read(m, other.key("not-allowed")); return b }())
	_, err = m.DeleteZone(ctx, cloud)
	must(t, err)
	must(t, down(db))
	must(t, database.RunMigrations(db))
}

func TestIntegrationCopiesTargetDown(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	dir := t.TempDir()
	a, b := newServer(t, db, dir, nil), newServer(t, db, dir, nil)
	r := newRepo(t, db)
	c := testStore(t)
	g := gated(t, c)
	cloud := addZone(t, a, "Cloud", false, c)
	copyTo(t, a, DefaultID, cloud)
	g.set(true)
	files := map[string][]byte{}
	for i := range 20 {
		id := fmt.Sprint("f", i)
		files[id] = random(20_000)
		put(t, a, r.key(id), files[id])
	}
	begin := time.Now()
	must(t, a.RunCopies(ctx))
	if d := time.Since(begin); d > 40*time.Second {
		t.Errorf("a target that is down is asked for every file: %s", d)
	}
	p, err := a.Progress(ctx, DefaultID)
	if err != nil || p[0].Waiting != 20 || p[0].LastError == "" || p[0].OldestWait == nil {
		t.Fatalf("progress %+v %v", p, err)
	}
	// Deleting works meanwhile. It may say that the copy is not gone
	// for certain: an attempt that failed may have left something
	if err := a.Default.DeleteBlob(ctx, r.tenant, r.id, "f0"); err != nil && !errors.Is(err, errBusy) {
		t.Error(err)
	}
	delete(files, "f0")
	g.set(false)
	again(t, db, a, b)
	// The server stops in the middle, again and again
	for i := 0; i < 50 && rows(t, db, `SELECT count(*) FROM blob_copies WHERE state = 'waiting'`) > 0; i++ {
		sctx, stop := context.WithTimeout(ctx, time.Duration(5+mrand.IntN(40))*time.Millisecond)
		_, err := db.Exec(`UPDATE blob_copies SET lease_until = NULL, next_attempt_at = now() WHERE state = 'waiting'`)
		must(t, err)
		_ = []*Manager{a, b}[i%2].RunCopies(sctx)
		stop()
	}
	copied(t, db, a, b)
	if n := len(objects(t, c)); n != len(files) {
		t.Errorf("%d objects, want %d", n, len(files))
	}
	g.set(true)
	if err := a.Default.DeleteBlob(ctx, r.tenant, r.id, "f1"); err == nil {
		t.Error("the copy cannot be deleted, but nothing says so")
	}
	if _, err := read(a, r.key("f1")); !errors.Is(err, storage.ErrBlobNotFound) {
		t.Errorf("a deleted file is read from its copy: %v", err)
	}
	g.set(false)
	_, err = db.Exec(`UPDATE blob_pending SET due_at = now()`)
	must(t, err)
	must(t, a.Sweep(ctx))
	if n := len(objects(t, c)); n != len(files)-1 {
		t.Errorf("%d objects, want %d", n, len(files)-1)
	}
}

func TestIntegrationConfinedCopies(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	dir, drive := t.TempDir(), t.TempDir()
	m := folderServer(t, db, dir, drive)
	r := newRepo(t, db)
	c := testStore(t)
	cloud := addZone(t, m, "Cloud", false, c)
	secret := addFolder(t, m, true)
	_, err := m.SetTargets(ctx, secret, []uuid.UUID{cloud}, "admin")
	wantRefused(t, err, "may not leave")
	copyTo(t, m, DefaultID, cloud)
	put(t, m, r.key("x"), random(100))
	_, _, err = m.Update(ctx, DefaultID, Input{Confined: ptr(true)})
	wantRefused(t, err, "may not leave")
	// Also when somebody writes it into the table
	_, err = db.Exec(`INSERT INTO storage_zone_targets (zone_id, target_id) VALUES ($1, $2)`, secret, cloud)
	must(t, err)
	move(t, m, r, secret, Actor{})
	finish(t, db, m)
	put(t, m, r.key("y"), random(100))
	copied(t, db, m)
	if n := len(objects(t, c)); n != 0 {
		t.Fatalf("%d files of a confined zone were copied to the cloud", n)
	}
	_, err = db.Exec(`DELETE FROM storage_zone_targets WHERE zone_id = $1`, secret)
	must(t, err)

	// The copies have to be gone before a zone is confined
	move(t, m, r, DefaultID, Actor{Platform: true, Reason: "test"})
	finish(t, db, m)
	copied(t, db, m)
	if n := len(objects(t, c)); n != 2 {
		t.Fatalf("%d copies, want 2", n)
	}
	copyTo(t, m, DefaultID)
	_, _, err = m.Update(ctx, DefaultID, Input{Confined: ptr(true)})
	wantRefused(t, err, "being removed")
	copied(t, db, m)
	_, _, err = m.Update(ctx, DefaultID, Input{Confined: ptr(true)})
	must(t, err)
	// Confined to confined is fine, and then the target has to stay so
	copyTo(t, m, secret, DefaultID)
	_, _, err = m.Update(ctx, DefaultID, Input{Confined: ptr(false), Reason: "test"})
	wantRefused(t, err, "may not leave")
}

func TestIntegrationReadFromCopy(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	dir := t.TempDir()
	m := newServer(t, db, dir, nil)
	r := newRepo(t, db)
	c := testStore(t)
	g := gated(t, c)
	cloud := addZone(t, m, "Cloud", false, c)
	move(t, m, r, cloud, Actor{})
	finish(t, db, m)
	copyTo(t, m, cloud, DefaultID)
	big, small, old, fresh := random(30<<20), random(5000), random(700), random(800)
	put(t, m, r.key("big"), big)
	put(t, m, r.key("small"), small)
	put(t, m, r.key("replaced"), old)
	copied(t, db, m)
	put(t, m, r.key("replaced"), fresh) // its copy is out of date
	put(t, m, r.key("uncopied"), random(10))

	var wg sync.WaitGroup
	if n := rows(t, db, `SELECT count(*) FROM storage_zones WHERE read_from_copies_at IS NOT NULL`); n != 0 {
		t.Error("copies are read although the zone works")
	}
	want(t, m, r.key("small"), small)
	if n := rows(t, db, `SELECT count(*) FROM storage_zones WHERE read_from_copies_at IS NOT NULL`); n != 0 {
		t.Error("a copy was read although the zone works")
	}
	opened := make(chan struct{}, 4)
	gone := make(chan struct{})
	for i := range 4 {
		wg.Go(func() {
			obj, err := m.Default.Open(ctx, r.tenant.String(), r.id.String(), "big")
			if err != nil {
				t.Error(err)
				opened <- struct{}{}
				return
			}
			defer obj.Close()
			got := make([]byte, 3<<20+i*777)
			_, err = io.ReadFull(obj, got)
			if err != nil {
				t.Error(err)
			}
			opened <- struct{}{}
			<-gone
			rest, err := io.ReadAll(obj) // checks the SHA-256 as well
			if err != nil || !bytes.Equal(append(got, rest...), big) {
				t.Errorf("a download did not go on from the copy: %d bytes, %v", len(got)+len(rest), err)
			}
		})
	}
	for range 4 {
		<-opened
	}
	g.set(true)
	close(gone)
	wg.Wait()
	want(t, m, r.key("small"), small)
	if meta, err := m.Stat(ctx, r.key("small")); err != nil || meta.OriginalSize != len(small) {
		t.Errorf("stat: %+v %v", meta, err)
	}
	if got, err := read(m, r.key("replaced")); err == nil {
		t.Errorf("an older version was served: %d bytes", len(got))
	} else if !unreachable(err) {
		t.Errorf("the error does not say that the store is down: %v", err)
	}
	if _, err := read(m, r.key("uncopied")); err == nil {
		t.Error("read a file that has no copy")
	}
	if _, _, err := m.Put(ctx, r.key("new"), bytes.NewReader(small)); !unreachable(err) {
		t.Errorf("an upload while the zone is down: %v", err)
	}
	all, err := m.List(ctx)
	must(t, err)
	for _, z := range all {
		if (z.ID == cloud) != (z.FromCopies != nil) {
			t.Errorf("zone %s: read from copies %v", z.Name, z.FromCopies)
		}
	}
	g.set(false)
	again(t, db, m)
	want(t, m, r.key("replaced"), fresh)
	// A file that is missing in a zone that works
	var key string
	must(t, db.QueryRow(`SELECT object_key FROM blob_locations WHERE storage_id = 'small'`).Scan(&key))
	p, err := m.zone(ctx, cloud, 0)
	must(t, err)
	must(t, p.store.Delete(ctx, key))
	want(t, m, r.key("small"), small)
}

func TestIntegrationMakeMain(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	dir := t.TempDir()
	m := newServer(t, db, dir, nil)
	r, stays := newRepo(t, db), newRepo(t, db)
	c := testStore(t)
	g := gated(t, c)
	cloud := addZone(t, m, "Cloud", false, c)
	for _, x := range []repo{r, stays} {
		move(t, m, x, cloud, Actor{})
		must(t, m.SetTenantDefault(ctx, x.tenant, cloud))
	}
	finish(t, db, m)
	_, err := m.PlanSwitch(ctx, cloud, DefaultID)
	wantRefused(t, err, "no copies")
	copyTo(t, m, cloud, DefaultID)
	files := map[string][]byte{}
	for i := range 30 {
		id := fmt.Sprint("f", i)
		files[id] = random(4000)
		put(t, m, r.key(id), files[id])
	}
	copied(t, db, m)
	late := random(50)
	put(t, m, r.key("late"), late)
	_, _, err = m.Update(ctx, DefaultID, Input{AllTenants: ptr(false), TenantIDs: &[]uuid.UUID{r.tenant}})
	must(t, err)
	g.set(true)
	s, err := m.PlanSwitch(ctx, cloud, DefaultID)
	must(t, err)
	if s.Repositories != 1 || s.NotAllowed != 1 || s.Files != 31 || s.WithoutCopy != 1 || len(s.Examples) != 1 || s.Examples[0].File != "late" {
		t.Fatalf("plan %+v", s)
	}
	s, err = m.MakeMain(ctx, cloud, DefaultID, true, Actor{Name: "admin"})
	if err != nil || s.Repositories != 1 || len(s.Skipped) != 0 {
		t.Fatalf("%+v %v", s, err)
	}
	// With the old zone down: uploads work, and all that had copies has moved
	put(t, m, r.key("new"), late)
	again(t, db, m)
	must(t, m.RunMoves(ctx))
	if n := rows(t, db, `SELECT count(*) FROM blob_locations WHERE repository_id = $1 AND zone_id = $2`, r.id, DefaultID); n != 31 {
		t.Errorf("%d files have moved, want 31", n)
	}
	for id, data := range files {
		want(t, m, r.key(id), data)
	}
	var waiting string
	must(t, db.QueryRow(`SELECT waiting_for FROM zone_moves WHERE state = 'open'`).Scan(&waiting))
	if waiting != waitUnreachable {
		t.Errorf("the move waits for %q", waiting)
	}
	if n := rows(t, db, `SELECT count(*) FROM tenants WHERE slug LIKE 'zt-%' AND default_zone_id IS NULL`); n != 1 {
		t.Errorf("%d organisations have the new default, want 1", n)
	}
	// Back again, and the former zone is a target with the files that were there
	g.set(false)
	again(t, db, m)
	puts := g.puts.Load()
	finish(t, db, m)
	copied(t, db, m)
	want(t, m, r.key("late"), late)
	if n := len(objects(t, c)); n != 32 {
		t.Errorf("%d copies in the former zone, want 32", n)
	}
	if n := g.puts.Load() - puts; n > 2 {
		t.Errorf("%d uploads to the former zone: its files were copied again", n)
	}
	for id, data := range files {
		want(t, m, r.key(id), data)
	}
}

func TestIntegrationCheckZone(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	dir := t.TempDir()
	m := newServer(t, db, dir, nil)
	r := newRepo(t, db)
	c := testStore(t)
	g := gated(t, c)
	cloud := addZone(t, m, "Cloud", false, c)
	copyTo(t, m, DefaultID, cloud)
	files := map[string][]byte{}
	for _, id := range []string{"good", "missing", "damaged", "lost", "bad-copy"} {
		files[id] = random(200_000)
		put(t, m, r.key(id), files[id])
	}
	copied(t, db, m)
	folder := func(id string) string { return filepath.Join(dir, r.tenant.String(), r.id.String(), id) }
	must(t, os.RemoveAll(folder("missing")))
	must(t, os.RemoveAll(folder("lost")))
	must(t, filepath.WalkDir(folder("damaged"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.HasSuffix(p, ".json") {
			raw, err := os.ReadFile(p)
			must(t, err)
			for i := len(raw) / 2; i < len(raw); i++ {
				raw[i] ^= 0x55
			}
			must(t, os.WriteFile(p, raw, 0o600))
		}
		return err
	}))
	p, err := m.zone(ctx, cloud, 0)
	must(t, err)
	for _, id := range []string{"lost", "bad-copy"} {
		var key string
		must(t, db.QueryRow(`SELECT object_key FROM blob_copies WHERE storage_id = $1`, id).Scan(&key))
		must(t, p.store.Put(ctx, key, strings.NewReader(strings.Repeat("damaged", 50_000))))
	}
	// A target that is down says nothing about the files
	g.set(true)
	must(t, m.StartCheck(ctx, DefaultID, "admin"))
	must(t, m.RunChecks(ctx))
	all, err := m.checks(ctx)
	must(t, err)
	if s := all[DefaultID]; s.State != "open" || s.Lost != 0 || s.LastError == "" {
		t.Errorf("check while the copies cannot be read: %+v", s)
	}
	wantRefused(t, m.StartCheck(ctx, cloud, "admin"), "cannot be used")
	g.set(false)
	again(t, db, m)
	_, err = db.Exec(`UPDATE zone_checks SET next_attempt_at = now()`)
	must(t, err)
	must(t, m.RunChecks(ctx))
	all, err = m.checks(ctx)
	must(t, err)
	if s := all[DefaultID]; s.State != "done" || s.Checked != 5 || s.Repaired != 2 || s.Lost != 1 || !s.Listed || s.Unknown != 0 ||
		len(s.Findings) != 1 || s.Findings[0].Problem != "lost" || s.Findings[0].StorageID != "lost" {
		t.Errorf("check %+v", s)
	}
	must(t, m.StartCheck(ctx, cloud, "admin"))
	must(t, m.RunChecks(ctx))
	all, err = m.checks(ctx)
	must(t, err)
	if s := all[cloud]; s.State != "done" || s.Repaired != 2 {
		t.Errorf("check of the target %+v", s)
	}
	_, err = db.Exec(`DELETE FROM blob_copies WHERE storage_id = 'lost'`)
	must(t, err)
	_, err = db.Exec(`UPDATE blob_pending SET due_at = now()`)
	must(t, err)
	must(t, m.Default.DeleteBlob(ctx, r.tenant, r.id, "lost"))
	copied(t, db, m)
	for _, id := range []string{"good", "missing", "damaged", "bad-copy"} {
		obj, err := m.defaultPlace().own.Open(ctx, r.key(id))
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		got, err := io.ReadAll(obj)
		obj.Close()
		if err != nil || !bytes.Equal(got, files[id]) {
			t.Errorf("%s was not restored: %v", id, err)
		}
	}
}

func TestIntegrationRecallZoneCopies(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m := newServer(t, db, t.TempDir(), nil)
	r := newRepo(t, db)
	c := testStore(t)
	g := gated(t, c)
	cloud := addZone(t, m, "Cloud", false, c)
	copyTo(t, m, DefaultID, cloud)
	data := random(100)
	put(t, m, r.key("a"), data)
	put(t, m, r.key("b"), data)
	copied(t, db, m)
	recalls := &replicate.Recalls{DB: db, Copies: replicate.NewCopies(db), Zones: m}
	_, err := recalls.Request(ctx, r.tenant, r.id)
	if !errors.Is(err, replicate.ErrCopiesOn) {
		t.Fatalf("recall while copying is on: %v", err)
	}
	_, err = replicate.SetRepository(ctx, db, r.tenant, r.id, replicate.PolicyNever)
	must(t, err)
	g.set(true)
	_, err = recalls.Request(ctx, r.tenant, r.id)
	must(t, err)
	must(t, recalls.RunDue(ctx))
	l, err := recalls.List(ctx, r.tenant, r.id, 1)
	must(t, err)
	if l[0].State != "open" || l[0].WaitingFor != "Cloud" {
		t.Errorf("recall from a zone that is down: %+v", l[0])
	}
	g.set(false)
	_, err = db.Exec(`UPDATE copy_recalls SET next_attempt_at = now()`)
	must(t, err)
	must(t, recalls.RunDue(ctx))
	l, err = recalls.List(ctx, r.tenant, r.id, 1)
	must(t, err)
	if l[0].State != "done" || len(l[0].Targets) != 1 || l[0].Targets[0].Name != "Cloud" || l[0].Targets[0].FilesRemoved != 2 {
		t.Errorf("recall: %+v", l[0])
	}
	if n := len(objects(t, c)); n != 0 {
		t.Errorf("%d copies left", n)
	}
	want(t, m, r.key("a"), data)
	if _, err := m.Default.Own().Stat(database.WithTenantScope(ctx, r.tenant), r.key("a")); err != nil {
		t.Error(err)
	}
}

// Writes, deletes and moves while copies are made on two servers that are
// stopped again and again.
func TestIntegrationCopiesUnderLoad(t *testing.T) {
	db := testDB(t)
	dir := t.TempDir()
	a, b := newServer(t, db, dir, nil), newServer(t, db, dir, nil)
	r := newRepo(t, db)
	c1, c2 := testStore(t), testStore(t)
	one, two := addZone(t, a, "One", false, c1), addZone(t, a, "Two", false, c2)
	copyTo(t, a, DefaultID, one, two)
	copyTo(t, a, one, DefaultID)
	const files = 10
	var current [files]atomic.Pointer[[]byte]
	ctx, stop := context.WithTimeout(context.Background(), 12*time.Second)
	defer stop()
	var wg sync.WaitGroup
	for w := range 5 {
		wg.Go(func() {
			m := []*Manager{a, b}[w%2]
			for ctx.Err() == nil {
				i := w*2 + mrand.IntN(2)
				k := r.key(fmt.Sprint("f", i))
				if mrand.IntN(4) == 0 {
					if err := m.Default.DeleteBlob(context.Background(), r.tenant, r.id, k.ArtifactID); err != nil && !errors.Is(err, errBusy) {
						t.Errorf("delete: %v", err)
					}
					current[i].Store(nil)
					if got, err := read([]*Manager{b, a}[w%2], k); !errors.Is(err, storage.ErrBlobNotFound) {
						t.Errorf("a deleted file can be read: %d bytes, %v", len(got), err)
					}
				} else {
					data := random(200 + mrand.IntN(20_000))
					if _, _, err := m.Put(context.Background(), k, bytes.NewReader(data)); err != nil {
						t.Errorf("put: %v", err)
					}
					current[i].Store(&data)
					if got, err := read([]*Manager{b, a}[w%2], k); err != nil || !bytes.Equal(got, data) {
						t.Errorf("read after write: %d bytes, want %d: %v", len(got), len(data), err)
					}
				}
				time.Sleep(time.Duration(mrand.IntN(60)) * time.Millisecond)
			}
		})
	}
	for _, m := range []*Manager{a, b} {
		wg.Go(func() {
			for ctx.Err() == nil {
				cctx, cancel := context.WithTimeout(ctx, time.Duration(10+mrand.IntN(300))*time.Millisecond)
				// Without waiting for rows in use: a bulk update that waits deadlocks with an upload
				_, _ = db.Exec(`UPDATE blob_copies SET next_attempt_at = now() WHERE ctid = ANY (ARRAY (SELECT ctid FROM blob_copies
					WHERE state = 'waiting' AND (lease_until IS NULL OR lease_until < now()) FOR UPDATE SKIP LOCKED))`)
				_ = m.RunCopies(cctx)
				_ = m.SyncCopies(cctx)
				_, _ = db.Exec(`UPDATE zone_moves SET next_attempt_at = now() WHERE state = 'open'`)
				_ = m.RunMoves(cctx)
				cancel()
				if err := m.Sweep(context.Background()); err != nil {
					t.Errorf("sweep: %v", err)
				}
			}
		})
	}
	wg.Go(func() {
		for i := 0; ctx.Err() == nil; i++ {
			time.Sleep(time.Second)
			to := one
			if i%2 == 1 {
				to = DefaultID
			}
			if _, _, err := a.MoveRepository(context.Background(), r.tenant, r.id, to, Actor{}); err != nil {
				t.Errorf("move: %v", err)
			}
		}
	})
	wg.Wait()
	_, err := db.Exec(`UPDATE zone_moves SET lease_until = NULL WHERE state = 'open'`)
	must(t, err)
	_, err = db.Exec(`UPDATE blob_pending SET due_at = now()`)
	must(t, err)
	again(t, db, a, b)
	finish(t, db, a, b)
	copied(t, db, a, b)
	there := 0
	for i := range files {
		k := r.key(fmt.Sprint("f", i))
		if data := current[i].Load(); data != nil {
			there++
			want(t, a, k, *data)
		} else if _, err := read(a, k); !errors.Is(err, storage.ErrBlobNotFound) {
			t.Errorf("a deleted file is back: %v", err)
		}
	}
	// Exactly one good copy of each file in every target, and nothing else
	var zone uuid.UUID
	must(t, db.QueryRow(`SELECT COALESCE(zone_id, $2) FROM repositories WHERE repository_id = $1`, r.id, DefaultID).Scan(&zone))
	in := map[bool][2]int{true: {there, there}, false: {there, 0}}[zone == DefaultID]
	if n := len(objects(t, c1)); n != in[0] {
		t.Errorf("%d objects in One, want %d", n, in[0])
	}
	if n := len(objects(t, c2)); n != in[1] {
		t.Errorf("%d objects in Two, want %d", n, in[1])
	}
	bg := database.WithSystemScope(context.Background())
	all, err := a.files(bg, `SELECT c.tenant_id, c.repository_id, c.storage_id FROM blob_copies c`)
	must(t, err)
	for _, f := range all {
		l, err := locate(bg, db, f)
		must(t, err)
		places, err := a.copyPlaces(bg, f, l)
		must(t, err)
		for _, at := range places {
			p, err := a.zone(bg, at.zone, at.revision)
			must(t, err)
			if err := p.check(bg, f, at.key, l); err != nil {
				t.Errorf("%s in %s: %v", f.ArtifactID, at.zone, err)
			}
		}
	}
	t.Logf("%d files, %d copies, %d generations waited", there, len(all), rows(t, db, `SELECT count(*) FROM zone_moves`))
}

// One copy is taken at a time, however PostgreSQL runs the statement. With
// outdated statistics it may run the part that chooses the copy once for each
// row; then the others would be taken too, and nobody would make them.
func TestIntegrationOneCopyAtATime(t *testing.T) {
	db := testDB(t)
	m := newServer(t, db, t.TempDir(), nil)
	zone := addZone(t, m, "Cloud", false, testStore(t))
	copyTo(t, m, DefaultID, zone)
	// To PostgreSQL there are many copies, but next to none in this zone
	_, err := db.Exec(`INSERT INTO blob_copies (tenant_id, repository_id, storage_id, zone_id, object_key, generation, state)
		SELECT gen_random_uuid(), gen_random_uuid(), 'x' || i, $1, 'k' || i, gen_random_uuid(), 'stored' FROM generate_series(1, 3000) i`, DefaultID)
	must(t, err)
	_, err = db.Exec(`ANALYZE blob_copies`)
	must(t, err)
	r := newRepo(t, db)
	for i := range 5 {
		put(t, m, r.key(fmt.Sprint("f", i)), random(100))
	}
	for i := range 5 {
		if more, err := m.copyNext(database.WithSystemScope(t.Context()), zone); err != nil || !more {
			t.Fatalf("copy %d: %v, %v", i, more, err)
		}
		if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE zone_id = $1 AND state = 'stored'`, zone); n != i+1 {
			t.Fatalf("%d copies are made, want %d", n, i+1)
		}
		if n := rows(t, db, `SELECT count(*) FROM blob_copies WHERE state = 'waiting' AND (attempts > 0 OR lease_until IS NOT NULL)`); n != 0 {
			t.Fatalf("%d copies were taken and not made", n)
		}
	}
}
