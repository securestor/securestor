package zones

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/zones/report"
)

func artifact(t *testing.T, db *sql.DB, r repo, name, storageID string, data []byte) string {
	t.Helper()
	h := sha256.Sum256(data)
	sum := hex.EncodeToString(h[:])
	_, err := db.Exec(`INSERT INTO artifacts (name, version, type, repository_id, tenant_id, size, checksum, metadata) VALUES ($1, '1.0', 'generic', $2, $3, $4, $5, jsonb_build_object('storage_id', $6::text))`,
		name, r.id, r.tenant, len(data), "sha256:"+sum, storageID)
	must(t, err)
	return sum
}

func event(t *testing.T, db *sql.DB, tenant uuid.UUID, kind, id, action, was, is string, more map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(more)
	_, err := db.Exec(`INSERT INTO audit_logs (tenant_id, event_type, resource_type, resource_id, action, old_value, new_value, success, metadata) VALUES ($1, 'storage_zones', $2, $3, $4, $5, $6, true, $7)`,
		tenant, kind, id, action, was, is, raw)
	must(t, err)
}

func where(t *testing.T, m *Manager, r repo, all bool) *report.Report {
	t.Helper()
	id := &r.id
	if all {
		id = nil
	}
	v, err := m.Where(context.Background(), r.tenant, id, true, true)
	must(t, err)
	if int64(len(v.Files)) != v.FileCount {
		t.Fatalf("%d files listed, %d counted", len(v.Files), v.FileCount)
	}
	_, err = report.Sign(auditchain.NewSigner(ed25519.NewKeyFromSeed(make([]byte, 32))), v)
	must(t, err)
	short, err := m.Where(context.Background(), r.tenant, id, false, true)
	must(t, err)
	if short.FileCount != v.FileCount || short.Files != nil {
		t.Errorf("the summary counts %d files, want %d", short.FileCount, v.FileCount)
	}
	return v
}

func zoneOf(v *report.Report, id uuid.UUID) report.Zone {
	if i := slices.IndexFunc(v.Zones, func(z report.Zone) bool { return z.ID == id }); i >= 0 {
		return v.Zones[i]
	}
	return report.Zone{}
}

func TestIntegrationWhere(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m := folderServer(t, db, t.TempDir(), t.TempDir())
	r, other := newRepo(t, db), newRepo(t, db)
	a := random(1000)
	put(t, m, r.key("a"), a)
	sum := artifact(t, db, r, "app", "a", a)
	put(t, m, other.key("o"), random(10))
	artifact(t, db, other, "secret-of-others", "o", nil)

	// Before there are zones, the artifacts say what there is
	v := where(t, m, r, true)
	if v.Complete || !slices.Equal(v.Incomplete, []string{report.NotRecorded}) || len(v.Files) != 1 || !v.Files[0].NotRecorded ||
		v.Files[0].ZoneID != DefaultID || v.Files[0].SHA256 != sum || v.Files[0].Since == nil || len(v.Zones) != 1 || v.Zones[0].Files != 1 {
		t.Fatalf("without zones: %+v", v)
	}

	nas := addFolder(t, m, true)
	cloud := addZone(t, m, "Cloud", true, testStore(t))
	must(t, m.RecordOldFiles(ctx))
	v = where(t, m, r, false)
	if !v.Complete || v.Files[0].NotRecorded || v.RepositoryName == "" || v.Files[0].Name != "app" {
		t.Fatalf("recorded: %+v", v)
	}
	// On the way to another zone
	_, _, err := m.MoveRepository(ctx, r.tenant, r.id, nas, Actor{Name: "Ada Lovelace", Platform: true, Reason: "contract 7"})
	must(t, err)
	if v = where(t, m, r, true); v.Complete || !slices.Contains(v.Incomplete, report.Moving) {
		t.Errorf("while moving: %+v", v.Incomplete)
	}
	finish(t, db, m)
	again(t, db, m)
	must(t, m.Sweep(ctx))
	copyTo(t, m, nas, cloud)
	must(t, m.SyncCopies(ctx))
	if v = where(t, m, r, true); len(v.Files[0].Copies) != 1 || !v.Files[0].Copies[0].Waiting || zoneOf(v, cloud).CopiesWaiting != 1 {
		t.Errorf("a copy that waits: %+v", v)
	}
	copied(t, db, m)
	put(t, m, r.key("layer"), random(10)) // no artifact names it
	event(t, db, r.tenant, "tenant", r.tenant.String(), "storage_zone_exception", "", `transfer bundle "May"`, map[string]any{"repositories": []string{"elsewhere"}, "reason": "audit", "by": "Ada Lovelace"})
	event(t, db, other.tenant, "storage_zone", nas.String(), "storage_zone_opened", "Drive", "Drive", map[string]any{"confined": false, "reason": "test", "username": "Ada Lovelace"})
	event(t, db, other.tenant, "storage_zone", uuid.NewString(), "storage_zone_opened", "Hidden", "Hidden", nil)

	v = where(t, m, r, true)
	z := zoneOf(v, nas)
	if !v.Complete || len(v.Zones) != 2 || z.Files != 2 || z.Place != "folder nas" || z.StatedPlace != "Room 1" || !z.Confined || zoneOf(v, cloud).Copies != 1 || !zoneOf(v, cloud).Encrypted {
		t.Errorf("zones %+v, incomplete %v", v.Zones, v.Incomplete)
	}
	f := v.Files[0]
	if f.Name != "app" || f.SHA256 != sum || f.ZoneID != nas || f.Since == nil || time.Since(*f.Since) > time.Minute || len(f.Copies) != 1 || f.Copies[0].ZoneID != cloud || f.Copies[0].Waiting {
		t.Errorf("file %+v", f)
	}
	if g := v.Files[1]; g.Name != "layer" || g.SHA256 != "" {
		t.Errorf("file %+v", g)
	}
	if len(v.Moves) != 1 || v.Moves[0].Reason != "contract 7" || len(v.Exceptions) != 1 || v.Exceptions[0].Reason != "audit" ||
		len(v.Changes) != 1 || v.Changes[0].Action != "opened" || v.Changes[0].Reason != "test" {
		t.Errorf("moves %+v\nexceptions %+v\nchanges %+v", v.Moves, v.Exceptions, v.Changes)
	}
	raw, _ := json.Marshal(v)
	for _, private := range []string{"Ada", "secret-of-others", "Hidden"} {
		if strings.Contains(string(raw), private) {
			t.Errorf("the report contains %q", private)
		}
	}
	if w := where(t, m, r, false); len(w.Exceptions) != 0 {
		t.Errorf("the report of one repository has an exception of another: %+v", w.Exceptions)
	}
	if _, err := m.Where(ctx, r.tenant, &other.id, true, false); !errors.Is(err, ErrNoRepository) {
		t.Errorf("the repository of another tenant: %v", err)
	}

	// What a check finds is in the report, until the file is written again
	_, err = m.SetTargets(ctx, nas, []uuid.UUID{}, "admin")
	must(t, err)
	again(t, db, m)
	must(t, m.SyncCopies(ctx))
	p, err := m.zone(ctx, nas, 0)
	must(t, err)
	var key string
	must(t, db.QueryRow(`SELECT object_key FROM blob_locations WHERE storage_id = 'a'`).Scan(&key))
	must(t, p.own.Delete(ctx, r.key(key)))
	checked(t, m, nas)
	v = where(t, m, r, true)
	if c := zoneOf(v, nas).Check; c == nil || c.Lost != 1 || !c.Listed || v.Files[0].Found != report.Lost {
		t.Errorf("after the check: %+v %+v", c, v.Files[0])
	}
	put(t, m, r.key("a"), random(10))
	v = where(t, m, r, true)
	if c := zoneOf(v, nas).Check; c.Lost != 0 || v.Files[0].Found != "" {
		t.Errorf("after the file was written again: %+v %+v", c, v.Files[0])
	}
}
