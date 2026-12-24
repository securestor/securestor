package tenantpolicy

// Runs against PostgreSQL when TEST_DATABASE_URL is set (the database name
// must contain "test"); skipped otherwise:
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_test?sslmode=disable go test ./internal/tenantpolicy/

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
)

var migrateOnce sync.Once

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatalf("refusing to run: database name in TEST_DATABASE_URL must contain \"test\"")
	}
	db, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var merr error
	migrateOnce.Do(func() { merr = database.RunMigrations(db) })
	if merr != nil {
		t.Fatalf("migrations: %v", merr)
	}
	return db
}

func seedTenant(t *testing.T, db *sql.DB) (tenant, user uuid.UUID) {
	t.Helper()
	slug := "policy-" + uuid.NewString()[:8]
	if err := db.QueryRow(`INSERT INTO tenants (name, slug, settings) VALUES ($1, $1, '{"air_gapped_mode": true, "security": {"mfa_required": true}}')
		RETURNING tenant_id`, slug).Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	if err := db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING user_id`,
		tenant, slug).Scan(&user); err != nil {
		t.Fatal(err)
	}
	return tenant, user
}

func TestServiceLifecycle(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	tenant, user := seedTenant(t, db)
	s := NewService(db)

	doc, err := s.Get(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Overridden) != 0 || doc.Values[KeyPasswordMinLength] != PlatformPasswordMinLength {
		t.Fatalf("a new tenant must hold the defaults: %+v", doc)
	}
	p, err := s.Policy(ctx, tenant)
	if err != nil || p.PasswordMinLength != PlatformPasswordMinLength {
		t.Fatalf("policy %+v %v", p, err)
	}

	// update
	doc, err = s.Patch(ctx, tenant, doc.Version, map[string]interface{}{
		KeyPasswordMinLength: 14.0, KeyAllowedIPRanges: []interface{}{"10.0.0.1/8"},
	}, Change{ActorID: &user, IP: "10.0.0.5", Reason: "security review"})
	if err != nil {
		t.Fatal(err)
	}
	v1 := doc.Version
	if doc.Values[KeyPasswordMinLength] != 14 || len(doc.Overridden) != 2 {
		t.Fatalf("after patch %+v", doc)
	}
	// the cache is dropped on write
	if p, _ := s.Policy(ctx, tenant); p.PasswordMinLength != 14 || !p.AllowsIP("10.9.9.9") || p.AllowsIP("192.0.2.1") {
		t.Fatalf("policy not refreshed: %+v", p)
	}
	// other keys in tenants.settings are left alone
	var airGapped bool
	if err := db.QueryRow(`SELECT (settings->>'air_gapped_mode')::boolean FROM tenants WHERE tenant_id = $1`, tenant).Scan(&airGapped); err != nil || !airGapped {
		t.Fatalf("unrelated settings lost: %v %v", airGapped, err)
	}

	// stale version
	var conflict *ConflictError
	if _, err := s.Patch(ctx, tenant, v1-1, map[string]interface{}{KeySessionMaxHours: 8.0}, Change{}); !errors.As(err, &conflict) || conflict.Current != v1 {
		t.Fatalf("expected conflict at %d, got %v", v1, err)
	}
	// invalid values and the caller's check refuse the change
	var invalid *InvalidError
	if _, err := s.Patch(ctx, tenant, v1, map[string]interface{}{KeySessionMaxHours: 99.0, "nope": 1.0}, Change{}); !errors.As(err, &invalid) || len(invalid.Messages) != 2 {
		t.Fatalf("expected two problems, got %v", err)
	}
	if _, err := s.Patch(ctx, tenant, v1, map[string]interface{}{KeyAPIKeysEnabled: false},
		Change{Check: func(Policy) error { return errors.New("refused") }}); !errors.As(err, &invalid) {
		t.Fatalf("check ignored: %v", err)
	}
	// dry run
	if d, err := s.Patch(ctx, tenant, v1, map[string]interface{}{KeySessionMaxHours: 8.0}, Change{DryRun: true}); err != nil || d.Version != v1 || d.Values[KeySessionMaxHours] != 8 {
		t.Fatalf("dry run: %+v %v", d, err)
	}

	// reset one key with null
	doc, err = s.Patch(ctx, tenant, v1, map[string]interface{}{KeyAllowedIPRanges: nil}, Change{ActorID: &user})
	if err != nil || len(doc.Overridden) != 1 {
		t.Fatalf("reset: %+v %v", doc, err)
	}

	// history, newest first, with values and the actor's name
	hist, err := s.History(ctx, tenant, 10, 0)
	if err != nil || len(hist) != 2 {
		t.Fatalf("history %+v %v", hist, err)
	}
	first := hist[1]
	if first.ActorName == "" || first.Reason != "security review" || !first.Restorable || len(first.Changes) != 2 ||
		first.Changes[0].Key != KeyPasswordMinLength {
		t.Fatalf("first entry %+v", first)
	}
	if older, _ := s.History(ctx, tenant, 10, hist[0].ID); len(older) != 1 || older[0].ID != first.ID {
		t.Fatalf("paging: %+v", older)
	}

	// restore the first change
	doc, err = s.Restore(ctx, tenant, first.ID, doc.Version, Change{ActorID: &user})
	if err != nil {
		t.Fatal(err)
	}
	if got := doc.Values[KeyAllowedIPRanges].([]string); len(got) != 1 || got[0] != "10.0.0.0/8" {
		t.Fatalf("restore: %+v", doc.Values)
	}

	// an entry from the old settings document cannot be restored
	var legacy int64
	if err := db.QueryRow(`INSERT INTO tenant_settings_changes_history (tenant_id, change_type, new_settings, diff, created_at)
		VALUES ($1, 'update', '{"security": {}}', '{"sections": ["security"]}', $2) RETURNING id`, tenant, time.Now()).Scan(&legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Restore(ctx, tenant, legacy, doc.Version, Change{}); !errors.As(err, &invalid) {
		t.Fatalf("legacy restore: %v", err)
	}
	if h, _ := s.History(ctx, tenant, 1, 0); h[0].Restorable || len(h[0].Changes) != 1 || h[0].Changes[0].Key != "legacy.security" {
		t.Fatalf("legacy entry %+v", h[0])
	}
	if _, err := s.Restore(ctx, uuid.New(), first.ID, 1, Change{}); !errors.Is(err, ErrHistoryNotFound) {
		t.Fatalf("other tenant's entry: %v", err)
	}
}
