package notify

// Runs against PostgreSQL when TEST_DATABASE_URL is set (the database name
// must contain "test"); skipped otherwise:
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_test?sslmode=disable go test ./internal/notify/

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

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

func seedUser(t *testing.T, db *sql.DB, tenant uuid.UUID, name, role string) uuid.UUID {
	t.Helper()
	var user uuid.UUID
	if err := db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING user_id`,
		tenant, name).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if role != "" {
		var roleID uuid.UUID
		if err := db.QueryRow(`INSERT INTO roles (tenant_id, name) VALUES ($1, $2)
			ON CONFLICT (tenant_id, name) DO UPDATE SET name = EXCLUDED.name RETURNING role_id`, tenant, role).Scan(&roleID); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO user_roles (tenant_id, user_id, role_id) VALUES ($1, $2, $3)`, tenant, user, roleID); err != nil {
			t.Fatal(err)
		}
	}
	return user
}

// TestStoreAgainstSchema publishes to a seeded tenant and walks one user's
// inbox: audience by role, dedupe, paging, unread count, mark read, delete,
// preferences, and that another user's IDs cannot be touched.
func TestStoreAgainstSchema(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	slug := "notify-" + uuid.NewString()[:8]
	var tenant uuid.UUID
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	sec := seedUser(t, db, tenant, slug+"-sec", "security_admin")
	viewer := seedUser(t, db, tenant, slug+"-viewer", "viewer")
	dev := seedUser(t, db, tenant, slug+"-dev", "developer")

	store := NewStore(db)
	svc := NewService(store, 1)

	// Exploited vulnerabilities reach security admins, not developers or viewers.
	for i := 0; i < 3; i++ {
		ev := Event{TenantID: tenant, Category: CategoryExploited, Severity: SeverityCritical,
			Title: "CVE " + string(rune('A'+i)), DedupeKey: "kev:" + string(rune('A'+i))}
		if err := svc.Deliver(ctx, ev); err != nil {
			t.Fatal(err)
		}
		if err := svc.Deliver(ctx, ev); err != nil { // repeat: deduplicated
			t.Fatal(err)
		}
	}
	for user, want := range map[uuid.UUID]int{sec: 3, viewer: 0, dev: 0} {
		if n, err := store.UnreadCount(ctx, tenant, user); err != nil || n != want {
			t.Errorf("unread for user = %d (%v), want %d", n, err, want)
		}
	}

	// Files from remote repositories have long keys, and still one notification each.
	for _, image := range []string{"a", "a", "b"} {
		key := "docker:v2/library/python/manifests/sha256:" + strings.Repeat("0", 160) + image
		if err := svc.Deliver(ctx, Event{TenantID: tenant, Category: CategoryDownloads, Severity: SeverityMedium,
			Title: "blocked", ResourceType: "artifact", ResourceID: key, DedupeKey: "download:" + key}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := store.UnreadCount(ctx, tenant, dev); err != nil || n != 2 {
		t.Errorf("%d notifications about long paths (%v), want 2", n, err)
	}
	if _, err := db.Exec(`DELETE FROM notifications WHERE tenant_id = $1 AND title = 'blocked'`, tenant); err != nil {
		t.Fatal(err)
	}

	// Paging, newest first.
	p1, err := store.List(ctx, tenant, sec, ListQuery{Limit: 2})
	if err != nil || len(p1.Items) != 2 || p1.NextCursor == "" || p1.Items[0].Title != "CVE C" {
		t.Fatalf("page 1: %+v %v", p1, err)
	}
	p2, err := store.List(ctx, tenant, sec, ListQuery{Limit: 2, Cursor: p1.NextCursor})
	if err != nil || len(p2.Items) != 1 || p2.NextCursor != "" || p2.Items[0].Title != "CVE A" {
		t.Fatalf("page 2: %+v %v", p2, err)
	}

	// Someone else's IDs change nothing.
	if n, err := store.MarkRead(ctx, tenant, dev, []uuid.UUID{p1.Items[0].ID}); err != nil || n != 0 {
		t.Errorf("another user marked read: %d %v", n, err)
	}
	if err := store.Delete(ctx, tenant, dev, p1.Items[0].ID); err != ErrNotFound {
		t.Errorf("another user deleted: %v", err)
	}
	if n, err := store.MarkRead(ctx, tenant, sec, []uuid.UUID{p1.Items[0].ID}); err != nil || n != 1 {
		t.Errorf("mark read: %d %v", n, err)
	}
	unread, err := store.List(ctx, tenant, sec, ListQuery{UnreadOnly: true})
	if err != nil || len(unread.Items) != 2 {
		t.Errorf("unread only: %+v %v", unread, err)
	}
	if n, err := store.MarkRead(ctx, tenant, sec, nil); err != nil || n != 2 {
		t.Errorf("mark all: %d %v", n, err)
	}
	if err := store.Delete(ctx, tenant, sec, p2.Items[0].ID); err != nil {
		t.Errorf("delete: %v", err)
	}

	// Preferences: turning a category off stops it reaching the inbox.
	if _, err := store.SavePreferences(ctx, tenant, dev, Preferences{CategoryDownloads: {InApp: false, MinSeverity: SeverityInfo}}); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetPreferences(ctx, tenant, dev)
	if err != nil || got[CategoryDownloads].InApp || !got[CategorySignatures].InApp {
		t.Fatalf("preferences: %+v %v", got, err)
	}
	if err := svc.Deliver(ctx, Event{TenantID: tenant, Category: CategoryDownloads, Severity: SeverityMedium, Title: "blocked"}); err != nil {
		t.Fatal(err)
	}
	if n, _ := store.UnreadCount(ctx, tenant, dev); n != 0 {
		t.Errorf("developer who turned downloads off got %d", n)
	}
	if n, _ := store.UnreadCount(ctx, tenant, sec); n != 1 {
		t.Errorf("security admin should get the download block, unread = %d", n)
	}

	// An account event goes to its user only.
	if err := svc.Deliver(ctx, Event{TenantID: tenant, Category: CategoryAccount, Severity: SeverityHigh, Title: "Password changed", UserID: &viewer}); err != nil {
		t.Fatal(err)
	}
	if n, _ := store.UnreadCount(ctx, tenant, viewer); n != 1 {
		t.Errorf("account event: viewer unread = %d", n)
	}
	if _, err := store.List(ctx, tenant, sec, ListQuery{Category: "nope"}); err == nil {
		t.Error("unknown category accepted")
	}
}
