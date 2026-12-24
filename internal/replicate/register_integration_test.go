package replicate

import (
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
)

// Needs a disposable PostgreSQL database whose name contains "test":
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_test?sslmode=disable go test ./internal/replicate/
func registerTestDB(t *testing.T) *sql.DB {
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
	if err := database.RunMigrations(db); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	return db
}

// Auto-registration used to name columns replication_nodes does not have
// ("status", "description"), so every insert failed and uploads fell back to
// the built-in local nodes. It must insert against the real schema, once.
func TestAutoRegisterNodesFromEnvIntegration(t *testing.T) {
	db := registerTestDB(t)
	slug := "repl-" + uuid.NewString()[:8]
	var tenantID string
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&tenantID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenantID) })

	dir := t.TempDir()
	t.Setenv("REPLICATION_BUCKETS", strings.Join([]string{dir + "/a", dir + "/b", dir + "/c"}, string(os.PathListSeparator)))

	rs := &ReplicationService{db: db, tenantID: tenantID, healthStatus: map[string]NodeHealth{}}
	for i := 0; i < 2; i++ { // the second run must be a no-op, not a duplicate or an error
		if err := rs.autoRegisterNodesFromEnv(); err != nil {
			t.Fatal(err)
		}
	}

	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM replication_nodes WHERE tenant_id = $1 AND is_active AND node_type = 'local'`, tenantID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("want 3 registered nodes, got %d", n)
	}

	rs.loadNodesFromDB()
	if len(rs.storageNodes) != 3 || rs.storageNodes[0].Path != dir+"/a" {
		t.Fatalf("nodes not loaded from the database: %+v", rs.storageNodes)
	}
}
