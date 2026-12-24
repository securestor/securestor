package auditchain

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
)

// These tests need a disposable PostgreSQL database:
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_audit_test?sslmode=disable go test ./internal/auditchain/
//
// The database name must contain "test". The tests tamper with audit rows
// the way a database superuser could (disabling triggers), so the connecting
// user must be able to do that.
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
	if err := database.RunMigrations(db); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	return db
}

func newTenant(t *testing.T, db *sql.DB) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := db.Exec(`INSERT INTO tenants (tenant_id, name, slug) VALUES ($1, $2, $3)`,
		id, "audit-"+id.String()[:8], "audit-"+id.String()[:8]); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, id) })
	return id
}

func appendLog(t *testing.T, db *sql.DB, tenant uuid.UUID, action string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := db.QueryRow(`INSERT INTO audit_logs (tenant_id, event_type, resource_type, resource_id, action, ip_address, metadata)
		VALUES ($1, 'artifact', 'artifact', 'a-1', $2, '10.0.0.1', '{"k": 1}') RETURNING log_id`, tenant, action).Scan(&id); err != nil {
		t.Fatalf("insert audit log: %v", err)
	}
	return id
}

// asSuperuser runs SQL the way someone with full database access could:
// with the append-only triggers switched off for the session.
func asSuperuser(t *testing.T, db *sql.DB, stmts ...string) {
	t.Helper()
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SET session_replication_role = replica`); err != nil {
		t.Skipf("cannot simulate a superuser edit (needs superuser): %v", err)
	}
	defer conn.ExecContext(ctx, `SET session_replication_role = DEFAULT`) //nolint:errcheck
	for _, s := range stmts {
		if _, err := conn.ExecContext(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

func newService(t *testing.T, db *sql.DB) *Service {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return NewService(db, NewSigner(priv))
}

func mustVerify(t *testing.T, svc *Service, tenant uuid.UUID) *Report {
	t.Helper()
	rep, err := svc.Verify(context.Background(), tenant)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return rep
}

func TestChainAndAppendOnly(t *testing.T) {
	db := testDB(t)
	svc := newService(t, db)
	tenant := newTenant(t, db)

	ids := make([]uuid.UUID, 5)
	for i := range ids {
		ids[i] = appendLog(t, db, tenant, "action")
	}
	rep := mustVerify(t, svc, tenant)
	if !rep.Intact || rep.EntriesChecked != 5 || rep.HeadSeq != 5 {
		t.Fatalf("fresh chain: %+v", rep)
	}

	if _, err := db.Exec(`UPDATE audit_logs SET action = 'x' WHERE log_id = $1`, ids[1]); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("UPDATE was not refused: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM audit_logs WHERE log_id = $1`, ids[1]); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("DELETE was not refused: %v", err)
	}
	// The application cannot set chain fields itself: the trigger overwrites them.
	if _, err := db.Exec(`INSERT INTO audit_logs (tenant_id, event_type, resource_type, resource_id, action, chain_seq, prev_hash, entry_hash)
		VALUES ($1, 'e', 'r', 'x', 'forged', 1, '\x00', '\x00')`, tenant); err != nil {
		t.Fatal(err)
	}
	if rep := mustVerify(t, svc, tenant); !rep.Intact || rep.HeadSeq != 6 {
		t.Fatalf("forged chain fields were kept: %+v", rep)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	db := testDB(t)
	svc := newService(t, db)

	cases := []struct {
		name    string
		tamper  func(tenant uuid.UUID, ids []uuid.UUID) []string
		wantSeq int64
		want    string
	}{
		{"edit", func(_ uuid.UUID, ids []uuid.UUID) []string {
			return []string{`UPDATE audit_logs SET action = 'nothing to see' WHERE log_id = '` + ids[2].String() + `'`}
		}, 3, "content changed"},
		{"edit metadata", func(_ uuid.UUID, ids []uuid.UUID) []string {
			return []string{`UPDATE audit_logs SET metadata = '{"k": 2}' WHERE log_id = '` + ids[0].String() + `'`}
		}, 1, "content changed"},
		{"delete middle", func(_ uuid.UUID, ids []uuid.UUID) []string {
			return []string{`DELETE FROM audit_logs WHERE log_id = '` + ids[2].String() + `'`}
		}, 3, "missing"},
		{"delete last", func(_ uuid.UUID, ids []uuid.UUID) []string {
			return []string{`DELETE FROM audit_logs WHERE log_id = '` + ids[4].String() + `'`}
		}, 5, "head does not match"},
		{"edit and recompute own hash", func(_ uuid.UUID, ids []uuid.UUID) []string {
			id := ids[1].String()
			return []string{
				`UPDATE audit_logs SET action = 'nothing' WHERE log_id = '` + id + `'`,
				`UPDATE audit_logs a SET entry_hash = sha256(a.prev_hash || convert_to(audit_log_payload(a), 'UTF8')) WHERE log_id = '` + id + `'`,
			}
		}, 3, "link broken"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenant := newTenant(t, db)
			ids := make([]uuid.UUID, 5)
			for i := range ids {
				ids[i] = appendLog(t, db, tenant, "action")
			}
			asSuperuser(t, db, tc.tamper(tenant, ids)...)
			rep := mustVerify(t, svc, tenant)
			if rep.Intact || rep.BrokenAtSeq != tc.wantSeq || !strings.Contains(strings.Join(rep.Problems, ";"), tc.want) {
				t.Fatalf("want broken at %d (%q), got %+v", tc.wantSeq, tc.want, rep)
			}
			if _, err := svc.Checkpoint(context.Background(), tenant); !errors.Is(err, ErrChainBroken) {
				t.Fatalf("checkpoint of a tampered chain: %v", err)
			}
		})
	}
}

// Someone who can rewrite the database rebuilds the whole chain after an
// edit. The chain verifies again; the earlier signed checkpoint does not.
func TestRebuiltChainFailsCheckpoint(t *testing.T) {
	db := testDB(t)
	svc := newService(t, db)
	tenant := newTenant(t, db)
	ids := make([]uuid.UUID, 4)
	for i := range ids {
		ids[i] = appendLog(t, db, tenant, "action")
	}
	cp, err := svc.Checkpoint(context.Background(), tenant)
	if err != nil || cp == nil || cp.Seq != 4 {
		t.Fatalf("checkpoint: %+v %v", cp, err)
	}
	if again, err := svc.Checkpoint(context.Background(), tenant); err != nil || again != nil {
		t.Fatalf("second checkpoint without new entries: %+v %v", again, err)
	}
	appendLog(t, db, tenant, "later")

	asSuperuser(t, db,
		`UPDATE audit_logs SET action = 'nothing' WHERE log_id = '`+ids[1].String()+`'`,
		`DO $$
		DECLARE r audit_logs; prev BYTEA := audit_chain_genesis('`+tenant.String()+`');
		BEGIN
			FOR r IN SELECT * FROM audit_logs WHERE tenant_id = '`+tenant.String()+`' ORDER BY chain_seq LOOP
				r.prev_hash := prev;
				r.entry_hash := sha256(prev || convert_to(audit_log_payload(r), 'UTF8'));
				UPDATE audit_logs SET prev_hash = r.prev_hash, entry_hash = r.entry_hash WHERE log_id = r.log_id;
				prev := r.entry_hash;
			END LOOP;
			UPDATE audit_chain_heads SET entry_hash = prev WHERE tenant_id = '`+tenant.String()+`';
		END $$`)

	rep := mustVerify(t, svc, tenant)
	if rep.Intact || rep.BrokenAtSeq != 4 || !strings.Contains(strings.Join(rep.Problems, ";"), "chain rewritten") {
		t.Fatalf("rebuilt chain passed: %+v", rep)
	}
	if _, err := svc.Checkpoint(context.Background(), tenant); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("checkpoint after rebuild: %v", err)
	}

	// A forged checkpoint over the rebuilt chain needs the private key.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	forger := NewService(db, NewSigner(other))
	asSuperuser(t, db, `DELETE FROM audit_chain_checkpoints WHERE tenant_id = '`+tenant.String()+`'`)
	if _, err := forger.Checkpoint(context.Background(), tenant); err != nil {
		t.Fatal(err)
	}
	rep = mustVerify(t, svc, tenant)
	if rep.Intact || !strings.Contains(strings.Join(rep.Problems, ";"), "unknown key") {
		t.Fatalf("forged checkpoint accepted: %+v", rep)
	}
	// After a key rotation the old key is trusted explicitly.
	if rep := mustVerify(t, NewService(db, svc.Signer(), forger.Signer().PublicKey()), tenant); !rep.Intact {
		t.Fatalf("trusted extra key rejected: %+v", rep)
	}
}

func TestConcurrentAppendsStayChained(t *testing.T) {
	db := testDB(t)
	svc := newService(t, db)
	tenant := newTenant(t, db)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				if _, err := db.Exec(`INSERT INTO audit_logs (tenant_id, event_type, resource_type, resource_id, action)
					VALUES ($1, 'e', 'r', 'x', 'concurrent')`, tenant); err != nil {
					t.Errorf("concurrent insert: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if rep := mustVerify(t, svc, tenant); !rep.Intact || rep.HeadSeq != 200 {
		t.Fatalf("concurrent appends: %+v", rep)
	}
	_, errs := svc.CheckpointAll(context.Background())
	for _, err := range errs {
		if strings.Contains(err.Error(), tenant.String()) {
			t.Fatalf("checkpoint all: %v", err)
		}
	}
	var seq int64
	if err := db.QueryRow(`SELECT max(seq) FROM audit_chain_checkpoints WHERE tenant_id = $1`, tenant).Scan(&seq); err != nil || seq != 200 {
		t.Fatalf("scheduled checkpoint: %d %v", seq, err)
	}
}

// Tenants are isolated chains: deleting a tenant removes only its records.
func TestTenantDeletionRemovesOnlyItsChain(t *testing.T) {
	db := testDB(t)
	svc := newService(t, db)
	keep, gone := newTenant(t, db), newTenant(t, db)
	appendLog(t, db, keep, "a")
	appendLog(t, db, gone, "b")
	appendLog(t, db, keep, "c")
	if _, err := svc.Checkpoint(context.Background(), gone); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, gone); err != nil {
		t.Fatalf("tenant delete blocked by the audit log: %v", err)
	}
	var n int
	db.QueryRow(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1`, gone).Scan(&n) //nolint:errcheck
	if n != 0 {
		t.Fatalf("%d audit rows left for deleted tenant", n)
	}
	if rep := mustVerify(t, svc, keep); !rep.Intact || rep.HeadSeq != 2 {
		t.Fatalf("other tenant's chain: %+v", rep)
	}
}

// Deleting a user keeps the audit records that name them.
func TestUserDeletionKeepsAuditRecords(t *testing.T) {
	db := testDB(t)
	svc := newService(t, db)
	tenant := newTenant(t, db)
	user := uuid.New()
	if _, err := db.Exec(`INSERT INTO users (user_id, tenant_id, username, email) VALUES ($1, $2, $3, $4)`,
		user, tenant, "u"+user.String()[:8], user.String()[:8]+"@example.test"); err != nil {
		t.Skipf("users table shape differs: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO audit_logs (tenant_id, user_id, event_type, resource_type, resource_id, action)
		VALUES ($1, $2, 'auth', 'user', 'u', 'login')`, tenant, user); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM users WHERE user_id = $1`, user); err != nil {
		t.Fatalf("user delete blocked by the audit log: %v", err)
	}
	var got uuid.UUID
	if err := db.QueryRow(`SELECT user_id FROM audit_logs WHERE tenant_id = $1`, tenant).Scan(&got); err != nil || got != user {
		t.Fatalf("audit record lost its user: %v %v", got, err)
	}
	if rep := mustVerify(t, svc, tenant); !rep.Intact {
		t.Fatalf("%+v", rep)
	}
}
