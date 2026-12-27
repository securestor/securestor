package mfa

// Runs against PostgreSQL when TEST_DATABASE_URL is set (the database name
// must contain "test"); skipped otherwise:
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_test?sslmode=disable go test ./internal/mfa/

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
)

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

func seedUser(t *testing.T, db *sql.DB) User {
	t.Helper()
	slug := "mfa-" + uuid.NewString()[:8]
	u := User{Account: slug + "@example.test"}
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&u.TenantID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, u.TenantID) })
	if err := db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2, $3) RETURNING user_id`,
		u.TenantID, slug, u.Account).Scan(&u.ID); err != nil {
		t.Fatal(err)
	}
	return u
}

// The whole life of an authenticator, through the real tables: the setup once
// failed there because a trigger wrote a column the table did not have.
func TestTwoStepLifecycle(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	u := seedUser(t, db)
	now := time.Now()
	s := &Service{DB: db, Keys: testKeys(t), Issuer: "SecureStor", Floor: PolicyOff, Now: func() time.Time { return now }}

	codeNow := func(secret string) string {
		t.Helper()
		c, err := CodeAt(secret, now)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	wantInvalid := func(what, code string) {
		t.Helper()
		if _, err := s.Verify(ctx, u, code); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("%s: got %v, want ErrInvalidCode", what, err)
		}
	}

	// Starting again before confirming replaces the first secret
	if _, _, err := s.StartEnrollment(ctx, u); err != nil {
		t.Fatalf("start setup: %v", err)
	}
	secret, _, err := s.StartEnrollment(ctx, u)
	if err != nil {
		t.Fatalf("start setup again: %v", err)
	}
	if on, err := s.Enabled(ctx, u.ID, u.TenantID); err != nil || on {
		t.Fatalf("on before it was confirmed: %v %v", on, err)
	}

	codes, err := s.ConfirmEnrollment(ctx, u, codeNow(secret))
	if err != nil {
		t.Fatalf("confirm setup: %v", err)
	}
	st, err := s.Status(ctx, u)
	if err != nil || !st.Enabled || st.RecoveryCodesLeft != RecoveryCodes || len(codes) != RecoveryCodes {
		t.Fatalf("status after setup: %+v, %d codes, %v", st, len(codes), err)
	}
	if _, _, err := s.StartEnrollment(ctx, u); !errors.Is(err, ErrAlreadyEnabled) {
		t.Fatalf("second setup: got %v, want ErrAlreadyEnabled", err)
	}

	wantInvalid("the code used for setup", codeNow(secret))
	now = now.Add(time.Minute)
	if recovery, err := s.Verify(ctx, u, codeNow(secret)); err != nil || recovery {
		t.Fatalf("sign in with a new code: %v %v", recovery, err)
	}
	wantInvalid("a code used twice", codeNow(secret))

	if recovery, err := s.Verify(ctx, u, codes[0]); err != nil || !recovery {
		t.Fatalf("sign in with a recovery code: %v %v", recovery, err)
	}
	wantInvalid("a recovery code used twice", codes[0])

	if _, err := s.RegenerateRecoveryCodes(ctx, u); err != nil {
		t.Fatalf("new recovery codes: %v", err)
	}
	wantInvalid("a replaced recovery code", codes[1])

	if err := s.Disable(ctx, u); err != nil {
		t.Fatalf("turn off: %v", err)
	}
	if st, err := s.Status(ctx, u); err != nil || st.Enabled {
		t.Fatalf("status after turning off: %+v %v", st, err)
	}
}
