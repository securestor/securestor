package ciauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/middleware"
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

const testIssuer = "https://token.actions.githubusercontent.com"
const testCommit = "3f2c9a7d51e84b06c1d2a9f8e7b6054321fedcba"

func signToken(t *testing.T, key *rsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	s, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestExchange(t *testing.T) {
	db := testDB(t)
	var tenant uuid.UUID
	slug := "ci-" + uuid.NewString()[:8]
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	if _, err := db.Exec(`INSERT INTO roles (tenant_id, name, display_name, is_system_role)
		VALUES ($1, 'developer', 'Developer', true)`, tenant); err != nil {
		t.Fatal(err)
	}
	ctx := database.WithTenantScope(context.Background(), tenant)
	store := NewStore(db)

	p, err := store.Create(ctx, tenant, uuid.Nil, PolicyInput{
		Name: "firmware", Provider: ProviderGitHub, Audience: "securestor-" + slug,
		ClaimRules: map[string]string{"repository": "epos/firmware", "ref": "refs/heads/main"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.ServiceUsername != "ci-firmware" || p.Role != "developer" || !p.Enabled {
		t.Fatalf("created: %+v", p)
	}
	if _, err := store.Create(ctx, tenant, uuid.Nil, PolicyInput{Name: "firmware", Provider: ProviderGitHub, Audience: "a",
		ClaimRules: map[string]string{"repository": "a/b"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate name: %v", err)
	}
	// A service account can never get a password.
	if _, err := db.Exec(`UPDATE users SET password_hash = 'x' WHERE user_id = $1`, p.ServiceUserID); err == nil {
		t.Fatal("a CI service account accepted a password")
	}

	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	var minted []middleware.CIIdentity
	ex := &Exchanger{
		Store: store,
		Keys: func(context.Context, string) (oidc.KeySet, error) {
			return &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, nil
		},
		Mint: func(userID, tenantID uuid.UUID, username string, ttl time.Duration, ci middleware.CIIdentity) (string, time.Time, error) {
			if userID != p.ServiceUserID || ttl != 15*time.Minute {
				t.Errorf("minted for %s, %v", userID, ttl)
			}
			minted = append(minted, ci)
			return "ss-token", time.Now().Add(ttl), nil
		},
	}
	claims := func(jti, ref string) jwt.MapClaims {
		return jwt.MapClaims{
			"iss": testIssuer, "aud": "securestor-" + slug, "sub": "repo:epos/firmware:ref:" + ref,
			"exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(), "jti": jti,
			"repository": "epos/firmware", "ref": ref, "sha": testCommit, "run_id": "99",
		}
	}

	res, err := ex.Exchange(context.Background(), tenant, signToken(t, key, claims("j1", "refs/heads/main")))
	if err != nil {
		t.Fatal(err)
	}
	if res.Token != "ss-token" || res.Policy != "firmware" || minted[0].PolicyID != p.ID || minted[0].ExchangeID != res.ExchangeID {
		t.Fatalf("result: %+v %+v", res, minted)
	}
	run, err := store.RunOf(ctx, tenant, res.ExchangeID)
	if err != nil || run.Commit != testCommit || run.RunURL != "https://github.com/epos/firmware/actions/runs/99" {
		t.Fatalf("run: %+v %v", run, err)
	}

	// The same token id once only.
	if _, err := ex.Exchange(context.Background(), tenant, signToken(t, key, claims("j1", "refs/heads/main"))); !errors.Is(err, ErrReplayed) {
		t.Fatalf("replay: %v", err)
	}
	// Another branch, another key, another tenant: refused.
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, tok := range map[string]string{
		"branch":    signToken(t, key, claims("j2", "refs/heads/feature")),
		"signature": signToken(t, other, claims("j3", "refs/heads/main")),
		"expired": signToken(t, key, func() jwt.MapClaims {
			c := claims("j4", "refs/heads/main")
			c["exp"] = time.Now().Add(-time.Minute).Unix()
			return c
		}()),
		"garbage": "not.a.jwt",
	} {
		if _, err := ex.Exchange(context.Background(), tenant, tok); !errors.Is(err, ErrRejected) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ex.Exchange(context.Background(), uuid.New(), signToken(t, key, claims("j5", "refs/heads/main"))); !errors.Is(err, ErrRejected) {
		t.Errorf("other tenant: %v", err)
	}

	// Disabling the policy stops exchanges; deleting it deactivates the account.
	off := false
	if _, err := store.Update(ctx, tenant, p.ID, PolicyInput{Provider: ProviderGitHub, Audience: p.Audience, ClaimRules: p.ClaimRules, Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if _, err := ex.Exchange(context.Background(), tenant, signToken(t, key, claims("j6", "refs/heads/main"))); !errors.Is(err, ErrRejected) {
		t.Fatalf("disabled: %v", err)
	}
	if err := store.Delete(ctx, tenant, p.ID); err != nil {
		t.Fatal(err)
	}
	var active bool
	if err := db.QueryRow(`SELECT is_active FROM users WHERE user_id = $1`, p.ServiceUserID).Scan(&active); err != nil || active {
		t.Fatalf("service account after delete: active=%v %v", active, err)
	}
}
