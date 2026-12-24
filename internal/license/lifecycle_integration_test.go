package license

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

// These tests replace the installation's license, so they need a database of
// their own:
//
//	TEST_DATABASE_URL=postgres://…/securestor_license_test?sslmode=disable go test ./internal/license/ -run Integration
func licenseTestDB(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	if u, err := url.Parse(raw); err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatal(`refusing to run: database name in TEST_DATABASE_URL must contain "test"`)
	}
	db, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := database.RunMigrations(db); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	for _, q := range []string{`DELETE FROM license_usage_daily`, `DELETE FROM licenses`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// signer issues license keys that the test's managers trust.
func signer(t *testing.T) func(change func(*LicensePayload)) string {
	t.Helper()
	allowEnvTrustedKeys(t)
	priv, pub := testKeyPair(t)
	t.Setenv("LICENSE_PUBLIC_KEY", pub)
	t.Setenv("LICENSE_PUBLIC_KEYS", "")
	t.Setenv("LICENSE_REVOCATION_FILE", "")
	t.Setenv("LICENSE_INSTALLATION_ID", "")
	t.Setenv("LICENSE_KEY", "")
	return func(change func(*LicensePayload)) string {
		p := enterprisePayload(time.Now().AddDate(1, 0, 0))
		p.LicenseID = uuid.NewString()
		if change != nil {
			change(&p)
		}
		key, err := (&Verifier{}).GenerateLicense(p, priv)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
}

func inUse(t *testing.T, db *sql.DB) (n int) {
	t.Helper()
	if err := db.QueryRow(`SELECT COUNT(*) FROM licenses WHERE status IN ('active', 'expired')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestLicenseLifecycleIntegration(t *testing.T) {
	db := licenseTestDB(t)
	sign := signer(t)
	m := NewManager(db)
	ctx := context.Background()

	var tenant, user uuid.UUID
	name := "lic-" + uuid.NewString()[:8]
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, name).Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	if err := db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING user_id`, tenant, name).Scan(&user); err != nil {
		t.Fatal(err)
	}
	by := Actor{UserID: &user, TenantID: &tenant, IP: "127.0.0.1"}

	if l := m.GetCurrentLicense(); !l.IsCommunity() || inUse(t, db) != 1 {
		t.Fatalf("a new installation runs the community edition, got %+v", l)
	}
	if err := m.RemoveLicense(ctx, "nothing to remove here", by); !errors.Is(err, ErrNoLicenseToRemove) {
		t.Fatalf("removing the community edition: %v", err)
	}

	one := 1
	team := sign(func(p *LicensePayload) {
		p.FeatureTier, p.EnabledFeatures, p.MaxTenants, p.MaxUsers = TierProfessional, nil, nil, &one
	})
	enterprise := sign(nil)

	p, err := m.Preview(ctx, "  "+team+"\n")
	if err != nil || len(p.FeaturesGained) == 0 || len(p.FeaturesLost) != 0 || !m.GetCurrentLicense().IsCommunity() {
		t.Fatalf("preview: %+v err=%v", p, err)
	}
	first, err := m.ActivateLicense(ctx, team, by)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.GetCurrentLicense(); got.FeatureTier != TierProfessional || got.ActivatedBy == nil || *got.ActivatedBy != user {
		t.Fatalf("after activation: %+v", got)
	}
	p, err = m.Preview(ctx, enterprise)
	if err != nil || len(p.FeaturesLost) != 0 {
		t.Fatalf("upgrade preview: %+v err=%v", p, err)
	}
	if _, err := m.ActivateLicense(ctx, enterprise, by); err != nil {
		t.Fatal(err)
	}
	if inUse(t, db) != 1 {
		t.Fatal("the replaced license is still in use")
	}
	p, err = m.Preview(ctx, team)
	if err != nil || len(p.FeaturesLost) == 0 || len(p.Warnings) == 0 {
		t.Fatalf("a downgrade must be spelled out: %+v err=%v", p, err)
	}

	// Another replica follows within one check.
	other := &Manager{db: db, verifier: NewVerifier(), meter: NewUsageMeter(db), featureCache: map[string]*LicenseFeature{},
		offlineValidator: NewOfflineValidator(t.TempDir() + "/none.json")}
	if err := other.refresh(); err != nil {
		t.Fatal(err)
	}
	watchCtx, stop := context.WithCancel(ctx)
	defer stop()
	go other.watch(watchCtx, 50*time.Millisecond)
	if back, err := m.ActivateLicense(ctx, team, by); err != nil || back.LicenseID != first.LicenseID {
		t.Fatalf("a license used before can be used again: %v", err)
	}
	for deadline := time.Now().Add(5 * time.Second); other.GetCurrentLicense().LicenseID != first.LicenseID; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the other replica did not load the new license")
		}
	}

	for name, key := range map[string]string{
		"garbage": "abc", "empty": " ",
		"expired":  sign(func(p *LicensePayload) { p.ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339) }),
		"tampered": enterprise[:len(enterprise)-8] + "AAAAAAA=",
	} {
		if _, err := m.ActivateLicense(ctx, key, by); !errors.Is(err, ErrInvalidLicense) {
			t.Errorf("%s key: %v", name, err)
		}
	}
	if m.GetCurrentLicense().LicenseID != first.LicenseID {
		t.Fatal("a refused key changed the license in use")
	}

	if err := m.RemoveLicense(ctx, "short", by); !errors.Is(err, ErrRemovalReason) {
		t.Fatalf("short reason: %v", err)
	}
	if err := m.RemoveLicense(ctx, "moving to another server", by); err != nil || !m.GetCurrentLicense().IsCommunity() || inUse(t, db) != 1 {
		t.Fatalf("remove: %v", err)
	}
	var events int
	if err := db.QueryRow(`SELECT COUNT(*) FROM license_audit_log WHERE user_id = $1`, user).Scan(&events); err != nil || events != 4 {
		t.Fatalf("audit events of the actor: %d err=%v", events, err)
	}
	// The records must not stop the person or the tenant from being deleted.
	if _, err := db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant); err != nil {
		t.Fatalf("delete a tenant whose user changed the license: %v", err)
	}
}

func TestBootstrapLicenseKeyIntegration(t *testing.T) {
	db := licenseTestDB(t)
	sign := signer(t)
	if !NewManager(db).GetCurrentLicense().IsCommunity() {
		t.Fatal("want the community edition first")
	}
	key := sign(nil)
	t.Setenv("LICENSE_KEY", key)
	m := NewManager(db)
	if m.GetCurrentLicense().FeatureTier != TierEnterprise {
		t.Fatal("LICENSE_KEY added to a running installation was ignored")
	}
	if err := m.RemoveLicense(context.Background(), "removed in the web UI", Actor{}); err != nil {
		t.Fatal(err)
	}
	if !NewManager(db).GetCurrentLicense().IsCommunity() {
		t.Fatal("a removed license came back at the next start")
	}
}

func TestUnverifiableLicenseIsReadOnlyIntegration(t *testing.T) {
	db := licenseTestDB(t)
	sign := signer(t)
	m := NewManager(db)
	if _, err := m.ActivateLicense(context.Background(), sign(nil), Actor{}); err != nil {
		t.Fatal(err)
	}
	// The same installation with a build that does not trust the key.
	_, otherPub := testKeyPair(t)
	t.Setenv("LICENSE_PUBLIC_KEY", otherPub)
	m = NewManager(db)
	for _, when := range []string{"after start", "after a refresh"} {
		if m.GetCurrentLicense().Status != StatusRevoked || !errors.Is(m.WritesAllowed(), ErrLicenseUnverified) || !m.Entitlements().Unverified || m.CheckFeature(FeatureSCIM).Allowed {
			t.Fatalf("%s: an unverifiable license must be read-only: %+v", when, m.GetCurrentLicense())
		}
		if err := m.refresh(); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.RemoveLicense(context.Background(), "the signing key was retired", Actor{}); err != nil || m.WritesAllowed() != nil {
		t.Fatalf("removing it must restore writes: %v", err)
	}
}

func TestUsageHistoryIntegration(t *testing.T) {
	db := licenseTestDB(t)
	sign := signer(t)
	m := NewManager(db)
	one := 1
	l, err := m.ActivateLicense(context.Background(), sign(func(p *LicensePayload) { p.MaxUsers = &one }), Actor{})
	if err != nil {
		t.Fatal(err)
	}
	// Usage far above a limit is still recorded, and a day keeps its peak.
	if _, err := db.Exec(`UPDATE license_usage_daily SET artifacts = 123456, storage_bytes = 5000000000000 WHERE day = CURRENT_DATE`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO license_usage_daily (day, tenants, nodes, storage_bytes, artifacts, users, repositories)
		VALUES (CURRENT_DATE - 5000, 1, 1, 1, 1, 1, 1), (CURRENT_DATE - 3, 1, 1, 1, 1, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := meterContext()
	defer cancel()
	if err := m.meter.count(ctx, l.LicenseID); err != nil {
		t.Fatal(err)
	}
	days, err := m.UsageHistory(context.Background(), 760)
	if err != nil || len(days) != 2 {
		t.Fatalf("history: %+v err=%v", days, err)
	}
	if today := days[1]; today.Artifacts != 123456 || today.StorageBytes != 5000000000000 {
		t.Fatalf("today lost its peak: %+v", today)
	}

	// A fresh count is not repeated, unless the day has no record yet.
	if err := m.meter.CalculateUsage(l.LicenseID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM license_usage_daily WHERE day = CURRENT_DATE`); err != nil {
		t.Fatal(err)
	}
	if err := m.meter.CalculateUsage(l.LicenseID); err != nil {
		t.Fatal(err)
	}
	if days, err = m.UsageHistory(context.Background(), 760); err != nil || len(days) != 2 {
		t.Fatalf("the day was not recorded: %+v err=%v", days, err)
	}
}
