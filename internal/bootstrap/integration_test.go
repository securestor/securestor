package bootstrap_test

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	_ "github.com/lib/pq"
	"github.com/securestor/securestor/internal/bootstrap"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/service"
)

// These tests need a disposable PostgreSQL database:
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_bootstrap_test?sslmode=disable go test ./internal/bootstrap/
//
// The database name must contain "test"; the tests wipe tenant data.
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
	if err := db.Ping(); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if err := database.RunMigrations(db); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	return db
}

func reset(t *testing.T, db *sql.DB) {
	t.Helper()
	// Migrations in the next test must not collide with tenants created here.
	t.Cleanup(func() { _, _ = db.Exec(`TRUNCATE tenants CASCADE`) })
	if _, err := db.Exec(`TRUNCATE tenants CASCADE`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM system_setup`); err != nil && !strings.Contains(err.Error(), "does not exist") {
		t.Fatal(err)
	}
}

func count(t *testing.T, db *sql.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func baseConfig() bootstrap.Config {
	return bootstrap.Config{
		TenantName: "Admin Organization", TenantSlug: "admin",
		AdminUsername: "admin", AdminEmail: "admin@securestor.io",
		AdminFirstName: "Admin", AdminLastName: "User",
	}
}

func TestFirstRunGeneratesCredentialsAndSeeds(t *testing.T) {
	db := testDB(t)
	reset(t, db)
	ctx := context.Background()

	res, err := bootstrap.Run(ctx, db, baseConfig())
	if err != nil {
		t.Fatal(err)
	}
	if !res.FirstRun || !res.AdminCreated || res.AdminPassword == "" {
		t.Fatalf("unexpected result: %+v", res)
	}

	var hash string
	var force bool
	err = db.QueryRow(`SELECT password_hash, force_password_change FROM users WHERE username='admin'`).Scan(&hash, &force)
	if err != nil {
		t.Fatal(err)
	}
	if !force {
		t.Error("generated password must force a change")
	}
	if err := service.NewPasswordService().VerifyPassword(res.AdminPassword, hash); err != nil {
		t.Errorf("printed password does not match stored hash: %v", err)
	}
	if service.NewPasswordService().VerifyPassword("admin123", hash) == nil {
		t.Error("legacy default password must not work")
	}

	if n := count(t, db, `SELECT COUNT(*) FROM roles`); n != 6 {
		t.Errorf("roles = %d, want 6", n)
	}
	perms := count(t, db, `SELECT COUNT(*) FROM permissions`)
	if perms < 35 {
		t.Errorf("permissions = %d", perms)
	}
	adminPerms := count(t, db, `
		SELECT COUNT(*) FROM role_permissions rp JOIN roles r ON r.role_id = rp.role_id WHERE r.name = 'admin'`)
	if adminPerms != perms {
		t.Errorf("admin role has %d of %d permissions", adminPerms, perms)
	}
	if n := count(t, db, `
		SELECT COUNT(*) FROM user_roles ur JOIN users u ON u.user_id = ur.user_id JOIN roles r ON r.role_id = ur.role_id
		WHERE u.username = 'admin' AND r.name = 'admin'`); n != 1 {
		t.Errorf("admin user must hold the admin role, got %d", n)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM oauth2_scopes WHERE name IN ('read','write','admin','artifacts:read','repo:read')`); n != 5 {
		t.Errorf("expected legacy and current scopes, got %d of 5", n)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM system_setup WHERE state = 'BOOTSTRAPPED'`); n != 1 {
		t.Error("setup state not recorded")
	}
	if n := count(t, db, `SELECT COUNT(*) FROM users WHERE is_super_admin`); n != 0 {
		t.Error("no platform operator unless explicitly configured")
	}
}

func TestConfiguredPasswordIsUsedAndNotForced(t *testing.T) {
	db := testDB(t)
	reset(t, db)

	cfg := baseConfig()
	cfg.AdminPassword = "Corr3ct-Horse!Battery"
	res, err := bootstrap.Run(context.Background(), db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.AdminPassword != "" {
		t.Error("a configured password must not be echoed back")
	}
	var hash string
	var force bool
	_ = db.QueryRow(`SELECT password_hash, force_password_change FROM users WHERE username='admin'`).Scan(&hash, &force)
	if force {
		t.Error("operator-chosen password should not force a change")
	}
	if err := service.NewPasswordService().VerifyPassword(cfg.AdminPassword, hash); err != nil {
		t.Error("configured password not stored")
	}
}

func TestRunIsIdempotent(t *testing.T) {
	db := testDB(t)
	reset(t, db)
	ctx := context.Background()

	if _, err := bootstrap.Run(ctx, db, baseConfig()); err != nil {
		t.Fatal(err)
	}
	users, perms, scopes := count(t, db, `SELECT COUNT(*) FROM users`),
		count(t, db, `SELECT COUNT(*) FROM permissions`), count(t, db, `SELECT COUNT(*) FROM oauth2_scopes`)

	res, err := bootstrap.Run(ctx, db, baseConfig())
	if err != nil {
		t.Fatal(err)
	}
	if res.FirstRun || res.AdminCreated || res.AdminPassword != "" {
		t.Fatalf("second run must not create anything: %+v", res)
	}
	if count(t, db, `SELECT COUNT(*) FROM users`) != users ||
		count(t, db, `SELECT COUNT(*) FROM permissions`) != perms ||
		count(t, db, `SELECT COUNT(*) FROM oauth2_scopes`) != scopes {
		t.Error("second run changed data")
	}
}

func TestConcurrentReplicasCreateOneAdmin(t *testing.T) {
	db := testDB(t)
	reset(t, db)

	var wg sync.WaitGroup
	errs := make(chan error, 6)
	created := make(chan bool, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := bootstrap.Run(context.Background(), db, baseConfig())
			errs <- err
			if err == nil {
				created <- res.AdminCreated
			}
		}()
	}
	wg.Wait()
	close(errs)
	close(created)

	for err := range errs {
		if err != nil {
			t.Fatalf("replica failed: %v", err)
		}
	}
	winners := 0
	for c := range created {
		if c {
			winners++
		}
	}
	if winners != 1 {
		t.Errorf("%d replicas created the admin, want exactly 1", winners)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM tenants`); n != 1 {
		t.Errorf("tenants = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM users`); n != 1 {
		t.Errorf("users = %d, want 1", n)
	}
}

func TestExistingInstallIsAdoptedWithoutNewUsers(t *testing.T) {
	db := testDB(t)
	reset(t, db)
	if _, err := db.Exec(`INSERT INTO tenants (name, slug) VALUES ('Legacy', 'legacy')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO users (tenant_id, username, email, password_hash)
		SELECT tenant_id, 'olduser', 'old@example.com', 'x' FROM tenants WHERE slug = 'legacy'`); err != nil {
		t.Fatal(err)
	}

	res, err := bootstrap.Run(context.Background(), db, baseConfig())
	if err != nil {
		t.Fatal(err)
	}
	if res.FirstRun || res.AdminCreated {
		t.Fatalf("an existing installation must not receive new credentials: %+v", res)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM users`); n != 1 {
		t.Errorf("users = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM roles`); n != 6 {
		t.Errorf("existing tenant should still receive reference data, roles = %d", n)
	}
}

func TestPlatformOperatorIsCreatedOnce(t *testing.T) {
	db := testDB(t)
	reset(t, db)
	ctx := context.Background()

	cfg := baseConfig()
	cfg.SuperAdminUsername, cfg.SuperAdminEmail = "platform-ops", "ops@example.com"

	res, err := bootstrap.Run(ctx, db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !res.SuperAdminCreated || res.SuperAdminPassword == "" {
		t.Fatalf("operator not created: %+v", res)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM users WHERE is_super_admin AND username = 'platform-ops'`); n != 1 {
		t.Fatal("operator flag not set")
	}
	if n := count(t, db, `SELECT COUNT(*) FROM users WHERE is_super_admin AND username = 'admin'`); n != 0 {
		t.Fatal("tenant admin must not be a platform operator")
	}

	cfg.SuperAdminUsername, cfg.SuperAdminEmail = "second-ops", "second@example.com"
	res, err = bootstrap.Run(ctx, db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.SuperAdminCreated {
		t.Error("env must not add a second operator once one exists")
	}
}

func TestAdminCommandsAreAudited(t *testing.T) {
	db := testDB(t)
	reset(t, db)
	ctx := context.Background()

	if _, err := bootstrap.Run(ctx, db, baseConfig()); err != nil {
		t.Fatal(err)
	}

	if err := bootstrap.SetSuperAdmin(ctx, db, "admin", "admin", true); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM users WHERE username='admin' AND is_super_admin`); n != 1 {
		t.Error("grant had no effect")
	}
	if err := bootstrap.SetSuperAdmin(ctx, db, "admin", "admin", false); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM users WHERE username='admin' AND is_super_admin`); n != 0 {
		t.Error("revoke had no effect")
	}

	pw, err := bootstrap.ResetPassword(ctx, db, "admin", "admin", "")
	if err != nil || pw == "" {
		t.Fatalf("reset: %q %v", pw, err)
	}
	var hash string
	var force bool
	_ = db.QueryRow(`SELECT password_hash, force_password_change FROM users WHERE username='admin'`).Scan(&hash, &force)
	if !force || service.NewPasswordService().VerifyPassword(pw, hash) != nil {
		t.Error("reset did not store the generated password with a forced change")
	}
	if _, err := bootstrap.ResetPassword(ctx, db, "admin", "admin", "admin123"); err == nil {
		t.Error("well-known password must be rejected")
	}
	if _, err := bootstrap.ResetPassword(ctx, db, "admin", "ghost", ""); err == nil {
		t.Error("unknown user must fail")
	}

	if n := count(t, db, `SELECT COUNT(*) FROM super_admin_actions WHERE action_type LIKE 'cli.%'`); n != 3 {
		t.Errorf("audit entries = %d, want 3", n)
	}

	st, err := bootstrap.GetStatus(ctx, db)
	if err != nil || st.State != bootstrap.StateBootstrapped || st.Tenants != 1 {
		t.Errorf("status: %+v %v", st, err)
	}
}

func TestMigrationSeededTenantDoesNotBlockFirstRun(t *testing.T) {
	db := testDB(t)
	reset(t, db)
	if _, err := db.Exec(`INSERT INTO tenants (name, slug) VALUES ('Default Tenant', 'default')`); err != nil {
		t.Fatal(err)
	}

	cfg := baseConfig()
	cfg.TenantSlug = "admin"
	res, err := bootstrap.Run(context.Background(), db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !res.FirstRun || !res.AdminCreated {
		t.Fatalf("a placeholder tenant without users must still get an admin: %+v", res)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM tenants WHERE slug = 'admin'`); n != 1 {
		t.Errorf("admin tenant count = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM roles r JOIN tenants t USING (tenant_id) WHERE t.slug = 'admin'`); n != 6 {
		t.Errorf("admin tenant roles = %d, want 6", n)
	}
}

func TestProvisionTenantSeedsRolesAndCreatesAdmin(t *testing.T) {
	db := testDB(t)
	reset(t, db)
	var tenantID string
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ('Acme', 'acme') RETURNING tenant_id`).Scan(&tenantID); err != nil {
		t.Fatal(err)
	}

	pw, err := bootstrap.ProvisionTenant(context.Background(), db, tenantID,
		bootstrap.TenantAdminSpec{Email: "boss@acme.test", FirstName: "Boss"})
	if err != nil {
		t.Fatal(err)
	}
	if pw == "" {
		t.Fatal("expected a generated temporary password")
	}
	if n := count(t, db, `SELECT COUNT(*) FROM roles WHERE tenant_id = '`+tenantID+`'`); n != 6 {
		t.Errorf("roles = %d, want 6", n)
	}
	if n := count(t, db, `SELECT COUNT(*) FROM users u JOIN user_roles ur USING (user_id) JOIN roles r ON r.role_id = ur.role_id
		WHERE u.tenant_id = '`+tenantID+`' AND u.username = 'boss@acme.test' AND r.name = 'admin'
		AND u.force_password_change AND NOT u.is_super_admin`); n != 1 {
		t.Errorf("tenant admin with admin role = %d, want 1", n)
	}

	// Without an admin email only reference data is seeded.
	var other string
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ('Beta', 'beta') RETURNING tenant_id`).Scan(&other); err != nil {
		t.Fatal(err)
	}
	if pw, err := bootstrap.ProvisionTenant(context.Background(), db, other, bootstrap.TenantAdminSpec{}); err != nil || pw != "" {
		t.Fatalf("pw=%q err=%v", pw, err)
	}
}
