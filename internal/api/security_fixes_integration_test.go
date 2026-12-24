package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/findings"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
)

// Another tenant's account with someone's address as its name must not keep
// them from signing in.
func TestSignInAcrossTenants(t *testing.T) {
	victim, other := newRemovalFixture(t), newRemovalFixture(t)
	address := "v-" + uuid.NewString()[:8] + "@example.test"
	victim.exec(`UPDATE users SET email = $2, password_hash = 'right' WHERE user_id = $1`, victim.user, address)
	other.exec(`UPDATE users SET username = $2, password_hash = 'decoy' WHERE user_id = $1`, other.user, address)
	users := service.NewUserManagementService(victim.db, nil)
	signIn := func(password string) (*models.User, error) {
		return users.SignIn(victim.ctx, address, func(hash string) bool { return hash == password })
	}
	if u, err := signIn("right"); err != nil || u.ID != victim.user {
		t.Errorf("the victim: %+v %v", u, err)
	}
	if u, err := signIn("decoy"); err != nil || u.ID != other.user {
		t.Errorf("the other account: %+v %v", u, err)
	}
	if u, err := signIn("wrong"); err != service.ErrWrongPassword || u == nil {
		t.Errorf("wrong password: %+v %v", u, err)
	}
	if u, err := users.SignIn(victim.ctx, "nobody-"+address, func(string) bool { return true }); err != service.ErrWrongPassword || u != nil {
		t.Errorf("unknown name: %+v %v", u, err)
	}
}

func TestStorageSecretsStayInside(t *testing.T) {
	f := newRemovalFixture(t)
	svc := service.NewReplicationConfigService(f.db)
	req := &models.CreateReplicationNodeRequest{NodeName: "n", NodeType: "s3", Priority: 1, S3Endpoint: "s3.example.test", S3AccessKey: "AK", S3SecretKey: "TOPSECRET"}
	node, err := svc.CreateReplicationNode(f.tenant, req)
	if err != nil {
		t.Fatal(err)
	}
	secret := func() (s string) {
		f.scan(&s, `SELECT s3_secret_key FROM replication_nodes WHERE id = $1`, node.ID)
		return s
	}
	update := func(endpoint, key string) {
		t.Helper()
		if _, err := svc.UpdateReplicationNode(f.tenant, node.ID, &models.UpdateReplicationNodeRequest{Priority: 2, IsActive: true, S3Endpoint: endpoint, S3AccessKey: "AK", S3SecretKey: key}); err != nil {
			t.Fatal(err)
		}
	}
	if update("s3.example.test", ""); secret() != "TOPSECRET" {
		t.Error("an empty secret did not keep the stored one")
	}
	nodes, err := svc.GetReplicationNodes(f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	history, err := svc.GetConfigHistory(f.tenant, 10, 0)
	if err != nil || len(history) == 0 {
		t.Fatal(history, err)
	}
	out, _ := json.Marshal([]interface{}{nodes, history, node})
	if strings.Contains(string(out), "TOPSECRET") || !strings.Contains(string(out), `"has_s3_secret_key":true`) {
		t.Errorf("%s", out)
	}
	if update("elsewhere.example.test", ""); secret() != "" {
		t.Error("the secret went to another server")
	}
}

func TestSMTPPasswordIsKept(t *testing.T) {
	f := newRemovalFixture(t)
	svc := service.NewSMTPConfigurationService(f.db, strings.Repeat("k", 32), nil)
	save := func(host, password string) {
		t.Helper()
		user, provider := "mailer", "custom"
		if err := svc.CreateConfiguration(f.ctx, &service.SMTPConfiguration{TenantID: f.tenant, SMTPHost: host, SMTPPort: 587, SMTPUsername: user,
			SMTPPassword: password, SMTPEncryption: "tls", FromEmail: "a@example.test", FromName: "A", ProviderType: &provider, IsEnabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	stored := func() (s string) {
		f.scan(&s, `SELECT smtp_password_enc FROM tenant_smtp_configurations WHERE tenant_id = $1`, f.tenant)
		return s
	}
	save("mail.example.test", "pw")
	before := stored()
	if save("mail.example.test", ""); stored() != before || before == "" {
		t.Error("saving other settings lost the password")
	}
	if save("other.example.test", ""); stored() != "" {
		t.Error("the password went to another server")
	}
}

// With a platform administrator's address a tenant administrator could reset
// their password.
func TestTenantAdminCannotEditPlatformAdmin(t *testing.T) {
	f := newRemovalFixture(t)
	f.exec(`UPDATE users SET is_super_admin = true WHERE user_id = $1`, f.user)
	h := handlers.NewUserManagementHandler(service.NewUserManagementService(f.db, nil), nil, nil)
	patch := func(super bool) int {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("tenant_id", f.tenant)
			c.Set("user_id", uuid.New())
			c.Set("is_super_admin", super)
			c.Request = c.Request.WithContext(f.ctx)
		})
		h.RegisterRoutes(r.Group(""))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("PATCH", "/users/"+f.user.String(), strings.NewReader(`{"email":"new-`+f.user.String()+`@example.test"}`)))
		return w.Code
	}
	if code := patch(false); code != http.StatusForbidden {
		t.Errorf("tenant administrator: %d", code)
	}
	if code := patch(true); code != http.StatusOK {
		t.Errorf("platform administrator: %d", code)
	}
}

func TestServedContentCannotRunScripts(t *testing.T) {
	r := gin.New()
	r.Use(middleware.SafeContent())
	r.GET("/x", func(c *gin.Context) { c.Data(http.StatusOK, "application/xml", []byte("<x/>")) })
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/x", nil))
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox") || strings.Contains(csp, "allow-scripts") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error(w.Header())
	}
}

// Files of a restricted repository must not appear in tenant-wide lists.
func TestListsLeaveOutHiddenRepositories(t *testing.T) {
	f := newRemovalFixture(t)
	open, secret := f.repo(), f.repo()
	scanFor := map[uuid.UUID]uuid.UUID{}
	for _, repo := range []uuid.UUID{open, secret} {
		var artifact, scan uuid.UUID
		f.scan(&artifact, `INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum) VALUES ($1, $2, $3, '1', 'generic', 1, 'c') RETURNING artifact_id`, f.tenant, repo, "a-"+repo.String())
		f.scan(&scan, `INSERT INTO security_scans (tenant_id, artifact_id, status, scan_type, priority, initiated_by, started_at, completed_at)
			VALUES ($1, $2, 'completed', 'full', 'normal', $3, now(), now()) RETURNING scan_id`, f.tenant, artifact, f.user)
		f.exec(`INSERT INTO scan_results (scan_id, tenant_id, overall_score, risk_level, vulnerability_results) VALUES ($1, $2, 50, 'high', '{"vulnerabilities":[{"id":"CVE-2026-1","severity":"high"}]}')`, scan, f.tenant)
		var sbom uuid.UUID
		f.scan(&sbom, `INSERT INTO artifact_sboms (tenant_id, artifact_id, format, spec_version, source, sha256, size_bytes, component_count, document) VALUES ($1, $2, 'cyclonedx', '1.5', 'uploaded', repeat('a', 64), 1, 1, 'x') RETURNING sbom_id`, f.tenant, artifact)
		f.exec(`INSERT INTO artifact_sbom_components (sbom_id, tenant_id, artifact_id, name, version) VALUES ($3, $1, $2, 'openssl', '1')`, f.tenant, artifact, sbom)
		scanFor[repo] = scan
	}
	scans, total, err := repository.NewScanRepository(f.db).GetAllWithFiltersByTenant(f.tenant, "", "", "", 10, 0, secret)
	if err != nil || total != 1 || len(scans) != 1 || scans[0].ID != scanFor[open] {
		t.Errorf("scans: %d %v", total, err)
	}
	store := findings.NewStore(f.db)
	for want, hidden := range map[int][]uuid.UUID{2: nil, 1: {secret}} {
		list, err := store.Findings(f.ctx, f.tenant, hidden...)
		if err != nil || len(list) != 1 || list[0].AffectedArtifacts != want {
			t.Errorf("findings with %d hidden: %+v %v", len(hidden), list, err)
		}
		hits, err := embedded.NewService(f.db, nil).FindArtifactsByComponent(f.ctx, f.tenant, "openssl", "", 10, hidden...)
		if err != nil || len(hits) != want {
			t.Errorf("components with %d hidden: %+v %v", len(hidden), hits, err)
		}
	}
	f.exec(`INSERT INTO vulnerability_waivers (tenant_id, vulnerability_id, scope, repository_id, reason, expires_at) VALUES ($1, 'CVE-2026-1', 'repository', $2, 'a reason to waive', now() + interval '1 day')`, f.tenant, secret)
	if _, n, err := store.ListWaivers(f.ctx, f.tenant, findings.WaiverFilter{Hidden: []uuid.UUID{secret}}); err != nil || n != 0 {
		t.Errorf("waivers: %d %v", n, err)
	}
	if _, n, err := store.ListWaivers(f.ctx, f.tenant, findings.WaiverFilter{}); err != nil || n != 1 {
		t.Errorf("waivers without a restriction: %d %v", n, err)
	}
}

func TestUsersByRoleAndForColleagues(t *testing.T) {
	f := newRemovalFixture(t)
	var role uuid.UUID
	f.scan(&role, `INSERT INTO roles (tenant_id, name, display_name) VALUES ($1, 'reviewer', 'Reviewer') RETURNING role_id`, f.tenant)
	f.exec(`INSERT INTO users (tenant_id, username, email, last_login_at) VALUES ($1::uuid, 'other', 'other-' || ($1::uuid)::text || '@example.test', now())`, f.tenant)
	f.exec(`INSERT INTO user_roles (tenant_id, user_id, role_id) VALUES ($1, $2, $3)`, f.tenant, f.user, role)
	h := handlers.NewUserManagementHandler(service.NewUserManagementService(f.db, nil), nil, nil)
	get := func(query string) string {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("tenant_id", f.tenant)
			c.Set("user_id", uuid.New())
			c.Request = c.Request.WithContext(f.ctx)
		})
		h.RegisterRoutes(r.Group(""))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "/users"+query, nil))
		return w.Body.String()
	}
	if out := get("?role_id=" + role.String()); !strings.Contains(out, f.user.String()) || !strings.Contains(out, `"total_count":1`) {
		t.Errorf("by role: %s", out)
	}
	if out := get(""); !strings.Contains(out, `"total_count":2`) || strings.Contains(out, "last_login_at") || strings.Contains(out, "reviewer") {
		t.Errorf("a colleague sees: %s", out)
	}
}

func TestStorageSecretsAreEncrypted(t *testing.T) {
	f := newRemovalFixture(t)
	kms, err := encrypt.NewLocalKMSClient([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	stored := func(name string) (s string) {
		f.scan(&s, `SELECT s3_secret_key FROM replication_nodes WHERE tenant_id = $1 AND node_name = $2`, f.tenant, name)
		return s
	}
	// The fixture's node was stored in plain text by an earlier version
	replicate.SetSecretKeys(kms, "")
	t.Cleanup(func() { replicate.SetSecretKeys(nil, "") })
	for i := 0; i < 2; i++ {
		if err := replicate.SealStoredSecrets(f.ctx, f.db); err != nil {
			t.Fatal(err)
		}
	}
	if s := stored("s3"); !strings.HasPrefix(s, "kms1:") {
		t.Errorf("not encrypted: %q", s)
	}
	if _, err := service.NewReplicationConfigService(f.db).CreateReplicationNode(f.tenant, &models.CreateReplicationNodeRequest{
		NodeName: "new", NodeType: "s3", Priority: 1, S3Endpoint: "s3.example.test", S3AccessKey: "AK", S3SecretKey: "TOPSECRET"}); err != nil {
		t.Fatal(err)
	}
	if s := stored("new"); !strings.HasPrefix(s, "kms1:") || strings.Contains(s, "TOPSECRET") {
		t.Errorf("new node: %q", s)
	}
}

func TestAccountMustChangeIssuedPassword(t *testing.T) {
	f := newRemovalFixture(t)
	lookup := middleware.DBAccountLookup(f.db)
	for _, tc := range []struct {
		force bool
		hash  interface{}
		want  bool
	}{{true, "x", true}, {false, "x", false}, {true, nil, false}} {
		f.exec(`UPDATE users SET force_password_change = $2, password_hash = $3 WHERE user_id = $1`, f.user, tc.force, tc.hash)
		if a, found, err := lookup(f.ctx, f.user, f.tenant); err != nil || !found || a.MustChangePassword != tc.want {
			t.Errorf("%+v: %+v %v %v", tc, a, found, err)
		}
	}
}

func TestPeopleChangeOnlyTheirOwnName(t *testing.T) {
	f := newRemovalFixture(t)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/api/auth", func(c *gin.Context) { c.Set("user_id", f.user); c.Set("tenant_id", f.tenant) })
	handlers.NewAuthBasicHandler(service.NewUserManagementService(f.db, nil), nil, nil, nil, nil, nil).RegisterProtectedRoutes(g)
	put := func(body string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/api/auth/me", strings.NewReader(body))
		r.ServeHTTP(w, req)
		return w.Code
	}
	if code := put(`{"first_name":" Ada ","display_name":"Ada L.","email":"other@example.test","is_super_admin":true,"is_active":false}`); code != 200 {
		t.Fatalf("update: %d", code)
	}
	var first, display, email string
	var active, super bool
	f.scan(&first, `SELECT first_name FROM users WHERE user_id = $1`, f.user)
	f.scan(&display, `SELECT display_name FROM users WHERE user_id = $1`, f.user)
	f.scan(&email, `SELECT email FROM users WHERE user_id = $1`, f.user)
	f.scan(&active, `SELECT is_active FROM users WHERE user_id = $1`, f.user)
	f.scan(&super, `SELECT is_super_admin FROM users WHERE user_id = $1`, f.user)
	if first != "Ada" || display != "Ada L." || email == "other@example.test" || !active || super {
		t.Errorf("%q %q %q %v %v", first, display, email, active, super)
	}
	if code := put(`{"first_name":"` + strings.Repeat("x", 101) + `"}`); code != 400 {
		t.Errorf("long name: %d", code)
	}
}

func TestEncryptionStatusCountsFiles(t *testing.T) {
	f := newRemovalFixture(t)
	svc := service.NewEncryptedBackupService(f.db, 30)
	total, encrypted, err := svc.EncryptedFiles(f.ctx)
	if err != nil || encrypted > total {
		t.Errorf("%d %d %v", total, encrypted, err)
	}
	if list, err := svc.ListBackups(); err != nil || list == nil || len(list) != 0 {
		t.Errorf("without a backup directory: %v %v", list, err)
	}
}
