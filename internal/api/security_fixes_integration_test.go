package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/auth"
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
	scans, total, err := repository.NewScanRepository(f.db).GetAllWithFiltersByTenant(f.tenant, models.ScanFilter{Limit: 10, ExcludeRepositories: []uuid.UUID{secret}})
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
	before, err := svc.EncryptedFiles(f.ctx)
	if err != nil || before.Encrypted > before.Total {
		t.Errorf("%+v %v", before, err)
	}
	var repoID uuid.UUID
	f.scan(&repoID, `INSERT INTO repositories (tenant_id, name, type) VALUES ($1, 'count', 'docker') RETURNING repository_id`, f.tenant)
	for i, row := range []struct {
		encrypted bool
		metadata  string
	}{
		{true, `{}`}, {false, `{}`}, // uploads
		{false, `{"registry":"native","content_encrypted":true}`}, {false, `{"registry":"native","content_encrypted":false}`},
		{false, `{"registry":"native"}`}, // pushed before it was recorded
	} {
		var id uuid.UUID
		f.scan(&id, `INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, encrypted, metadata)
			VALUES ($1, $2, 'c', $3, 'docker', 1, 'c', $4, $5) RETURNING artifact_id`, f.tenant, repoID, strconv.Itoa(i), row.encrypted, row.metadata)
	}
	after, err := svc.EncryptedFiles(f.ctx)
	if err != nil || after.Total-before.Total != 5 || after.Encrypted-before.Encrypted != 2 || after.Unknown-before.Unknown != 1 {
		t.Errorf("before %+v after %+v %v", before, after, err)
	}
	if list, err := svc.ListBackups(f.ctx); err != nil || list == nil || len(list) != 0 {
		t.Errorf("without a backup directory: %v %v", list, err)
	}
}

// Every way of reading an artifact says truthfully whether it is encrypted,
// and none hands out its wrapped key.
func TestArtifactEncryptionFields(t *testing.T) {
	f := newRemovalFixture(t)
	var repoID, id uuid.UUID
	f.scan(&repoID, `INSERT INTO repositories (tenant_id, name, type) VALUES ($1, 'enc', 'generic') RETURNING repository_id`, f.tenant)
	f.scan(&id, `INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, metadata, encrypted, encryption_version, encrypted_dek, encryption_algorithm, encryption_metadata)
		VALUES ($1, $2, 'a', '1', 'generic', 1, 'c', '{}', true, 1, 'WRAPPED', 'AES-256-GCM-STREAM', '{"nonce":"NONCE"}') RETURNING artifact_id`, f.tenant, repoID)
	repo := repository.NewArtifactRepository(f.db)
	check := func(how string, a *models.Artifact, err error, whole bool) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", how, err)
		}
		raw, _ := json.Marshal(a)
		if !a.Encrypted || a.EncryptionAlgorithm != "AES-256-GCM-STREAM" || (whole && string(a.EncryptedDEK) != "WRAPPED") {
			t.Errorf("%s: %+v", how, a)
		}
		if s := string(raw); !strings.Contains(s, `"encrypted":true`) || strings.Contains(s, "dek") || strings.Contains(s, "NONCE") {
			t.Errorf("%s as JSON: %s", how, s)
		}
	}
	a, err := repo.GetByID(id)
	check("by ID", a, err, true)
	a, err = repo.GetByIDAndTenant(id, f.tenant)
	check("by ID and tenant", a, err, true)
	if _, err := repo.GetByIDAndTenant(id, uuid.New()); err == nil {
		t.Error("another tenant can read it")
	}
	var old uuid.UUID // a row with none of these fields set can still be read
	f.scan(&old, `INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, encrypted, encryption_version, encryption_algorithm)
		VALUES ($1, $2, 'old', '1', 'generic', 1, 'c', NULL, NULL, NULL) RETURNING artifact_id`, f.tenant, repoID)
	if a, err := repo.GetByIDAndTenant(old, f.tenant); err != nil || a.Encrypted {
		t.Errorf("old row: %+v %v", a, err)
	}
	f.exec(`DELETE FROM artifacts WHERE artifact_id = $1`, old)
	list, _, err := repo.ListByTenant(f.tenant, &models.ArtifactFilter{Limit: 5})
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %d %v", len(list), err)
	}
	check("tenant list", &list[0], nil, false)
	list, _, err = repo.List(&models.ArtifactFilter{RepositoryID: &repoID})
	if err != nil || len(list) != 1 {
		t.Fatalf("plain list: %d %v", len(list), err)
	}
	check("plain list", &list[0], nil, false)
	err = repo.StreamByTenant(f.ctx, f.tenant, nil, 0, func(a *models.Artifact) error { check("export", a, nil, false); return nil })
	if err != nil {
		t.Error(err)
	}
}

// The scan list filters on the server and summarizes what each scan found.
func TestScanListFiltersAndSummaries(t *testing.T) {
	f := newRemovalFixture(t)
	now := time.Now().UTC()
	add := func(status, typ, priority, meta string, age time.Duration, vulns, malware string) uuid.UUID {
		var id uuid.UUID
		f.scan(&id, `INSERT INTO security_scans (tenant_id, status, scan_type, priority, metadata, started_at) VALUES ($1, $2, $3, $4, $5, $6) RETURNING scan_id`,
			f.tenant, status, typ, priority, meta, now.Add(-age))
		if vulns != "" {
			f.exec(`INSERT INTO scan_results (tenant_id, scan_id, risk_level, vulnerability_results, malware_results, license_results) VALUES ($1, $2, 'low', $3, $4, '{"status":"completed","non_compliant_licenses":2}')`, f.tenant, id, vulns, malware)
		}
		return id
	}
	clean := `{"status":"completed","threats_found":0}`
	found := add("completed", "full", "high", `{}`, time.Hour, `{"status":"completed","critical":1,"high":2,"medium":3,"low":4,"total_found":10}`, `{"status":"completed","threats_found":1}`)
	partial := add("completed", "quick", "normal", `{}`, 48*time.Hour, `{"status":"completed","total_found":0,"failed_engines":["grype"]}`, clean)
	noMalware := add("superseded", "full", "low", `{}`, 72*time.Hour, `{"status":"completed","total_found":0,"failed_engines":null}`, `null`)
	whole := add("completed", "npm", "normal", `{"source":"cache"}`, 96*time.Hour, `{"high":1,"total":1}`, `{}`)
	failed := add("failed", "bulk", "critical", `{}`, 240*time.Hour, "", "")

	repo := repository.NewScanRepository(f.db)
	for _, tc := range []struct {
		name   string
		filter models.ScanFilter
		want   []uuid.UUID
		total  int
	}{
		{"all", models.ScanFilter{Limit: 10}, []uuid.UUID{found, partial, noMalware, whole, failed}, 5},
		{"page", models.ScanFilter{Limit: 2, Offset: 1}, []uuid.UUID{partial, noMalware}, 5},
		{"status", models.ScanFilter{Limit: 10, Status: "superseded"}, []uuid.UUID{noMalware}, 1},
		{"type", models.ScanFilter{Limit: 10, Type: "bulk"}, []uuid.UUID{failed}, 1},
		{"cached packages", models.ScanFilter{Limit: 10, Type: "cache"}, []uuid.UUID{whole}, 1},
		{"priority", models.ScanFilter{Limit: 10, Priority: "high"}, []uuid.UUID{found}, 1},
		{"since", models.ScanFilter{Limit: 10, Since: now.Add(-80 * time.Hour)}, []uuid.UUID{found, partial, noMalware}, 3},
		{"together", models.ScanFilter{Limit: 10, Status: "completed", Priority: "normal", Since: now.Add(-80 * time.Hour)}, []uuid.UUID{partial}, 1},
	} {
		scans, total, err := repo.GetAllWithFiltersByTenant(f.tenant, tc.filter)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var got []uuid.UUID
		for _, s := range scans {
			got = append(got, s.ID)
		}
		if total != tc.total || !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v of %d, want %v of %d", tc.name, got, total, tc.want, tc.total)
		}
	}

	scans, _, _ := repo.GetAllWithFiltersByTenant(f.tenant, models.ScanFilter{Limit: 10})
	if err := repo.AddSummaries(f.tenant, scans); err != nil {
		t.Fatal(err)
	}
	want := map[uuid.UUID]*models.ScanSummary{
		found:     {RiskLevel: "low", Critical: 1, High: 2, Medium: 3, Low: 4, Total: 10, Malware: 1, LicenseViolations: 2},
		partial:   {RiskLevel: "low", LicenseViolations: 2, Incomplete: true},
		noMalware: {RiskLevel: "low", LicenseViolations: 2, Incomplete: true},
		whole:     {RiskLevel: "low", High: 1, Total: 1, LicenseViolations: 2},
	}
	for _, s := range scans {
		if !reflect.DeepEqual(s.ResultSummary, want[s.ID]) {
			t.Errorf("summary of %s %s: %+v", s.Status, s.ScanType, s.ResultSummary)
		}
		// The details have results exactly when the list shows findings
		if d, err := repo.GetByUUID(s.ID); err != nil || (d.Results != nil) != (s.ResultSummary != nil) {
			t.Errorf("details of %s %s: %+v %v", s.Status, s.ScanType, d, err)
		}
	}
}

// The dashboard counts each artifact once, by its latest completed scan, and
// calls nothing clean whose checks did not all run.
func TestScanDashboardCountsLatestFindings(t *testing.T) {
	f := newRemovalFixture(t)
	repos := map[string]uuid.UUID{}
	for _, name := range []string{"open", "secret"} {
		var id uuid.UUID
		f.scan(&id, `INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, f.tenant, name)
		repos[name] = id
	}
	artifact := func(repo, name string) uuid.UUID {
		var id uuid.UUID
		f.scan(&id, `INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum) VALUES ($1, $2, $3, '1', 'generic', 1, 'c') RETURNING artifact_id`, f.tenant, repos[repo], name)
		return id
	}
	now := time.Now().UTC()
	scan := func(artifact uuid.UUID, status string, age time.Duration, vulns, malware string) {
		var id uuid.UUID
		f.scan(&id, `INSERT INTO security_scans (tenant_id, artifact_id, status, scan_type, priority, started_at, completed_at) VALUES ($1, $2, $3, 'full', 'normal', $4, $4) RETURNING scan_id`, f.tenant, artifact, status, now.Add(-age))
		if vulns != "" {
			f.exec(`INSERT INTO scan_results (tenant_id, scan_id, overall_score, risk_level, vulnerability_results, malware_results) VALUES ($1, $2, 40, 'high', $3, $4)`, f.tenant, id, vulns, malware)
		}
	}
	none, noMalware := `{"status":"completed","total_found":0}`, `{"status":"completed","threats_found":0}`
	vulns := artifact("open", `=evil"name`)
	scan(vulns, "superseded", 9*time.Hour, `{"status":"completed","critical":50,"total_found":50}`, noMalware)
	scan(vulns, "completed", 8*time.Hour, `{"status":"completed","critical":9,"total_found":9}`, noMalware)
	scan(vulns, "completed", 7*time.Hour, `{"status":"completed","critical":1,"high":2,"total_found":3}`, noMalware)
	scan(vulns, "failed", 6*time.Hour, "", "")
	scan(artifact("open", "clean"), "completed", 5*time.Hour, none, noMalware)
	scan(artifact("open", "unchecked"), "completed", 4*time.Hour, none, `{"status":"unavailable"}`)
	scan(artifact("open", "virus"), "completed", 3*time.Hour, none, `{"status":"completed","threats_found":1}`)
	scan(artifact("open", "broken"), "failed", 2*time.Hour, "", "")
	scan(artifact("secret", "hidden"), "completed", time.Hour, `{"status":"completed","critical":5,"total_found":5}`, noMalware)

	svc := service.NewScanService(nil, nil, repository.NewScanRepository(f.db), repository.NewArtifactRepository(f.db), nil, nil, t.TempDir())
	stats, err := svc.GetSecurityDashboard(f.tenant, repos["secret"])
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]int{
		"total_artifacts_scanned": 5, "artifacts_with_vulnerabilities": 1, "artifacts_with_critical": 1, "artifacts_with_high": 1,
		"artifacts_with_malware": 1, "artifacts_incomplete": 3, "artifacts_clean": 1,
		"total_vulnerabilities": 3, "critical_vulnerabilities": 1, "high_vulnerabilities": 2,
	} {
		if stats[key] != want {
			t.Errorf("%s = %v, want %d", key, stats[key], want)
		}
	}
	if rate := stats["scan_completion_rate"].(float64); rate < 71 || rate > 72 { // 5 of 7
		t.Errorf("completion rate %v", rate)
	}
	top := stats["top_vulnerable_artifacts"].([]map[string]interface{})
	if len(top) != 2 || top[0]["artifact_name"] != "virus" || top[1]["artifact_id"] != vulns || top[1]["security_score"] != 40 {
		t.Errorf("top: %v", top)
	}
	if recent := stats["recent_scans"].([]map[string]interface{}); len(recent) != 8 || recent[1]["artifact_name"] != "virus" {
		t.Errorf("recent: %v", recent)
	}
	for _, format := range []string{"json", "csv", "pdf"} {
		report, err := svc.GenerateSecurityReport(f.tenant, format, repos["secret"])
		if err != nil || len(report) == 0 || strings.Contains(string(report), "hidden") {
			t.Errorf("%s report: %v", format, err)
		}
		if format == "csv" && (!strings.Contains(string(report), `"'=evil""name",3,1,2`) || !strings.Contains(string(report), "Artifacts with Malware,1")) {
			t.Errorf("csv: %s", report)
		}
	}
}

// Using an API key is recorded, with the caller's address when it is known.
func TestAPIKeyUseIsRecorded(t *testing.T) {
	f := newRemovalFixture(t)
	var id uuid.UUID
	f.scan(&id, `INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix) VALUES ($1, $2, 'k', $3, 'p') RETURNING key_id`, f.tenant, f.user, uuid.NewString())
	keys := service.NewAPIKeyManagementService(f.db)
	recordAPIKeyUse(auth.WithClientIP(f.ctx, "192.0.2.7"), keys, id.String())
	var used string
	f.scan(&used, `SELECT usage_count || ' ' || host(last_used_ip) || ' ' || (last_used_at IS NOT NULL) FROM api_keys WHERE key_id = $1`, id)
	if used != "1 192.0.2.7 true" {
		t.Errorf("after one use: %s", used)
	}
	recordAPIKeyUse(f.ctx, keys, id.String())
	f.scan(&used, `SELECT usage_count || ' ' || COALESCE(host(last_used_ip), 'unknown') FROM api_keys WHERE key_id = $1`, id)
	if used != "2 unknown" {
		t.Errorf("after a use without an address: %s", used)
	}
}
