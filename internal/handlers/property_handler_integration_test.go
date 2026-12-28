package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/repoaccess"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
)

// Runs with TEST_DATABASE_URL set, against the real access checks: who sees
// secret values follows the repository's permissions, not only the role.
func TestPropertyAccess(t *testing.T) {
	db := sbomTestDB(t)
	scan := func(dst any, query string, args ...any) {
		t.Helper()
		if err := db.QueryRow(query, args...).Scan(dst); err != nil {
			t.Fatal(err)
		}
	}
	slug := "prop-" + uuid.NewString()[:8]
	var tenant, repo, artifact uuid.UUID
	scan(&tenant, `INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug)
	defer func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) }()
	users, accounts := map[string]uuid.UUID{}, map[uuid.UUID]middleware.Account{}
	for name, role := range map[string]string{"reader": "developer", "writer": "developer", "stranger": "developer", "viewer": "viewer", "admin": "admin"} {
		var id uuid.UUID
		scan(&id, `INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING user_id`, tenant, slug+name)
		users[name], accounts[id] = id, middleware.Account{Active: true, Roles: []string{role}}
	}
	scan(&repo, `INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, tenant, slug)
	scan(&artifact, `INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by)
		VALUES ($1, $2, $3, '1', 'generic', 1, 'sha256:t', $4) RETURNING artifact_id`, tenant, repo, slug, users["admin"])
	for name, level := range map[string]repoaccess.Level{"reader": repoaccess.Read, "viewer": repoaccess.Write, "writer": repoaccess.Write} {
		if _, err := db.Exec(`INSERT INTO repository_permissions (tenant_id, repository_id, subject_type, subject_id, level) VALUES ($1, $2, 'user', $3, $4)`,
			tenant, repo, users[name], level); err != nil {
			t.Fatal(err)
		}
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", users[c.GetHeader("X-User")])
		c.Set("tenant_id", tenant)
		c.Request = c.Request.WithContext(database.WithTenantScope(c.Request.Context(), tenant))
	})
	r.Use(middleware.NewAccessGuardWithLookup(func(_ context.Context, id, _ uuid.UUID) (middleware.Account, bool, error) {
		a, ok := accounts[id]
		return a, ok, nil
	}).Handler(), repoaccess.Middleware(repoaccess.NewStore(db)))
	svc := service.NewPropertyService(repository.NewPropertyRepository(db), encrypt.NewEncryptionService(encrypt.NewMockKMSClient()), "k")
	NewPropertyHandler(svc, service.NewAuditLogService(db)).RegisterRoutes(r.Group("/api/v1"))

	do := func(user, method, path, body string) (int, string) {
		req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
		req.Header.Set("X-User", user)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	list := "/artifacts/" + artifact.String() + "/properties"
	code, body := do("writer", "POST", list, `{"key":"token","value":"s3cret","is_sensitive":true}`)
	var created struct {
		Property struct {
			ID      string
			Version int
		}
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil || code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	one := "/properties/" + created.Property.ID

	reveals := func() (n int) {
		t.Helper()
		scan(&n, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'property_reveal'`, tenant)
		return n
	}
	paths := []string{list, "/properties/artifacts/" + artifact.String(), one}
	for _, tc := range []struct {
		user   string
		status int
		sees   bool
	}{{"reader", 200, false}, {"viewer", 200, false}, {"stranger", 404, false}, {"writer", 200, true}, {"admin", 200, true}} {
		for _, path := range paths {
			before := reveals()
			code, body := do(tc.user, "GET", path+"?mask_sensitive=false", "")
			if code != tc.status || strings.Contains(body, "s3cret") != tc.sees {
				t.Errorf("%s GET %s: %d %s", tc.user, path, code, body)
			}
			if got := reveals() - before; (got == 1) != tc.sees || got > 1 {
				t.Errorf("%s GET %s: %d audit records", tc.user, path, got)
			}
			if _, body := do(tc.user, "GET", path, ""); strings.Contains(body, "s3cret") {
				t.Errorf("%s GET %s: shown without asking", tc.user, path)
			}
		}
	}
	var leaked int
	scan(&leaked, `SELECT count(*) FROM audit_logs a WHERE tenant_id = $1 AND a::text LIKE '%s3cret%'`, tenant)
	if leaked != 0 {
		t.Error("the audit log holds the secret")
	}

	// Two people opened version 1: the second to save is told
	for i, want := range []int{200, 409} {
		if code, body := do("writer", "PUT", one, `{"description":"d","version":1}`); code != want {
			t.Errorf("save %d: %d %s", i, code, body)
		}
	}
	if code, _ := do("writer", "PUT", one, `{"description":"e"}`); code != 200 {
		t.Errorf("without a version: %d", code)
	}

	for user, want := range map[string]string{"stranger": `"total_properties":0`, "reader": `"total_properties":1`, "admin": `"total_properties":1`} {
		if code, body := do(user, "GET", "/properties/statistics", ""); code != 200 || !strings.Contains(body, want) {
			t.Errorf("%s statistics: %d %s", user, code, body)
		}
	}
}
