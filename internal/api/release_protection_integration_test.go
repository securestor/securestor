package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/products"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
)

func (f *releaseFixture) artifact(name, metadata string) uuid.UUID {
	f.t.Helper()
	return f.id(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, metadata)
		VALUES ($1, $2, $3, '1.0', 'generic', 1, 'sha256:' || $3::varchar, $4) RETURNING artifact_id`, f.tenant, f.repo, name, metadata)
}

func (f *releaseFixture) release(p uuid.UUID, in products.ReleaseInput) *products.Release {
	f.t.Helper()
	r, err := f.products.CreateRelease(f.ctx, f.tenant, p, in, "me")
	f.must(err)
	return r
}

func (f *releaseFixture) exists(artifact uuid.UUID) bool {
	f.t.Helper()
	var ok bool
	f.must(f.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM artifacts WHERE artifact_id = $1)`, artifact).Scan(&ok))
	return ok
}

// Every way to delete or replace what was released is refused, and names the release.
func TestReleasedContentStays(t *testing.T) {
	f := newReleaseFixture(t)
	gw, err := f.products.CreateProduct(f.ctx, f.tenant, products.ProductInput{Name: "Gateway"}, "me")
	f.must(err)
	released, extra := f.artifact("fw", "{}"), f.artifact("notes", "{}")
	index := f.artifact("img", `{"manifest_digest": "sha256:img", "child_digests": ["sha256:arm"]}`)
	platform := f.id(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, metadata)
		VALUES ($1, $2, 'img', 'sha256:arm', 'docker', 1, 'sha256:arm', '{"manifest_digest": "sha256:arm"}') RETURNING artifact_id`, f.tenant, f.repo)
	in := products.ReleaseInput{Version: "2.0", ArtifactIDs: []uuid.UUID{released, index}}
	r := f.release(gw.ID, in)
	until := time.Now().UTC().AddDate(10, 0, 0).Format("2006-01-02")
	if !r.Protected || r.KeepUntil == nil || r.KeepUntil.Format("2006-01-02") != until {
		t.Fatalf("release: %+v", r)
	}

	artifacts, rules := repository.NewArtifactRepository(f.db), repository.NewRetentionRuleRepository(f.db)
	stmt := func(q string, args ...any) error { _, err := f.db.ExecContext(f.ctx, q, args...); return err }
	planned := in
	planned.Status = "planned"
	old := in
	old.ReleasedAt, old.SupportUntil = "2010-01-01", "2012-01-01"
	fewer := in
	fewer.ArtifactIDs = []uuid.UUID{index}
	update := func(in products.ReleaseInput) error {
		_, err := f.products.UpdateRelease(f.ctx, f.tenant, gw.ID, r.ID, in, true)
		return err
	}
	replace := &models.Artifact{TenantID: f.tenant, RepositoryID: f.repo, Name: "fw", Version: "1.0", Type: "generic", Size: 2, Checksum: "sha256:other"}
	for name, err := range map[string]error{
		"delete":                  artifacts.Delete(released),
		"delete by a client":      artifacts.DeleteByTenant(released, f.tenant),
		"platform image":          artifacts.DeleteByTenant(platform, f.tenant),
		"delete of repository":    repository.NewRepositoryRepository(f.db).Delete(f.tenant, f.repo),
		"replace":                 artifacts.Create(replace),
		"SQL":                     stmt(`DELETE FROM artifacts WHERE artifact_id = $1`, released),
		"release":                 f.products.DeleteRelease(f.ctx, f.tenant, gw.ID, r.ID),
		"product":                 f.products.DeleteProduct(f.ctx, f.tenant, gw.ID),
		"back to planned":         update(planned),
		"release long ago":        update(old),
		"taken out of release":    update(fewer),
		"taken out of it, by SQL": stmt(`DELETE FROM product_release_artifacts WHERE release_id = $1`, r.ID),
	} {
		released := repository.ReleaseViolation(err)
		if released == nil {
			t.Errorf("%s: not refused by the release: %v", name, err)
		} else if !strings.Contains(released.Error(), "2.0") || !strings.Contains(released.Error(), until) {
			t.Errorf("%s: %v", name, released)
		}
	}
	// a rule that does not protect releases does not match it either
	cands, err := rules.Candidates(f.ctx, f.tenant, repository.RetentionRule{NamePattern: "fw", MaxAgeDays: new(int)}, time.Now().AddDate(0, 0, 2))
	f.must(err)
	if len(cands) != 1 || cands[0].Protection != "release" {
		t.Fatalf("retention: %+v", cands)
	}
	if _, err := rules.DeleteCandidate(f.ctx, f.tenant, cands[0]); !errors.Is(err, repository.ErrReleased) {
		t.Fatalf("retention: %v", err)
	}
	for _, id := range []uuid.UUID{released, index, platform} {
		if !f.exists(id) {
			t.Fatal("something was deleted")
		}
	}

	// What stays possible: the same upload again, a longer list, another status
	same := *replace
	same.ID, same.Size, same.Checksum = uuid.Nil, 1, "sha256:fw"
	f.must(artifacts.Create(&same))
	more := in
	more.Status, more.ArtifactIDs = "withdrawn", []uuid.UUID{index, extra, released}
	f.must(update(more))
	if f.must(artifacts.Delete(f.artifact("other", "{}"))); repository.ReleaseViolation(artifacts.Delete(released)) == nil {
		t.Fatal("a withdrawn release must stay available too")
	}
}

func TestWhatIsNotProtected(t *testing.T) {
	f := newReleaseFixture(t)
	p, err := f.products.CreateProduct(f.ctx, f.tenant, products.ProductInput{Name: "Badge"}, "me")
	f.must(err)
	artifacts := repository.NewArtifactRepository(f.db)
	for name, in := range map[string]products.ReleaseInput{
		"planned":       {Version: "3.0", Status: "planned"},
		"ten years ago": {Version: "0.1", ReleasedAt: "2010-01-01"},
	} {
		a := f.artifact(name, "{}")
		in.ArtifactIDs = []uuid.UUID{a}
		if r := f.release(p.ID, in); r.Protected {
			t.Errorf("%s: %+v", name, r)
		}
		f.must(artifacts.Delete(a))
	}
	// Support that lasts longer than ten years counts
	a := f.artifact("long", "{}")
	if r := f.release(p.ID, products.ReleaseInput{Version: "0.2", ReleasedAt: "2010-01-01", SupportUntil: "2090-01-01", ArtifactIDs: []uuid.UUID{a}}); !r.Protected {
		t.Errorf("long support: %+v", r)
	}
	if err := artifacts.Delete(a); !errors.Is(err, repository.ErrReleased) {
		t.Errorf("long support: %v", err)
	}
	// A release without artifacts has nothing to keep
	empty := f.release(p.ID, products.ReleaseInput{Version: "9.9"})
	f.must(f.products.DeleteRelease(f.ctx, f.tenant, p.ID, empty.ID))
	// The deletion of the whole tenant goes through
	if _, err := f.db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, f.tenant); err != nil {
		t.Fatal(err)
	}
}

func TestErasureComesBeforeReleaseProtection(t *testing.T) {
	f := newReleaseFixture(t)
	p, err := f.products.CreateProduct(f.ctx, f.tenant, products.ProductInput{Name: "Badge"}, "me")
	f.must(err)
	a, b := f.artifact("a", "{}"), f.artifact("b", "{}")
	f.release(p.ID, products.ReleaseInput{Version: "1.0", ArtifactIDs: []uuid.UUID{a, b}})
	approver := f.id(`INSERT INTO users (tenant_id, username, email) VALUES ($1, 'second', 'second@example.test') RETURNING user_id`, f.tenant)
	erasures := repository.NewErasureRepository(f.db)
	req, err := erasures.Create(f.ctx, repository.NewErasureRequest{TenantID: f.tenant, CreatedBy: f.user, RequestType: "gdpr_right_to_erasure",
		ScopeType: "artifact", ArtifactIDs: []uuid.UUID{a}, Reason: "personal data", RequestSource: "admin", Priority: "normal"})
	f.must(err)
	f.must(erasures.Approve(f.ctx, f.tenant, req, approver, "", nil))
	_, err = erasures.Execute(f.ctx, f.tenant, req, f.user, nil)
	f.must(err)
	if f.exists(a) {
		t.Error("not erased")
	}
	if err := repository.NewArtifactRepository(f.db).Delete(b); !errors.Is(err, repository.ErrReleased) {
		t.Errorf("the exception must end with the erasure: %v", err)
	}
}

func TestAdministratorLiftsReleaseProtection(t *testing.T) {
	f := newReleaseFixture(t)
	p, err := f.products.CreateProduct(f.ctx, f.tenant, products.ProductInput{Name: "Gateway"}, "me")
	f.must(err)
	a := f.artifact("fw", "{}")
	r := f.release(p.ID, products.ReleaseInput{Version: "2.0", ArtifactIDs: []uuid.UUID{a}})

	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		c.Set("tenant_id", f.tenant)
		c.Set("user_id", f.user)
		c.Set("username", "anna")
		c.Request = c.Request.WithContext(f.ctx)
	})
	audit := service.NewAuditLogService(f.db)
	handlers.NewProductHandler(f.products, nil, audit).RegisterRoutes(&engine.RouterGroup)
	call := func(method, path, body string, status int, part string) {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		engine.ServeHTTP(w, req)
		if w.Code != status || !strings.Contains(w.Body.String(), part) {
			t.Fatalf("%s %s: %d %s", method, body, w.Code, w.Body)
		}
	}
	release := "/products/" + p.ID.String() + "/releases/" + r.ID.String()
	call(http.MethodDelete, release, "", http.StatusConflict, `"code":"release_protected"`)
	call(http.MethodPut, release+"/protection", `{"lifted": true, "reason": "oops"}`, http.StatusBadRequest, "reason")
	call(http.MethodPut, release+"/protection", `{"reason": "no decision here"}`, http.StatusBadRequest, "lifted")
	call(http.MethodPut, release+"/protection", `{"lifted": false}`, http.StatusBadRequest, "not lifted")
	call(http.MethodPut, release+"/protection", `{"lifted": true, "reason": "wrong file was released"}`, http.StatusOK, `"protection_lifted_by":"anna"`)
	call(http.MethodPut, release+"/protection", `{"lifted": true, "reason": "wrong file was released"}`, http.StatusBadRequest, "not protected")
	call(http.MethodPut, release+"/protection", `{"lifted": false}`, http.StatusOK, `"protected":true`)
	artifacts := repository.NewArtifactRepository(f.db)
	if err := artifacts.Delete(a); !errors.Is(err, repository.ErrReleased) {
		t.Fatalf("restored: %v", err)
	}
	call(http.MethodPut, release+"/protection", `{"lifted": true, "reason": "wrong file was released"}`, http.StatusOK, `"protected":false`)
	f.must(artifacts.Delete(a))
	call(http.MethodDelete, release, "", http.StatusNoContent, "")

	var lifted, reasons int
	f.must(f.db.QueryRow(`SELECT count(*), count(*) FILTER (WHERE metadata::text LIKE '%wrong file was released%' AND user_id IS NOT NULL)
		FROM audit_logs WHERE tenant_id = $1 AND action = 'retention.release_protection_lifted'`, f.tenant).Scan(&lifted, &reasons))
	if lifted != 2 || reasons != 2 {
		t.Errorf("audit log: %d entries, %d with reason and person", lifted, reasons)
	}
}
