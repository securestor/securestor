package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/vulndb"
)

type fakeVulnDB struct{ tenant uuid.UUID }

func (fakeVulnDB) Sources(context.Context) ([]vulndb.Source, error) {
	now := time.Now()
	return []vulndb.Source{{Ecosystem: "npm", Advisories: 12, LastSuccess: &now}, {Ecosystem: "Go", LastError: "offline"}}, nil
}

func (f fakeVulnDB) Summary(_ context.Context, tenant uuid.UUID) (vulndb.Summary, error) {
	if tenant != f.tenant {
		return vulndb.Summary{}, nil
	}
	return vulndb.Summary{Artifacts: 3, Packages: 40, Both: 21, DatabaseOnly: 2, ScannersOnly: 1}, nil
}

func (f fakeVulnDB) Comparisons(_ context.Context, tenant uuid.UUID, _ int) ([]vulndb.ArtifactComparison, error) {
	if tenant != f.tenant {
		return []vulndb.ArtifactComparison{}, nil
	}
	return []vulndb.ArtifactComparison{{Name: "app"}}, nil
}

func TestVulnerabilityDatabase(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tenant := uuid.New()
	get := func(h *SecurityToolsHandler, path string, as uuid.UUID) string {
		t.Helper()
		r := gin.New()
		r.Use(func(c *gin.Context) { c.Set("tenant_id", as) })
		h.RegisterRoutes(r.Group(""))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	off, on := &SecurityToolsHandler{}, &SecurityToolsHandler{}
	on.SetVulnerabilityDatabase(fakeVulnDB{tenant})

	if got := get(off, "/security-tools/vulnerability-database", tenant); got != `{"enabled":false}` {
		t.Errorf("off: %s", got)
	}
	if got := get(off, "/security-tools/settings", tenant); got != `{"groups":[]}` {
		t.Errorf("off: %s", got)
	}
	for _, want := range []string{"12 advisories for 1 of 2 package ecosystems. The last update failed for Go", "3 artifacts, 40 packages", `"21"`} {
		if got := get(on, "/security-tools/settings", tenant); !strings.Contains(got, want) {
			t.Errorf("settings without %q: %s", want, got)
		}
	}
	if got := get(on, "/security-tools/vulnerability-database", tenant); !strings.Contains(got, `"name":"app"`) || !strings.Contains(got, `"database_only":2`) {
		t.Errorf("on: %s", got)
	}
	if got := get(on, "/security-tools/vulnerability-database", uuid.New()); strings.Contains(got, "app") {
		t.Errorf("another tenant sees %s", got)
	}
	if got := get(on, "/security-tools/settings", uuid.New()); !strings.Contains(got, "No scans yet") {
		t.Errorf("another tenant: %s", got)
	}
}
