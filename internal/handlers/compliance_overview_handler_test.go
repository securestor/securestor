package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/posture"
)

type fakeOverview struct {
	ov      *posture.Overview
	err     error
	tenant  uuid.UUID
	refresh bool
}

func (f *fakeOverview) Overview(_ context.Context, tenantID uuid.UUID, refresh bool) (*posture.Overview, error) {
	f.tenant, f.refresh = tenantID, refresh
	return f.ov, f.err
}

func overviewRouter(src overviewSource, tenant uuid.UUID) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/api/v1", func(c *gin.Context) {
		if tenant != uuid.Nil {
			c.Set("tenant_id", tenant)
		}
	})
	NewComplianceOverviewHandler(src).RegisterRoutes(g)
	return r
}

func sampleOverview(tenant uuid.UUID) *posture.Overview {
	f := posture.Facts{Errors: map[string]error{}, PoliciesTotal: 4, PoliciesActive: 3, HoldsActive: 2,
		ErasureOpen: 5, ErasureOverdue: 1, RetentionOverdue: 7}
	cs := posture.Evaluate(f, posture.Options{})
	return &posture.Overview{TenantID: tenant, Controls: cs, Summary: posture.Summarize(cs), History: []posture.DayPoint{}}
}

func TestComplianceOverviewEndpoints(t *testing.T) {
	tenant := uuid.New()
	src := &fakeOverview{ov: sampleOverview(tenant)}
	r := overviewRouter(src, tenant)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/compliance/overview?refresh=1", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("overview: %d %s", w.Code, w.Body)
	}
	if src.tenant != tenant || !src.refresh {
		t.Errorf("tenant=%s refresh=%v", src.tenant, src.refresh)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "private, no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	var ov posture.Overview
	if err := json.Unmarshal(w.Body.Bytes(), &ov); err != nil || len(ov.Controls) == 0 {
		t.Fatalf("body: %v %s", err, w.Body)
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/compliance/stats", nil))
	var stats map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil || w.Code != http.StatusOK {
		t.Fatalf("stats: %d %s", w.Code, w.Body)
	}
	for k, want := range map[string]float64{"active_policies": 3, "total_policies": 4, "active_legal_holds": 2,
		"pending_erasure_requests": 5, "overdue_erasure_requests": 1, "retention_overdue": 7} {
		if stats[k] != want {
			t.Errorf("stats[%s] = %v, want %v", k, stats[k], want)
		}
	}
	if src.refresh {
		t.Errorf("stats without ?refresh must not refresh")
	}
}

func TestComplianceOverviewErrors(t *testing.T) {
	w := httptest.NewRecorder()
	overviewRouter(&fakeOverview{}, uuid.Nil).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/compliance/overview", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("no tenant: %d", w.Code)
	}

	tenant := uuid.New()
	w = httptest.NewRecorder()
	overviewRouter(&fakeOverview{}, tenant).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/compliance/overview?tenant_id="+uuid.NewString(), nil))
	if w.Code != http.StatusForbidden {
		t.Errorf("other tenant: %d", w.Code)
	}

	w = httptest.NewRecorder()
	overviewRouter(&fakeOverview{err: errors.New("down")}, tenant).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/compliance/overview", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("failure: %d %s", w.Code, w.Body)
	}
}
