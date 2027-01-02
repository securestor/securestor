package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/license"
)

type fakeEntitlements struct {
	tier         license.FeatureTier
	expired      bool
	notInstalled bool
	contentErr   error
	limits       license.LicenseLimits
	availableOld map[string]bool
}

func (f *fakeEntitlements) CheckFeature(code string) *license.FeatureGateResult {
	if f.expired {
		return &license.FeatureGateResult{FeatureCode: code, Reason: "License is expired"}
	}
	if f.notInstalled {
		return &license.FeatureGateResult{FeatureCode: code, Reason: license.ReasonNotInstalled, NotInstalled: true}
	}
	minimum, paid := license.MinimumTier(code)
	if !paid || license.TierIncludes(f.tier, minimum) {
		return &license.FeatureGateResult{Allowed: true, FeatureCode: code}
	}
	return &license.FeatureGateResult{FeatureCode: code, Reason: "Feature not available in current tier",
		LicenseTier: string(f.tier), RequiredTier: string(minimum)}
}

func (f *fakeEntitlements) GetCapabilities() *license.LicenseCapabilities {
	return &license.LicenseCapabilities{FeatureTier: f.tier, IsExpired: f.expired, Limits: f.limits, AvailableFeatures: f.availableOld}
}

func (f *fakeEntitlements) ContentWritesAllowed() error { return f.contentErr }

func entitlementRouter(f *fakeEntitlements, counts map[string]int64) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	count := func(_ context.Context, resource string) (int64, error) { return counts[resource], nil }
	guard := NewEntitlementGuard(f, count)
	guard.Modules = ModuleRules{ // stated by the module, not in the guard's table
		"GET /api/v1/enterprise/air-gapped/bundles":                   {Feature: license.FeatureAirGapped},
		"POST /api/v1/enterprise/air-gapped/bundles/create":           {Feature: license.FeatureAirGapped},
		"GET /api/v1/cra/reports":                                     {Feature: license.FeatureComplianceReports},
		"POST /api/v1/cra/reports":                                    {Feature: license.FeatureComplianceReports},
		"POST /api/v1/compliance/policies":                            {Feature: license.FeaturePolicyGates},
		"PUT /api/v1/compliance/policies/:id":                         {Feature: license.FeaturePolicyGates},
		"GET /api/v1/compliance/export/evidence":                      {Feature: license.FeatureComplianceReports},
		"GET /api/v1/compliance/export/cra-bundle":                    {Feature: license.FeatureComplianceReports},
		"GET /api/v1/products/:id/releases/:releaseId/technical-file": {Feature: license.FeatureComplianceReports},
	}
	r.Use(guard.Handler())
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	v1 := r.Group("/api/v1")
	for _, route := range []struct{ method, path string }{
		{"POST", "/enterprise/air-gapped/bundles/create"}, {"GET", "/enterprise/air-gapped/bundles"},
		{"GET", "/cra/reports"}, {"POST", "/cra/reports"}, {"GET", "/compliance/export/evidence"},
		{"GET", "/compliance/export/cra-bundle"},
		{"GET", "/settings/replication"}, {"PUT", "/settings/replication"}, {"POST", "/platform/storage/nodes/:node_id/convert"},
		{"GET", "/compliance/policies"}, {"POST", "/compliance/policies"}, {"PUT", "/compliance/policies/:id"},
		{"POST", "/tenants"}, {"POST", "/repositories"}, {"POST", "/artifacts/upload"}, {"POST", "/helm/:repo/api/charts"},
		{"GET", "/repositories"}, {"POST", "/users"},
		{"GET", "/products"}, {"GET", "/products/:id/releases/:releaseId/technical-file"},
	} {
		v1.Handle(route.method, route.path, ok)
	}
	return r
}

func TestEntitlementGuardFeatures(t *testing.T) {
	community := entitlementRouter(&fakeEntitlements{tier: license.TierCommunity}, nil)
	team := entitlementRouter(&fakeEntitlements{tier: license.TierProfessional}, nil)
	enterprise := entitlementRouter(&fakeEntitlements{tier: license.TierEnterprise}, nil)

	cases := []struct {
		name   string
		r      *gin.Engine
		method string
		path   string
		want   int
	}{
		{"community: air-gapped bundles refused", community, "POST", "/api/v1/enterprise/air-gapped/bundles/create", 403},
		{"community: CRA reports refused", community, "GET", "/api/v1/cra/reports", 403},
		{"community: technical file refused", community, "GET", "/api/v1/products/p/releases/r/technical-file", 403},
		{"community: products allowed", community, "GET", "/api/v1/products", 200},
		{"community: evidence export refused", community, "GET", "/api/v1/compliance/export/evidence", 403},
		{"community: evidence export refused", community, "GET", "/api/v1/compliance/export/evidence", 403},
		{"community: replication settings readable", community, "GET", "/api/v1/settings/replication", 200},
		{"community: replication settings not writable", community, "PUT", "/api/v1/settings/replication", 403},
		{"community: policies readable", community, "GET", "/api/v1/compliance/policies", 200},
		{"community: policies not writable", community, "POST", "/api/v1/compliance/policies", 403},
		{"community: free routes untouched", community, "GET", "/api/v1/repositories", 200},
		{"team: policies writable", team, "PUT", "/api/v1/compliance/policies/x", 200},
		{"team: CRA reports still Enterprise", team, "GET", "/api/v1/cra/reports", 403},
		{"team: air-gapped still Enterprise", team, "GET", "/api/v1/enterprise/air-gapped/bundles", 403},
		{"enterprise: CRA reports", enterprise, "GET", "/api/v1/cra/reports", 200},
		{"enterprise: air-gapped", enterprise, "POST", "/api/v1/enterprise/air-gapped/bundles/create", 200},
		{"enterprise: replication", enterprise, "PUT", "/api/v1/settings/replication", 200},
		{"team: no zone for a storage node", team, "POST", "/api/v1/platform/storage/nodes/x/convert", 403},
		{"enterprise: a zone for a storage node", enterprise, "POST", "/api/v1/platform/storage/nodes/x/convert", 200},
	}
	for _, c := range cases {
		if got := do(c.r, c.method, c.path); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}

	w := httptest.NewRecorder()
	community.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/compliance/policies", nil))
	var body map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body["required_plan"] != "Team" || body["feature_code"] != license.FeaturePolicyGates {
		t.Fatalf("refusal should name the plan and feature: %v", body)
	}
}

func TestEntitlementGuardExpiredKeepsLicensedFeaturesReadable(t *testing.T) {
	expired := entitlementRouter(&fakeEntitlements{tier: license.TierEnterprise, expired: true,
		availableOld: map[string]bool{license.FeatureComplianceReports: true}}, nil)
	if got := do(expired, "GET", "/api/v1/cra/reports"); got != 200 {
		t.Fatalf("expired enterprise license should still read its reports, got %d", got)
	}
	if got := do(expired, "POST", "/api/v1/cra/reports"); got != 403 {
		t.Fatalf("expired license should not create reports, got %d", got)
	}
	if got := do(expired, "GET", "/api/v1/enterprise/air-gapped/bundles"); got != 403 {
		t.Fatalf("features the license never had stay refused, got %d", got)
	}
}

func TestEntitlementGuardLimits(t *testing.T) {
	two, five := 2, 5
	f := &fakeEntitlements{tier: license.TierEnterprise, limits: license.LicenseLimits{MaxTenants: &two, MaxRepositories: &five}}
	full := entitlementRouter(f, map[string]int64{"tenants": 2, "repositories": 5})
	room := entitlementRouter(f, map[string]int64{"tenants": 1, "repositories": 4})
	unlimited := entitlementRouter(&fakeEntitlements{tier: license.TierCommunity}, map[string]int64{"tenants": 900, "repositories": 900})

	if got := do(full, "POST", "/api/v1/tenants"); got != http.StatusPaymentRequired {
		t.Errorf("tenant over limit: got %d", got)
	}
	if got := do(full, "POST", "/api/v1/repositories"); got != http.StatusPaymentRequired {
		t.Errorf("repository over limit: got %d", got)
	}
	if got := do(room, "POST", "/api/v1/tenants"); got != 200 {
		t.Errorf("tenant within limit: got %d", got)
	}
	if got := do(room, "POST", "/api/v1/repositories"); got != 200 {
		t.Errorf("repository within limit: got %d", got)
	}
	if got := do(unlimited, "POST", "/api/v1/repositories"); got != 200 {
		t.Errorf("no limit in license: got %d", got)
	}
	// Seats are billed as true-up, not blocked
	if got := do(full, "POST", "/api/v1/users"); got != 200 {
		t.Errorf("user creation should not be blocked: got %d", got)
	}

	limited := entitlementRouter(&fakeEntitlements{tier: license.TierEnterprise,
		contentErr: &license.ErrLicenseLimit{Resource: "storage_gb", Used: 100, Limit: 100}}, nil)
	for _, path := range []string{"/api/v1/artifacts/upload", "/api/v1/helm/charts-repo/api/charts"} {
		if got := do(limited, "POST", path); got != http.StatusPaymentRequired {
			t.Errorf("%s over storage limit: got %d", path, got)
		}
	}
	readOnly := entitlementRouter(&fakeEntitlements{tier: license.TierEnterprise, contentErr: license.ErrLicenseReadOnly}, nil)
	if got := do(readOnly, "POST", "/api/v1/artifacts/upload"); got != http.StatusPaymentRequired {
		t.Errorf("upload while read-only: got %d", got)
	}
	for err, status := range map[error]string{license.ErrLicenseReadOnly: "expired_read_only", license.ErrLicenseUnverified: "unverified_read_only"} {
		w := httptest.NewRecorder()
		entitlementRouter(&fakeEntitlements{tier: license.TierEnterprise, contentErr: err}, nil).
			ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/artifacts/upload", nil))
		if !strings.Contains(w.Body.String(), status) || strings.Contains(w.Body.String(), "expired") != (err == license.ErrLicenseReadOnly) {
			t.Errorf("%v: got %s", err, w.Body)
		}
	}
}
