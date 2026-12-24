package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/license"
)

func TestRedactCapabilitiesHidesInstallationUsage(t *testing.T) {
	maxUsers := 50
	in := &license.LicenseCapabilities{
		FeatureTier:       license.TierEnterprise,
		IsActive:          true,
		DaysUntilExpiry:   12,
		AvailableFeatures: map[string]bool{"sso": true},
		Limits:            license.LicenseLimits{MaxUsers: &maxUsers, MaxNodes: 3},
		Usage:             license.UsageSummary{Users: 49, Tenants: 7, StorageGB: 900},
		Warnings:          []string{"Tenant limit exceeded", "License expires in 12 days"},
	}
	out := redactCapabilities(in)
	if out.Limits.MaxUsers != nil || out.Limits.MaxNodes != 0 || out.Usage.Users != 0 || out.Usage.Tenants != 0 {
		t.Fatalf("installation usage or limits leaked: %+v %+v", out.Limits, out.Usage)
	}
	if len(out.Warnings) != 1 || out.Warnings[0] != "License expires in 12 days" {
		t.Fatalf("unexpected warnings: %v", out.Warnings)
	}
	if out.FeatureTier != license.TierEnterprise || !out.AvailableFeatures["sso"] || out.DaysUntilExpiry != 12 {
		t.Fatal("tier, features or expiry should stay visible")
	}
	if in.Usage.Users != 49 {
		t.Fatal("redaction must not modify the original")
	}
}

type fixedFeatures bool

func (f fixedFeatures) CheckFeature(code string) *license.FeatureGateResult {
	return &license.FeatureGateResult{Allowed: bool(f), FeatureCode: code}
}

func TestSAMLRequiresLicensedFeature(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &SSOHandler{}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	if !h.samlLicensed(c) {
		t.Fatal("without a license manager SAML should not be blocked")
	}
	h.SetFeatureChecker(fixedFeatures(false))
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	if h.samlLicensed(c) || w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "Team") {
		t.Fatalf("unlicensed SAML should be refused naming the Team plan: %d %s", w.Code, w.Body.String())
	}
	h.SetFeatureChecker(fixedFeatures(true))
	c, _ = gin.CreateTestContext(httptest.NewRecorder())
	if !h.samlLicensed(c) {
		t.Fatal("licensed SAML should be allowed")
	}
}
