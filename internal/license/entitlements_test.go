package license

import (
	"testing"
	"time"
)

func managerWithTier(tier FeatureTier, enabled, disabled []string) *Manager {
	return &Manager{
		verifier:     NewVerifier(),
		capabilities: &LicenseCapabilities{},
		featureCache: map[string]*LicenseFeature{
			// A tampered catalog row claiming the feature is free must not matter
			FeatureAirGapped: {FeatureCode: FeatureAirGapped, AvailableInCommunity: true, AvailableInProfessional: true},
		},
		currentLicense: &License{
			LicenseKey: "COMMUNITY-LICENSE", Status: StatusActive, FeatureTier: tier,
			ExpiresAt: time.Now().AddDate(1, 0, 0), EnabledFeatures: enabled, DisabledFeatures: disabled,
		},
	}
}

func TestCompiledTierTableIsAuthoritative(t *testing.T) {
	cases := []struct {
		tier    FeatureTier
		feature string
		want    bool
	}{
		{TierCommunity, FeatureAirGapped, false},
		{TierCommunity, FeatureSAMLSSO, false},
		{TierCommunity, FeaturePolicyGates, false},
		{TierProfessional, FeatureSAMLSSO, true},
		{TierProfessional, FeaturePolicyGates, true},
		{TierProfessional, FeatureAirGapped, false},
		{TierProfessional, FeatureComplianceReports, false},
		{TierEnterprise, FeatureAirGapped, true},
		{TierEnterprise, FeatureSAMLSSO, true},
		{TierEnterprise, FeatureEvidenceExport, false},
		{TierUltimate, FeatureEvidenceExport, true},
	}
	for _, c := range cases {
		result := managerWithTier(c.tier, nil, nil).CheckFeature(c.feature)
		if result.Allowed != c.want {
			t.Errorf("%s / %s: allowed=%v want %v (%s)", c.tier, c.feature, result.Allowed, c.want, result.Reason)
		}
		if !c.want && result.RequiredTier == "" {
			t.Errorf("%s / %s: refusal should name the required tier", c.tier, c.feature)
		}
	}
	caps := managerWithTier(TierCommunity, nil, nil).calculateCapabilities(managerWithTier(TierCommunity, nil, nil).currentLicense)
	if caps.AvailableFeatures[FeatureAirGapped] || caps.AvailableFeatures[FeatureSAMLSSO] {
		t.Fatalf("capabilities disagree with the tier table: %v", caps.AvailableFeatures)
	}
}

func TestSignedEntitlementsOverrideTier(t *testing.T) {
	trial := managerWithTier(TierCommunity, []string{FeatureSAMLSSO}, nil)
	if !trial.CheckFeature(FeatureSAMLSSO).Allowed {
		t.Fatal("a feature granted by the signed license should be allowed")
	}
	withheld := managerWithTier(TierEnterprise, nil, []string{FeatureAirGapped})
	if withheld.CheckFeature(FeatureAirGapped).Allowed {
		t.Fatal("a feature withheld by the signed license should be refused")
	}
}

func TestOfflineUsesTierTable(t *testing.T) {
	ov := &OfflineValidator{}
	if ov.isFeatureEnabled(&License{FeatureTier: TierCommunity}, FeatureAirGapped) {
		t.Fatal("community offline license enabled an Enterprise feature")
	}
	if !ov.isFeatureEnabled(&License{FeatureTier: TierEnterprise}, FeatureAirGapped) {
		t.Fatal("enterprise offline license missing an Enterprise feature")
	}
}

func TestEntitlementSummary(t *testing.T) {
	m := managerWithTier(TierProfessional, nil, nil)
	m.currentLicense.LicenseKey = "COMMUNITY-LICENSE"
	m.capabilities = m.calculateCapabilities(m.currentLicense)
	summary := m.Entitlements()
	if summary.Plan != "Team" || summary.Status != "active" || summary.ReadOnly {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if len(summary.Features) != len(featureMinimumTier) {
		t.Fatalf("every paid feature should be listed, got %d", len(summary.Features))
	}
	saml, air := summary.Features[FeatureSAMLSSO], summary.Features[FeatureAirGapped]
	if !saml.Available || !saml.Licensed {
		t.Fatalf("Team should include SAML: %+v", saml)
	}
	if air.Available || air.Licensed || air.RequiredPlan != "Enterprise" || air.RequiredTier != "enterprise" {
		t.Fatalf("Team should not include air-gapped: %+v", air)
	}
	for _, free := range []string{"artifact_signing", "encryption_policies", "data_erasure"} {
		if _, paid := MinimumTier(free); paid {
			t.Fatalf("%s must stay free in every edition", free)
		}
	}
}

// A Community image with a paid license: the plan includes the feature, the
// build does not. Without the plan, the missing plan is the reason.
func TestFeatureThatIsNotInstalled(t *testing.T) {
	m := &Manager{
		currentLicense: &License{LicenseKey: "COMMUNITY-LICENSE", FeatureTier: TierEnterprise, Status: StatusActive, ExpiresAt: time.Now().Add(time.Hour)},
		capabilities:   &LicenseCapabilities{FeatureTier: TierEnterprise}, verifier: &Verifier{},
	}
	m.SetNotInstalled(FeatureAirGapped)
	if r := m.CheckFeature(FeatureAirGapped); r.Allowed || !r.NotInstalled || r.Reason != ReasonNotInstalled {
		t.Fatalf("not installed: %+v", r)
	}
	if e := m.Entitlements().Features[FeatureAirGapped]; e.Available || !e.Licensed || !e.NotInstalled {
		t.Fatalf("entitlement: %+v", e)
	}
	if r := m.CheckFeature(FeatureSCIM); !r.Allowed {
		t.Fatalf("other features are not affected: %+v", r)
	}
	m.currentLicense.FeatureTier = TierCommunity
	if r := m.CheckFeature(FeatureAirGapped); r.Allowed || r.NotInstalled {
		t.Fatalf("without the plan: %+v", r)
	}
}
