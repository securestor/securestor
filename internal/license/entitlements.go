package license

// Plan names on the website map to license tiers:
//
//	Community  -> community   (free, Apache-2.0)
//	Team       -> professional
//	Enterprise -> enterprise  (ultimate includes everything in enterprise)
//
// Security and legal-obligation features stay free in every edition and are
// deliberately not listed: artifact signing and verification, encryption key
// management (rotation, backups, re-wrap), data erasure (GDPR) and the
// vulnerability download gate. Downgrading must never switch off a protection.
//
// featureMinimumTier is the authoritative list of paid features and the lowest
// tier that includes each one. It is compiled in on purpose: the
// license_features table is descriptive only, so editing the database cannot
// unlock a paid feature. A signed license can still grant a feature outside
// its tier through enabled_features (for example during a trial), or withhold
// one through disabled_features.
var featureMinimumTier = map[string]FeatureTier{
	// Team (professional)
	FeaturePolicyGates: TierProfessional, // manage block-on-CVE / license policies
	FeatureSAMLSSO:     TierProfessional, // SAML single sign-on (OIDC is free)

	// Enterprise
	FeatureHAReplication:     TierEnterprise,
	FeatureGeoReplication:    TierEnterprise, // multi-region replication settings
	FeatureAirGapped:         TierEnterprise, // signed bundles for sites without a network
	FeatureSCIM:              TierEnterprise,
	FeatureComplianceReports: TierEnterprise, // CRA / SOC 2 / EO 14028 reports and evidence

	// Not built or not sold separately yet; reserved for the top tier.
	FeatureExternalKMS:    TierUltimate, // bring-your-own KMS per tenant
	FeatureFederation:     TierUltimate,
	FeatureEvidenceExport: TierUltimate,
}

// Feature codes used by the API's entitlement checks.
const (
	FeaturePolicyGates       = "policy_gates"
	FeatureSAMLSSO           = "saml_sso"
	FeatureHAReplication     = "ha_replication"
	FeatureGeoReplication    = "geo_replication"
	FeatureAirGapped         = "air_gapped_mode"
	FeatureSCIM              = "scim_provisioning"
	FeatureComplianceReports = "compliance_reports"
	FeatureExternalKMS       = "external_kms"
	FeatureFederation        = "federation"
	FeatureEvidenceExport    = "evidence_export"
)

var tierRank = map[FeatureTier]int{
	TierCommunity:    1,
	TierProfessional: 2,
	TierEnterprise:   3,
	TierUltimate:     4,
}

// TierIncludes reports whether tier is at least minimum.
func TierIncludes(tier, minimum FeatureTier) bool {
	have, ok := tierRank[tier]
	return ok && have >= tierRank[minimum]
}

// MinimumTier returns the lowest tier that includes a compiled-in paid
// feature. ok is false for features not in the list (those are free).
func MinimumTier(featureCode string) (FeatureTier, bool) {
	tier, ok := featureMinimumTier[featureCode]
	return tier, ok
}

// PlanName is the plan name customers see on the website for a tier.
func PlanName(tier FeatureTier) string {
	switch tier {
	case TierProfessional:
		return "Team"
	case TierEnterprise, TierUltimate:
		return "Enterprise"
	case TierCommunity:
		return "Community"
	default:
		return ""
	}
}

// PaidFeatures returns the compiled-in paid feature codes.
func PaidFeatures() map[string]FeatureTier {
	out := make(map[string]FeatureTier, len(featureMinimumTier))
	for code, tier := range featureMinimumTier {
		out[code] = tier
	}
	return out
}

// FeatureEntitlement says whether one paid feature can be used now.
type FeatureEntitlement struct {
	// Available: the feature can be used right now.
	Available bool `json:"available"`
	// Licensed: the license includes the feature, even if it can no longer
	// be changed because the license has expired (data stays readable).
	Licensed bool `json:"licensed"`
	// NotInstalled: this build does not contain the feature (a Community
	// image), whatever the license says.
	NotInstalled bool   `json:"not_installed,omitempty"`
	RequiredTier string `json:"required_tier"`
	RequiredPlan string `json:"required_plan"`
	Reason       string `json:"reason,omitempty"`
}

// EntitlementSummary is what any signed-in user may know about the license:
// the plan, its state and which paid features are usable. It carries no
// customer details, limits or usage.
type EntitlementSummary struct {
	Tier     FeatureTier `json:"tier"`
	Plan     string      `json:"plan"`
	Status   string      `json:"status"` // active | grace | read_only
	ReadOnly bool        `json:"read_only"`
	// Unverified says why a license is read-only: it cannot be verified,
	// rather than having expired.
	Unverified      bool                          `json:"unverified,omitempty"`
	Community       bool                          `json:"community"`
	DaysUntilExpiry *int                          `json:"days_until_expiry,omitempty"`
	Features        map[string]FeatureEntitlement `json:"features"`
}

// Entitlements summarises the license for the UI from the same rules the API
// enforces, so a screen is shown as available exactly when its API works.
func (m *Manager) Entitlements() *EntitlementSummary {
	capabilities := m.GetCapabilities()
	current := m.GetCurrentLicense()

	summary := &EntitlementSummary{
		Tier:     capabilities.FeatureTier,
		Plan:     PlanName(capabilities.FeatureTier),
		Status:   "active",
		Features: make(map[string]FeatureEntitlement, len(featureMinimumTier)),
	}
	summary.Community = current == nil || current.IsCommunity()
	switch {
	case capabilities.IsExpired && !capabilities.IsInGracePeriod:
		summary.Status, summary.ReadOnly = "read_only", true
		summary.Unverified = capabilities.Unverified
	case capabilities.IsInGracePeriod:
		summary.Status = "grace"
	}
	if !summary.Community {
		days := capabilities.DaysUntilExpiry
		summary.DaysUntilExpiry = &days
	}

	for code, minimum := range featureMinimumTier {
		result := m.CheckFeature(code)
		summary.Features[code] = FeatureEntitlement{
			Available:    result.Allowed,
			Licensed:     result.Allowed || result.NotInstalled || capabilities.AvailableFeatures[code],
			NotInstalled: !m.installed(code),
			RequiredTier: string(minimum),
			RequiredPlan: PlanName(minimum),
			Reason:       result.Reason,
		}
	}
	return summary
}
