package license

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCalendarDaysBetween(t *testing.T) {
	tests := []struct {
		name string
		from string
		to   string
		want int
	}{
		{
			name: "century anniversary",
			from: "2026-10-21T13:08:29Z",
			to:   "2126-10-21T00:00:00Z",
			want: 36524,
		},
		{
			name: "same calendar day",
			from: "2026-10-21T13:08:29Z",
			to:   "2026-10-21T23:59:59Z",
			want: 0,
		},
		{
			name: "previous calendar day",
			from: "2026-10-21T00:00:00Z",
			to:   "2026-10-20T23:59:59Z",
			want: -1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			from, err := time.Parse(time.RFC3339, tc.from)
			if err != nil {
				t.Fatal(err)
			}
			to, err := time.Parse(time.RFC3339, tc.to)
			if err != nil {
				t.Fatal(err)
			}
			if got := calendarDaysBetween(from, to); got != tc.want {
				t.Fatalf("calendarDaysBetween() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestGetCapabilities_ExpirationUsesSignedGracePeriod(t *testing.T) {
	expiresAt := time.Now().UTC().AddDate(0, 0, -2)
	manager := &Manager{
		verifier: &Verifier{},
		currentLicense: &License{
			LicenseID:       uuid.New(),
			LicenseKey:      "COMMUNITY-LICENSE",
			ExpiresAt:       expiresAt,
			GracePeriodDays: 7,
			Status:          StatusExpired,
		},
		capabilities: &LicenseCapabilities{IsActive: false},
	}
	capabilities := manager.GetCapabilities()
	if !capabilities.IsExpired || !capabilities.IsInGracePeriod {
		t.Fatalf("expected expired license to remain in grace: %+v", capabilities)
	}

	manager.currentLicense.GracePeriodDays = 0
	if capabilities := manager.GetCapabilities(); capabilities.IsInGracePeriod {
		t.Fatalf("zero-day grace period should not allow grace access: %+v", capabilities)
	}

	manager.currentLicense.GracePeriodDays = 7
	manager.currentLicense.ExpiresAt = time.Now().UTC().AddDate(0, 0, -8)
	if capabilities := manager.GetCapabilities(); capabilities.IsInGracePeriod {
		t.Fatalf("license beyond signed grace period still marked in grace: %+v", capabilities)
	}

	manager.currentLicense.ExpiresAt = time.Now().UTC().AddDate(0, 0, 1)
	if capabilities := manager.GetCapabilities(); !capabilities.IsExpired || capabilities.IsInGracePeriod {
		t.Fatalf("previously expired license became active after clock rollback: %+v", capabilities)
	}
}

func TestCheckFeature_DisabledFeatureOverridesEnablement(t *testing.T) {
	manager := &Manager{
		verifier: &Verifier{},
		currentLicense: &License{
			LicenseKey:       "COMMUNITY-LICENSE",
			Status:           StatusActive,
			FeatureTier:      TierUltimate,
			ExpiresAt:        time.Now().AddDate(1, 0, 0),
			EnabledFeatures:  []string{"external_kms"},
			DisabledFeatures: []string{"external_kms"},
		},
		featureCache: map[string]*LicenseFeature{
			"external_kms": {
				FeatureCode:             "external_kms",
				AvailableInProfessional: true,
				AvailableInEnterprise:   true,
				AvailableInUltimate:     true,
			},
		},
	}

	result := manager.CheckFeature("external_kms")
	if result.Allowed {
		t.Fatalf("expected disabled feature to be blocked")
	}
	if result.Reason != "Feature explicitly disabled by license" {
		t.Fatalf("unexpected reason: %s", result.Reason)
	}
}

func TestGetRequiredTier_ReturnsLowestEligibleTier(t *testing.T) {
	manager := &Manager{}

	tests := []struct {
		name     string
		feature  *LicenseFeature
		expected string
	}{
		{
			name: "community feature",
			feature: &LicenseFeature{
				AvailableInCommunity: true,
			},
			expected: "community",
		},
		{
			name: "professional feature",
			feature: &LicenseFeature{
				AvailableInProfessional: true,
			},
			expected: "professional",
		},
		{
			name: "enterprise feature",
			feature: &LicenseFeature{
				AvailableInEnterprise: true,
			},
			expected: "enterprise",
		},
		{
			name: "ultimate feature",
			feature: &LicenseFeature{
				AvailableInUltimate: true,
			},
			expected: "ultimate",
		},
		{
			name:     "unknown feature",
			feature:  &LicenseFeature{},
			expected: "unknown",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			actual := manager.getRequiredTier(tc.feature)
			if actual != tc.expected {
				t.Fatalf("expected %s, got %s", tc.expected, actual)
			}
		})
	}
}

func TestMapHelpers_HandleMixedOfflineCapabilityTypes(t *testing.T) {
	capabilities := map[string]interface{}{
		"is_active":         true,
		"days_until_expiry": float64(5),
		"available_features": map[string]interface{}{
			"external_kms":    true,
			"geo_replication": false,
		},
		"warnings": []interface{}{"expiring soon", "usage high"},
	}

	if !boolFromMap(capabilities, "is_active") {
		t.Fatalf("expected is_active to be true")
	}
	if intFromMap(capabilities, "days_until_expiry") != 5 {
		t.Fatalf("expected days_until_expiry to be 5")
	}

	available := mapStringBoolFromMap(capabilities, "available_features")
	if !available["external_kms"] || available["geo_replication"] {
		t.Fatalf("unexpected available feature mapping: %+v", available)
	}

	warnings := stringSliceFromMap(capabilities, "warnings")
	if len(warnings) != 2 {
		t.Fatalf("expected two warnings, got %d", len(warnings))
	}
}
