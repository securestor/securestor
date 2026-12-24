package license

import (
	"testing"
	"time"
)

func TestExpiryMilestones(t *testing.T) {
	cases := []struct {
		days      int
		milestone int
		ok        bool
	}{
		{45, 0, false}, {31, 0, false}, {30, 30, true}, {15, 30, true},
		{14, 14, true}, {8, 14, true}, {7, 7, true}, {4, 7, true},
		{3, 3, true}, {2, 3, true}, {1, 1, true}, {0, 0, true}, {-1, 0, false},
	}
	for _, c := range cases {
		milestone, ok := expiryMilestone(c.days)
		if milestone != c.milestone || ok != c.ok {
			t.Errorf("expiryMilestone(%d) = %d,%v want %d,%v", c.days, milestone, ok, c.milestone, c.ok)
		}
	}
	// A whole 30-day run raises exactly six warnings.
	seen := map[int]bool{}
	for days := 40; days >= -5; days-- {
		if milestone, ok := expiryMilestone(days); ok {
			seen[milestone] = true
		}
	}
	if len(seen) != 6 {
		t.Fatalf("expected 6 distinct warnings over the expiry run, got %d", len(seen))
	}
	if expiryWarningSeverity(30) != "warning" || expiryWarningSeverity(7) != "error" || expiryWarningSeverity(1) != "critical" {
		t.Fatal("unexpected severities")
	}
}

func TestWritesAllowedFollowsExpiryAndGrace(t *testing.T) {
	manager := func(expires time.Time, graceDays int) *Manager {
		return &Manager{
			verifier:     NewVerifier(),
			capabilities: &LicenseCapabilities{},
			currentLicense: &License{
				LicenseKey: "COMMUNITY-LICENSE", Status: StatusActive,
				ExpiresAt: expires, GracePeriodDays: graceDays,
			},
		}
	}
	if err := manager(time.Now().Add(24*time.Hour), 0).WritesAllowed(); err != nil {
		t.Fatalf("active license blocked writes: %v", err)
	}
	if err := manager(time.Now().Add(-24*time.Hour), 30).WritesAllowed(); err != nil {
		t.Fatalf("license in grace blocked writes: %v", err)
	}
	if err := manager(time.Now().Add(-24*time.Hour), 0).WritesAllowed(); err != ErrLicenseReadOnly {
		t.Fatalf("expired license allowed writes: %v", err)
	}
}
