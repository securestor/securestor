package license

import "testing"

func TestUsageItemStates(t *testing.T) {
	limit := func(n int64) *int64 { return &n }
	cases := []struct {
		name     string
		current  int64
		limit    *int64
		enforced bool
		state    string
		percent  float64 // -1: none
	}{
		{"unlimited", 1000, nil, true, UsageOK, -1},
		{"well below", 79, limit(100), true, UsageOK, 79},
		{"close", 80, limit(100), true, UsageNear, 80},
		{"enforced limit used up", 100, limit(100), true, UsageReached, 100},
		{"seats used up are not a problem yet", 100, limit(100), false, UsageNear, 100},
		{"passed", 101, limit(100), false, UsageExceeded, 101},
		{"far beyond what a DECIMAL(5,2) holds", 5000, limit(1), false, UsageExceeded, 500000},
		{"limit of zero", 1, limit(0), true, UsageExceeded, -1},
	}
	for _, tc := range cases {
		it := usageItem("x", tc.current, 0, tc.limit, tc.enforced)
		if it.State != tc.state {
			t.Errorf("%s: state %s, want %s", tc.name, it.State, tc.state)
		}
		if (it.Percent == nil) != (tc.percent == -1) || (it.Percent != nil && *it.Percent != tc.percent) {
			t.Errorf("%s: percent %v, want %v", tc.name, it.Percent, tc.percent)
		}
		if it.Peak != tc.current {
			t.Errorf("%s: the peak must not be below current usage: %d", tc.name, it.Peak)
		}
	}
}

func TestCommunityHasNoNodeLimit(t *testing.T) {
	community := (&Manager{}).createDefaultCommunityLicense()
	for _, it := range (&UsageMetrics{CurrentNodes: 3, CurrentUsers: 900}).Items(community) {
		if it.Limit != nil || it.State != UsageOK {
			t.Errorf("the community edition limits %s: %+v", it.Resource, it)
		}
	}
}
