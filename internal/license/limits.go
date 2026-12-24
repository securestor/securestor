package license

import "strings"

// resource is something a license can limit. enforced ones are refused once
// the limit is reached; the others only raise a warning (user seats are
// billed as a true-up, nodes are informational).
type resource struct {
	name     string
	enforced bool
	limit    func(*License) *int64
	used     func(UsageSummary) int64
}

func fromInt(p *int) *int64 {
	if p == nil {
		return nil
	}
	v := int64(*p)
	return &v
}

// resources is the one list of licensed limits, in display order.
var resources = []resource{
	{"tenants", true, func(l *License) *int64 { return fromInt(l.MaxTenants) }, func(u UsageSummary) int64 { return int64(u.Tenants) }},
	{"users", false, func(l *License) *int64 { return fromInt(l.MaxUsers) }, func(u UsageSummary) int64 { return int64(u.Users) }},
	{"repositories", true, func(l *License) *int64 { return fromInt(l.MaxRepositories) }, func(u UsageSummary) int64 { return int64(u.Repositories) }},
	{"artifacts", true, func(l *License) *int64 { return l.MaxArtifacts }, func(u UsageSummary) int64 { return u.Artifacts }},
	{"storage_gb", true, func(l *License) *int64 { return l.MaxStorageGB }, func(u UsageSummary) int64 { return u.StorageGB }},
	{"nodes", false, func(l *License) *int64 {
		// The community edition has no limits
		if l.IsCommunity() || l.MaxNodes <= 0 {
			return nil
		}
		return fromInt(&l.MaxNodes)
	}, func(u UsageSummary) int64 { return int64(u.Nodes) }},
}

func limitsOf(l *License) []*int64 {
	out := make([]*int64, len(resources))
	for i, r := range resources {
		out[i] = r.limit(l)
	}
	return out
}

func resourceLabel(name string) string {
	if name == "storage_gb" {
		return "GB of storage"
	}
	return strings.ReplaceAll(name, "_", " ")
}

// Usage states of one limit.
const (
	UsageOK       = "ok"
	UsageNear     = "near"    // 80% or more
	UsageReached  = "reached" // an enforced limit is used up: new ones are refused
	UsageExceeded = "exceeded"
)

const nearPercent = 80.0

// UsageItem is one resource: what is used and what the license allows.
type UsageItem struct {
	Resource string   `json:"resource"`
	Current  int64    `json:"current"`
	Peak     int64    `json:"peak"`
	Limit    *int64   `json:"limit"` // null: unlimited
	Percent  *float64 `json:"percent"`
	State    string   `json:"state"`
	Enforced bool     `json:"enforced"`
}

func usageItem(name string, current, peak int64, limit *int64, enforced bool) UsageItem {
	it := UsageItem{Resource: name, Current: current, Peak: max(peak, current), Limit: limit, State: UsageOK, Enforced: enforced}
	if limit == nil {
		return it
	}
	it.Percent = calculatePercentage(current, limit)
	switch {
	case current > *limit:
		it.State = UsageExceeded
	case current == *limit && enforced:
		it.State = UsageReached
	case it.Percent != nil && *it.Percent >= nearPercent:
		it.State = UsageNear
	}
	return it
}

// Items lists every resource against the license's limits.
func (u *UsageMetrics) Items(l *License) []UsageItem {
	peak := UsageSummary{Tenants: u.PeakTenants, Nodes: u.PeakNodes, StorageGB: u.PeakStorageGB,
		Artifacts: u.PeakArtifacts, Users: u.PeakUsers, Repositories: u.PeakRepositories}
	now := u.summary()
	out := make([]UsageItem, 0, len(resources))
	for _, r := range resources {
		out = append(out, usageItem(r.name, r.used(now), r.used(peak), r.limit(l), r.enforced))
	}
	return out
}

func (u *UsageMetrics) summary() UsageSummary {
	return UsageSummary{Tenants: u.CurrentTenants, Nodes: u.CurrentNodes, StorageGB: u.CurrentStorageGB,
		Artifacts: u.CurrentArtifacts, Users: u.CurrentUsers, Repositories: u.CurrentRepositories}
}
