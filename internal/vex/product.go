package vex

import (
	"sort"
	"time"

	"github.com/google/uuid"
)

// Release is one version of a product with the artifacts it is built from.
type Release struct {
	ID         uuid.UUID
	Version    string
	ReleasedAt *time.Time // a day, without a time
	CreatedAt  time.Time  // decides between releases of the same day
	Artifacts  []Artifact
}

// Product is what a CSAF advisory is about.
type Product struct {
	ID           uuid.UUID
	Name         string
	Manufacturer string
	Namespace    string // the publisher's URL
	Releases     []Release
}

// ReleaseStatus is a vulnerability's status in one release.
type ReleaseStatus struct {
	ReleaseID     uuid.UUID `json:"release_id"`
	Version       string    `json:"version"`
	Status        string    `json:"status"`
	Justification string    `json:"justification,omitempty"`
	Detail        string    `json:"detail,omitempty"`
}

// ProductVuln is a vulnerability across a product's releases.
type ProductVuln struct {
	VulnID   string          `json:"vulnerability_id"`
	Aliases  []string        `json:"aliases,omitempty"`
	Title    string          `json:"title,omitempty"`
	Severity string          `json:"severity,omitempty"`
	Releases []ReleaseStatus `json:"releases"`
	Affected int             `json:"affected_releases"`
	Open     int             `json:"under_investigation_releases"`
}

var statusRank = map[string]int{StatusNotAffected: 0, StatusAffected: 1, StatusUnderInvestigation: 2}

// SortedReleases orders releases oldest first; releases without a date last. Of
// two with the same date, the one that was created first is the older one.
func SortedReleases(rs []Release) []Release {
	out := append([]Release(nil), rs...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].ReleasedAt, out[j].ReleasedAt
		switch {
		case a != nil && b != nil && !a.Equal(*b):
			return a.Before(*b)
		case (a == nil) != (b == nil):
			return b == nil
		default:
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
	})
	return out
}

// ProductVulnerabilities works out, for every vulnerability found in any
// release, its status in each release. A release whose artifacts were all
// scanned and do not have the vulnerability is "fixed" when an earlier release
// had it, and "not_affected" otherwise. Releases with unscanned artifacts and
// no finding are left out: nothing can be said about them.
func ProductVulnerabilities(p Product, assessed map[uuid.UUID][]Assessment) []ProductVuln {
	releases := SortedReleases(p.Releases)
	vulns := map[string]*ProductVuln{}
	for _, r := range releases {
		for _, a := range r.Artifacts {
			for _, as := range assessed[a.ID] {
				v := vulns[as.VulnID]
				if v == nil {
					v = &ProductVuln{VulnID: as.VulnID, Title: as.Title, Severity: as.Severity}
					vulns[as.VulnID] = v
				}
				for _, al := range as.Aliases {
					if !contains(v.Aliases, al) {
						v.Aliases = append(v.Aliases, al)
					}
				}
			}
		}
	}
	out := make([]ProductVuln, 0, len(vulns))
	for _, v := range vulns {
		seenAffected := false
		for _, r := range releases {
			st, ok := releaseStatus(r, v.VulnID, assessed, seenAffected)
			if !ok {
				continue
			}
			if st.Status == StatusAffected || st.Status == StatusUnderInvestigation {
				seenAffected = true
			}
			switch st.Status {
			case StatusAffected:
				v.Affected++
			case StatusUnderInvestigation:
				v.Open++
			}
			v.Releases = append(v.Releases, st)
		}
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if severityOrder(out[i].Severity) != severityOrder(out[j].Severity) {
			return severityOrder(out[i].Severity) > severityOrder(out[j].Severity)
		}
		return out[i].VulnID < out[j].VulnID
	})
	return out
}

func severityOrder(s string) int {
	return map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}[s]
}

func releaseStatus(r Release, vuln string, assessed map[uuid.UUID][]Assessment, earlierAffected bool) (ReleaseStatus, bool) {
	st := ReleaseStatus{ReleaseID: r.ID, Version: r.Version}
	found, allScanned := false, len(r.Artifacts) > 0
	var best *Assessment
	for _, a := range r.Artifacts {
		if a.ScannedAt == nil {
			allScanned = false
			continue
		}
		for i, as := range assessed[a.ID] {
			if as.VulnID != vuln {
				continue
			}
			found = true
			if best == nil || statusRank[as.Status] > statusRank[best.Status] {
				best = &assessed[a.ID][i]
			}
		}
	}
	switch {
	case found:
		st.Status, st.Justification = best.Status, best.Justification
		if best.Status == StatusNotAffected {
			st.Detail = best.Impact
		} else {
			st.Detail = best.Action
		}
	case !allScanned:
		return st, false
	case earlierAffected:
		st.Status = StatusFixed
	default:
		st.Status, st.Justification = StatusNotAffected, "vulnerable_code_not_present"
		st.Detail = "Not found by the security scan of this release"
	}
	return st, true
}
