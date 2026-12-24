package findings

import (
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Row is one finding of one artifact's latest completed scan.
type Row struct {
	ArtifactID       uuid.UUID
	ArtifactName     string
	ArtifactVersion  string
	RepositoryID     uuid.UUID
	RepositoryName   string
	ScannedAt        time.Time
	ID               string
	CVE              string
	Severity         string
	Title            string
	Score            float64
	Component        string
	InstalledVersion string
	FixedVersion     string
}

// Package is a vulnerable component inside an artifact.
type Package struct {
	Name             string `json:"name"`
	InstalledVersion string `json:"installed_version,omitempty"`
	FixedVersion     string `json:"fixed_version,omitempty"`
}

// AffectedArtifact is an artifact version that contains a finding.
type AffectedArtifact struct {
	ArtifactID      uuid.UUID  `json:"artifact_id"`
	Name            string     `json:"name"`
	Version         string     `json:"version"`
	RepositoryID    uuid.UUID  `json:"repository_id"`
	RepositoryName  string     `json:"repository_name"`
	ScannedAt       time.Time  `json:"scanned_at"`
	Packages        []Package  `json:"packages"`
	Waived          bool       `json:"waived"`
	WaiverID        *uuid.UUID `json:"waiver_id,omitempty"`
	WaiverScope     Scope      `json:"waiver_scope,omitempty"`
	WaiverExpiresAt *time.Time `json:"waiver_expires_at,omitempty"`
}

// Finding statuses.
const (
	FindingOpen            = "open"
	FindingPartiallyWaived = "partially_waived"
	FindingWaived          = "waived"
)

// Finding is one vulnerability across every artifact that has it.
type Finding struct {
	ID                string             `json:"id"`
	CVE               string             `json:"cve,omitempty"`
	Title             string             `json:"title"`
	Severity          string             `json:"severity"`
	Score             float64            `json:"score,omitempty"`
	FixAvailable      bool               `json:"fix_available"`
	FixedVersions     []string           `json:"fixed_versions,omitempty"`
	AffectedArtifacts int                `json:"affected_artifacts"`
	OpenArtifacts     int                `json:"open_artifacts"`
	WaivedArtifacts   int                `json:"waived_artifacts"`
	Repositories      int                `json:"repositories"`
	Status            string             `json:"status"`
	LastSeen          time.Time          `json:"last_seen"`
	Artifacts         []AffectedArtifact `json:"artifacts"`
}

var severityRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}

// NormalizeSeverity maps scanner severities onto critical/high/medium/low/info/unknown.
func NormalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low":
		return "low"
	case "info", "informational", "negligible", "none":
		return "info"
	}
	return "unknown"
}

// Group collects rows into findings keyed by FindingKey and marks the
// artifacts that an active waiver covers.
func Group(rows []Row, waivers []Waiver, now time.Time) []Finding {
	byKey := map[string]*Finding{}
	order := []string{}
	artifactIndex := map[string]map[uuid.UUID]int{}

	for _, r := range rows {
		key := FindingKey(r.CVE, r.ID)
		if key == "" {
			continue
		}
		f, ok := byKey[key]
		if !ok {
			f = &Finding{ID: key, Severity: "unknown"}
			byKey[key] = f
			order = append(order, key)
			artifactIndex[key] = map[uuid.UUID]int{}
		}
		if f.CVE == "" && r.CVE != "" {
			f.CVE = NormalizeID(r.CVE)
		}
		if f.Title == "" {
			f.Title = strings.TrimSpace(r.Title)
		}
		if sev := NormalizeSeverity(r.Severity); severityRank[sev] > severityRank[f.Severity] {
			f.Severity = sev
		}
		if r.Score > f.Score {
			f.Score = r.Score
		}
		if r.ScannedAt.After(f.LastSeen) {
			f.LastSeen = r.ScannedAt
		}
		if fv := strings.TrimSpace(r.FixedVersion); fv != "" {
			f.FixAvailable = true
			if !contains(f.FixedVersions, fv) {
				f.FixedVersions = append(f.FixedVersions, fv)
			}
		}

		pkg := Package{Name: r.Component, InstalledVersion: r.InstalledVersion, FixedVersion: r.FixedVersion}
		if i, seen := artifactIndex[key][r.ArtifactID]; seen {
			a := &f.Artifacts[i]
			if !containsPackage(a.Packages, pkg) {
				a.Packages = append(a.Packages, pkg)
			}
			continue
		}
		a := AffectedArtifact{
			ArtifactID: r.ArtifactID, Name: r.ArtifactName, Version: r.ArtifactVersion,
			RepositoryID: r.RepositoryID, RepositoryName: r.RepositoryName,
			ScannedAt: r.ScannedAt, Packages: []Package{pkg},
		}
		if w := coveringWaiver(waivers, r, now); w != nil {
			id, exp := w.ID, w.ExpiresAt
			a.Waived, a.WaiverID, a.WaiverScope, a.WaiverExpiresAt = true, &id, w.Scope, &exp
		}
		artifactIndex[key][r.ArtifactID] = len(f.Artifacts)
		f.Artifacts = append(f.Artifacts, a)
	}

	out := make([]Finding, 0, len(order))
	for _, key := range order {
		f := byKey[key]
		repos := map[uuid.UUID]bool{}
		for _, a := range f.Artifacts {
			repos[a.RepositoryID] = true
			if a.Waived {
				f.WaivedArtifacts++
			} else {
				f.OpenArtifacts++
			}
		}
		f.AffectedArtifacts = len(f.Artifacts)
		f.Repositories = len(repos)
		switch {
		case f.WaivedArtifacts == 0:
			f.Status = FindingOpen
		case f.OpenArtifacts == 0:
			f.Status = FindingWaived
		default:
			f.Status = FindingPartiallyWaived
		}
		sort.Strings(f.FixedVersions)
		sort.SliceStable(f.Artifacts, func(i, j int) bool {
			ai, aj := f.Artifacts[i], f.Artifacts[j]
			if ai.Waived != aj.Waived {
				return !ai.Waived
			}
			if ai.RepositoryName != aj.RepositoryName {
				return ai.RepositoryName < aj.RepositoryName
			}
			if ai.Name != aj.Name {
				return ai.Name < aj.Name
			}
			return ai.Version < aj.Version
		})
		out = append(out, *f)
	}
	return out
}

// coveringWaiver returns the waiver that accepts the row, preferring the
// narrowest scope.
func coveringWaiver(waivers []Waiver, r Row, now time.Time) *Waiver {
	var best *Waiver
	rank := map[Scope]int{ScopeArtifact: 3, ScopeRepository: 2, ScopeTenant: 1}
	for i := range waivers {
		w := &waivers[i]
		if !w.Covers(r.CVE, r.ID, r.ArtifactID, r.RepositoryID, now) {
			continue
		}
		if best == nil || rank[w.Scope] > rank[best.Scope] {
			best = w
		}
	}
	return best
}

// Query filters and pages findings.
type Query struct {
	Severity string // critical, high, ... or "" for all
	Status   string // open (default: open or partially waived), waived, all
	Search   string // matches ID, CVE, title, package or artifact name
	Limit    int
	Offset   int
}

// Summary counts findings by severity.
type Summary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Other    int `json:"other"`
	Waived   int `json:"waived"`
	Fixable  int `json:"fixable"`
}

// Page is a filtered, sorted page of findings.
type Page struct {
	Findings []Finding `json:"findings"`
	Total    int       `json:"total"`
	Limit    int       `json:"limit"`
	Offset   int       `json:"offset"`
	Summary  Summary   `json:"summary"`
}

// Select applies q to all findings. The summary counts every finding that
// still needs attention (not fully waived), whatever the filters.
func Select(all []Finding, q Query) Page {
	var sum Summary
	for _, f := range all {
		if f.Status == FindingWaived {
			sum.Waived++
			continue
		}
		sum.Total++
		if f.FixAvailable {
			sum.Fixable++
		}
		switch f.Severity {
		case "critical":
			sum.Critical++
		case "high":
			sum.High++
		case "medium":
			sum.Medium++
		case "low":
			sum.Low++
		default:
			sum.Other++
		}
	}

	severity := strings.ToLower(strings.TrimSpace(q.Severity))
	search := strings.ToLower(strings.TrimSpace(q.Search))
	status := strings.ToLower(strings.TrimSpace(q.Status))

	matched := make([]Finding, 0, len(all))
	for _, f := range all {
		if severity != "" && severity != "all" && f.Severity != severity {
			continue
		}
		switch status {
		case "all":
		case FindingWaived:
			if f.WaivedArtifacts == 0 {
				continue
			}
		default:
			if f.OpenArtifacts == 0 {
				continue
			}
		}
		if search != "" && !matchesSearch(f, search) {
			continue
		}
		matched = append(matched, f)
	}

	sort.SliceStable(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if severityRank[a.Severity] != severityRank[b.Severity] {
			return severityRank[a.Severity] > severityRank[b.Severity]
		}
		if a.OpenArtifacts != b.OpenArtifacts {
			return a.OpenArtifacts > b.OpenArtifacts
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.ID < b.ID
	})

	limit, offset := q.Limit, q.Offset
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	page := Page{Total: len(matched), Limit: limit, Offset: offset, Summary: sum, Findings: []Finding{}}
	if offset < len(matched) {
		end := offset + limit
		if end > len(matched) {
			end = len(matched)
		}
		page.Findings = matched[offset:end]
	}
	return page
}

func matchesSearch(f Finding, s string) bool {
	if strings.Contains(strings.ToLower(f.ID), s) || strings.Contains(strings.ToLower(f.Title), s) {
		return true
	}
	for _, a := range f.Artifacts {
		if strings.Contains(strings.ToLower(a.Name), s) || strings.Contains(strings.ToLower(a.RepositoryName), s) {
			return true
		}
		for _, p := range a.Packages {
			if strings.Contains(strings.ToLower(p.Name), s) {
				return true
			}
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func containsPackage(list []Package, p Package) bool {
	for _, v := range list {
		if v == p {
			return true
		}
	}
	return false
}
