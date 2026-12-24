package service

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/licenses"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/sbom"
	"github.com/securestor/securestor/internal/scanner"
)

// This file turns what the scan engines produced into the four result sections
// of a scan: vulnerability, malware, license and dependency. Each section says
// in its coverage whether the check really ran, so a check that could not run
// is never shown as a clean result.

// Bounds on what one scan result stores, so a huge SBOM cannot bloat the row.
const (
	maxDependencyItems     = 5000
	maxLicenseComponents   = 50
	maxLicenseViolations   = 500
	maxSecurityAdvisories  = 1000
	maxMalwareThreatsKept  = 500
	malwareScanTimeoutMins = 15
)

// requestedScanTypes reads which checks a scan asked for. A request that names
// none asks for all of them. Vulnerability scanning always runs: the download
// gate decides on its findings, so it cannot be switched off per scan.
type requestedScanTypes struct {
	malware, license, dependency bool
}

func scanTypesOf(scan *models.SecurityScan) requestedScanTypes {
	if !scan.VulnerabilityScan && !scan.MalwareScan && !scan.LicenseScan && !scan.DependencyScan {
		return requestedScanTypes{true, true, true}
	}
	return requestedScanTypes{scan.MalwareScan, scan.LicenseScan, scan.DependencyScan}
}

// malwareJob runs ClamAV alongside the vulnerability scanners.
type malwareJob struct {
	done   chan struct{}
	result *models.MalwareResults
}

func (j *malwareJob) wait() *models.MalwareResults {
	<-j.done
	return j.result
}

func (s *ScanService) startMalwareScan(ctx context.Context, requested bool, path string) *malwareJob {
	job := &malwareJob{done: make(chan struct{})}
	engine := s.malwareEngine
	switch {
	case !requested:
		job.result = &models.MalwareResults{ScanCoverage: models.ScanCoverage{Status: models.ScanTypeSkipped, Message: "Not requested for this scan"}}
	case engine == nil || !engine.Available():
		name := "clamscan"
		if engine != nil {
			name = engine.Name()
		}
		job.result = &models.MalwareResults{ScanCoverage: models.ScanCoverage{
			Status:  models.ScanTypeUnavailable,
			Message: fmt.Sprintf("ClamAV (%s) is not installed on this server, so no malware scan ran", name),
		}}
	default:
		go func() {
			defer close(job.done)
			defer func() {
				if r := recover(); r != nil {
					job.result = &models.MalwareResults{ScanCoverage: models.ScanCoverage{Status: models.ScanTypeFailed, Engines: []string{"ClamAV"}, Message: "internal error"}}
				}
			}()
			mctx, cancel := context.WithTimeout(ctx, malwareScanTimeoutMins*time.Minute)
			defer cancel()
			report, err := engine.Scan(mctx, path)
			job.result = buildMalwareResults(report, err, time.Now())
		}()
		return job
	}
	close(job.done)
	return job
}

// buildMalwareResults converts a ClamAV report. err means the scan did not complete.
func buildMalwareResults(report *scanner.MalwareReport, err error, now time.Time) *models.MalwareResults {
	if err != nil || report == nil {
		msg := "scan did not complete"
		if err != nil {
			msg = err.Error()
		}
		return &models.MalwareResults{ScanCoverage: models.ScanCoverage{Status: models.ScanTypeFailed, Engines: []string{"ClamAV"}, Message: msg}}
	}
	r := &models.MalwareResults{
		ScanCoverage: models.ScanCoverage{
			Status:        models.ScanTypeCompleted,
			Engines:       []string{"ClamAV"},
			EngineVersion: report.EngineVersion,
		},
		SignatureVersion: report.SignatureVersion,
		SignatureDate:    report.SignatureDate,
		TotalScanned:     report.ScannedFiles,
		InfectedFiles:    report.InfectedFiles,
		ThreatsFound:     len(report.Detections),
		CleanFiles:       report.ScannedFiles - report.InfectedFiles,
		Threats:          []models.MalwareThreat{},
		ScanEngines: []models.ScanEngineResult{{
			Name: "ClamAV", Version: report.EngineVersion, Result: "clean", UpdateDate: report.SignatureDate,
		}},
	}
	if r.CleanFiles < 0 {
		r.CleanFiles = 0
	}
	for i, d := range report.Detections {
		if i >= maxMalwareThreatsKept {
			r.Message = fmt.Sprintf("Showing the first %d of %d detections", maxMalwareThreatsKept, len(report.Detections))
			break
		}
		r.Threats = append(r.Threats, models.MalwareThreat{
			ID:         fmt.Sprintf("MALWARE-%d", i+1),
			Name:       d.Signature,
			Type:       malwareType(d.Signature),
			Severity:   "critical",
			FilePath:   d.File,
			DetectedBy: []string{"ClamAV"},
			DetectedAt: now,
		})
	}
	if r.ThreatsFound > 0 {
		r.ScanEngines[0].Result = "infected"
		r.ScanEngines[0].ThreatName = report.Detections[0].Signature
	}
	return r
}

// malwareType reads the category from a ClamAV signature name, e.g.
// "Win.Trojan.Agent-1234" -> "trojan", "Eicar-Signature" -> "test".
func malwareType(sig string) string {
	l := strings.ToLower(sig)
	for _, t := range []string{"trojan", "ransomware", "worm", "backdoor", "rootkit", "exploit", "downloader",
		"dropper", "coinminer", "miner", "adware", "spyware", "keylogger", "phishing", "virus", "pua"} {
		if strings.Contains(l, t) {
			return t
		}
	}
	if strings.Contains(l, "eicar") || strings.Contains(l, ".test.") {
		return "test"
	}
	if strings.HasPrefix(l, "heuristics.") {
		return "heuristic"
	}
	return "malware"
}

// buildLicenseResults classifies the licenses the artifact's SBOM declares.
func buildLicenseResults(requested bool, doc *sbom.Document, why string, deny licenses.Denylist) *models.LicenseResults {
	if !requested {
		return &models.LicenseResults{ScanCoverage: models.ScanCoverage{Status: models.ScanTypeSkipped, Message: "Not requested for this scan"}}
	}
	if doc == nil {
		status := models.ScanTypeFailed
		if strings.Contains(why, "no software components") {
			status = models.ScanTypeCompleted
		} else if strings.Contains(why, "disabled") || strings.Contains(why, "unavailable") {
			status = models.ScanTypeUnavailable
		}
		return &models.LicenseResults{
			ScanCoverage:     models.ScanCoverage{Status: status, Engines: []string{"SBOM"}, Message: why},
			RiskLevel:        "low",
			Categories:       map[string]int{},
			DeniedLicenses:   deny.IDs(),
			Licenses:         []models.LicenseItem{},
			PolicyViolations: []models.PolicyViolation{},
		}
	}

	r := &models.LicenseResults{
		ScanCoverage:     models.ScanCoverage{Status: models.ScanTypeCompleted, Engines: []string{"SBOM (" + doc.Format + ")"}},
		Categories:       map[string]int{},
		DeniedLicenses:   deny.IDs(),
		Licenses:         []models.LicenseItem{},
		PolicyViolations: []models.PolicyViolation{},
	}
	items := map[string]*models.LicenseItem{}
	for _, c := range doc.Components {
		if skipComponent(c) {
			continue
		}
		r.TotalComponents++
		label := componentLabel(c)
		if len(c.Licenses) == 0 {
			r.UnlicensedComponents++
			r.Categories["undeclared"]++
			continue
		}
		var parts []licenses.Result
		for _, l := range c.Licenses {
			parts = append(parts, licenses.Classify(l))
		}
		res := licenses.Combine(parts)
		r.Categories[res.Category]++

		denied, deniedIDs := false, []string(nil)
		for _, l := range c.Licenses {
			if d, ids := deny.Denied(l); d {
				denied = true
				deniedIDs = append(deniedIDs, ids...)
			}
		}
		key := strings.Join(res.IDs, " | ")
		if key == "" {
			key = res.Expression
		}
		it, ok := items[key]
		if !ok {
			name := strings.Join(c.Licenses, ", ")
			it = &models.LicenseItem{
				ID: key, Name: name, Type: res.Category, RiskLevel: res.Risk,
				Compliant: true, Obligations: licenses.Obligations(res.Category),
				Components: []string{}, FilePaths: []string{},
			}
			if len(res.IDs) == 1 {
				it.SPDXID = res.IDs[0]
			}
			items[key] = it
		}
		it.ComponentCount++
		if len(it.Components) < maxLicenseComponents {
			it.Components = append(it.Components, label)
		}
		if denied {
			it.Compliant = false
			if len(r.PolicyViolations) < maxLicenseViolations {
				r.PolicyViolations = append(r.PolicyViolations, models.PolicyViolation{
					ID:          fmt.Sprintf("LIC-%d", len(r.PolicyViolations)+1),
					Type:        "denied_license",
					Severity:    "high",
					Description: fmt.Sprintf("%s is distributed under %s, which the license policy does not allow", label, strings.Join(uniqueStrings(deniedIDs), ", ")),
					Component:   label,
					License:     strings.Join(c.Licenses, ", "),
					Actions:     []string{"Replace the component", "Obtain a different license from the copyright holder", "Request a policy exception"},
				})
			}
		}
	}

	for _, it := range items {
		r.Licenses = append(r.Licenses, *it)
		switch {
		case !it.Compliant:
			r.NonCompliantLicenses++
		case it.Type == licenses.Unknown:
			r.UnknownLicenses++
		default:
			r.CompliantLicenses++
		}
	}
	r.TotalLicenses = len(r.Licenses)
	sort.Slice(r.Licenses, func(i, j int) bool {
		a, b := r.Licenses[i], r.Licenses[j]
		if a.Compliant != b.Compliant {
			return !a.Compliant
		}
		if ra, rb := riskRank(a.RiskLevel), riskRank(b.RiskLevel); ra != rb {
			return ra > rb
		}
		if a.ComponentCount != b.ComponentCount {
			return a.ComponentCount > b.ComponentCount
		}
		return a.ID < b.ID
	})

	switch {
	case r.NonCompliantLicenses > 0:
		r.RiskLevel = "high"
	case r.Categories[licenses.NetworkCopyleft]+r.Categories[licenses.Proprietary]+r.Categories[licenses.StrongCopyleft] > 0,
		r.UnknownLicenses > 0, r.UnlicensedComponents > 0:
		r.RiskLevel = "medium"
	default:
		r.RiskLevel = "low"
	}
	if r.TotalComponents == 0 {
		r.Message = "The SBOM lists no software components"
	}
	return r
}

// buildDependencyResults lists the artifact's components with the
// vulnerabilities found in each.
func buildDependencyResults(requested bool, doc *sbom.Document, why string, vulns *models.VulnerabilityResults) *models.DependencyResults {
	if !requested {
		return &models.DependencyResults{ScanCoverage: models.ScanCoverage{Status: models.ScanTypeSkipped, Message: "Not requested for this scan"}}
	}
	empty := func(status, msg string) *models.DependencyResults {
		return &models.DependencyResults{
			ScanCoverage:       models.ScanCoverage{Status: status, Engines: []string{"SBOM"}, Message: msg},
			Ecosystems:         map[string]int{},
			Dependencies:       []models.DependencyItem{},
			SecurityAdvisories: []models.SecurityAdvisory{},
		}
	}
	if doc == nil {
		status := models.ScanTypeFailed
		if strings.Contains(why, "no software components") {
			status = models.ScanTypeCompleted
		} else if strings.Contains(why, "disabled") || strings.Contains(why, "unavailable") {
			status = models.ScanTypeUnavailable
		}
		return empty(status, why)
	}

	r := empty(models.ScanTypeCompleted, "")
	r.Engines = []string{"SBOM (" + doc.Format + ")"}
	r.SBOMFormat = doc.Format + " " + doc.SpecVersion

	// Index vulnerabilities by package name and version.
	type hit struct {
		count int
		max   string
		items []models.VulnerabilityItem
	}
	byExact := map[string]*hit{}
	byName := map[string]*hit{}
	add := func(m map[string]*hit, k string, v models.VulnerabilityItem) {
		h := m[k]
		if h == nil {
			h = &hit{}
			m[k] = h
		}
		h.count++
		h.items = append(h.items, v)
		if riskRank(strings.ToLower(v.Severity)) > riskRank(h.max) {
			h.max = strings.ToLower(v.Severity)
		}
	}
	if vulns != nil {
		for _, v := range vulns.Vulnerabilities {
			name := strings.ToLower(strings.TrimSpace(v.Component))
			if name == "" {
				continue
			}
			add(byName, name, v)
			if v.Version != "" {
				add(byExact, name+"@"+v.Version, v)
			}
		}
	}

	seenAdvisory := map[string]bool{}
	var deps []models.DependencyItem
	for _, c := range doc.Components {
		if skipComponent(c) {
			continue
		}
		eco := ecosystemOf(c.PURL)
		r.Ecosystems[eco]++
		r.TotalDependencies++
		if c.Version == "" {
			r.UnknownDependencies++
		}
		name := strings.ToLower(c.Name)
		h := byExact[name+"@"+c.Version]
		if h == nil && c.Version == "" {
			h = byName[name]
		}
		d := models.DependencyItem{
			ID: componentLabel(c), Name: c.Name, PURL: c.PURL, CurrentVersion: c.Version,
			Ecosystem: eco, License: strings.Join(c.Licenses, ", "),
		}
		if h != nil {
			d.Vulnerabilities = h.count
			d.MaxSeverity = h.max
			d.RiskScore = severityScore(h.max)
			r.VulnerableDependencies++
			for _, v := range h.items {
				id := v.CVE
				if id == "" {
					id = v.ID
				}
				key := id + "|" + d.ID
				if seenAdvisory[key] || len(r.SecurityAdvisories) >= maxSecurityAdvisories {
					continue
				}
				seenAdvisory[key] = true
				adv := models.SecurityAdvisory{
					ID: id, Title: v.Title, Description: v.Description, Severity: strings.ToLower(v.Severity),
					Package: d.ID, VulnerableRange: c.Version, References: v.References,
				}
				if v.FixedVersion != "" {
					adv.PatchedVersions = []string{v.FixedVersion}
				}
				r.SecurityAdvisories = append(r.SecurityAdvisories, adv)
			}
		}
		deps = append(deps, d)
	}
	r.MissingVersion = doc.MissingVersion
	r.MissingPURL = doc.MissingPURL

	sort.Slice(deps, func(i, j int) bool {
		if deps[i].RiskScore != deps[j].RiskScore {
			return deps[i].RiskScore > deps[j].RiskScore
		}
		if deps[i].Vulnerabilities != deps[j].Vulnerabilities {
			return deps[i].Vulnerabilities > deps[j].Vulnerabilities
		}
		return deps[i].ID < deps[j].ID
	})
	if len(deps) > maxDependencyItems {
		r.Message = fmt.Sprintf("Listing the %d highest-risk of %d components", maxDependencyItems, len(deps))
		deps = deps[:maxDependencyItems]
	}
	r.Dependencies = deps
	sort.SliceStable(r.SecurityAdvisories, func(i, j int) bool {
		return riskRank(r.SecurityAdvisories[i].Severity) > riskRank(r.SecurityAdvisories[j].Severity)
	})
	return r
}

// vulnerabilityCoverage records which vulnerability engines ran and which failed.
func vulnerabilityCoverage(v *models.VulnerabilityResults, results []*scanner.ScanResult) {
	v.Status = models.ScanTypeCompleted
	var reasons []string
	for _, r := range results {
		if msg, failed := r.Metadata[scanner.ScanErrorMetadataKey].(string); failed {
			v.FailedEngines = append(v.FailedEngines, r.ScannerName)
			reasons = append(reasons, r.ScannerName+": "+msg)
		} else {
			v.Engines = append(v.Engines, r.ScannerName)
		}
	}
	if len(v.FailedEngines) > 0 {
		v.Message = fmt.Sprintf("%d of %d engines failed, so findings are incomplete. %s",
			len(v.FailedEngines), len(results), strings.Join(reasons, " | "))
	}
}

// assessResults sets the overall score, risk level, summary and
// recommendations from every section that ran.
func assessResults(r *models.ScanResults) {
	v := r.VulnerabilityResults
	score, risk := 100, "low"
	var summary, recs []string

	if v != nil {
		score -= v.Critical*20 + v.High*10 + v.Medium*5 + v.Low
		switch {
		case v.Critical > 0:
			risk = "critical"
		case v.High > 0:
			risk = "high"
		case v.Medium > 0:
			risk = "medium"
		}
		switch {
		case v.TotalFound == 0 && len(v.FailedEngines) > 0:
			summary = append(summary, fmt.Sprintf("No vulnerabilities found, but %d engine(s) failed (%s): results incomplete",
				len(v.FailedEngines), strings.Join(v.FailedEngines, ", ")))
			if riskRank(risk) < riskRank("medium") {
				risk = "medium"
			}
		case v.TotalFound == 0:
			summary = append(summary, "No vulnerabilities found")
		default:
			summary = append(summary, fmt.Sprintf("%d vulnerabilities (%d critical, %d high, %d medium, %d low)",
				v.TotalFound, v.Critical, v.High, v.Medium, v.Low))
		}
		if v.Critical > 0 {
			recs = append(recs, "URGENT: Address critical vulnerabilities immediately")
		}
		if v.High > 0 {
			recs = append(recs, "Address high severity vulnerabilities as soon as possible")
		}
		if v.Medium > 0 {
			recs = append(recs, "Plan to address medium severity vulnerabilities")
		}
		if v.Low > 0 {
			recs = append(recs, "Consider addressing low severity vulnerabilities when convenient")
		}
		if v.TotalFound > 0 {
			recs = append(recs, "Update dependencies to versions with fixes (see the Dependencies tab)")
		}
		if len(v.FailedEngines) > 0 {
			recs = append(recs, "Some vulnerability engines failed ("+strings.Join(v.FailedEngines, ", ")+"); re-scan once they are healthy")
		}
	}

	if m := r.MalwareResults; m != nil {
		switch m.Status {
		case models.ScanTypeCompleted:
			if m.ThreatsFound > 0 {
				score, risk = 0, "critical"
				summary = append(summary, fmt.Sprintf("MALWARE: %d detection(s) in %d file(s)", m.ThreatsFound, m.InfectedFiles))
				recs = append([]string{"MALWARE DETECTED: do not use this artifact; it is blocked from download. Investigate its origin and delete it"}, recs...)
			} else {
				summary = append(summary, fmt.Sprintf("no malware in %d file(s)", m.TotalScanned))
			}
		case models.ScanTypeFailed, models.ScanTypeUnavailable:
			summary = append(summary, "malware scan not completed")
			recs = append(recs, "Malware scan did not run: "+m.Message)
		}
	}

	if l := r.LicenseResults; l != nil && l.Status == models.ScanTypeCompleted {
		if l.NonCompliantLicenses > 0 {
			score -= 15 * l.NonCompliantLicenses
			if riskRank(risk) < riskRank("high") {
				risk = "high"
			}
			summary = append(summary, fmt.Sprintf("%d license policy violation(s)", len(l.PolicyViolations)))
			recs = append(recs, "Resolve license policy violations: replace the components or obtain an exception")
		}
		if n := l.Categories[licenses.StrongCopyleft] + l.Categories[licenses.NetworkCopyleft]; n > 0 && l.NonCompliantLicenses == 0 {
			recs = append(recs, fmt.Sprintf("Review %d copyleft component(s) for distribution obligations", n))
		}
		if l.UnlicensedComponents+l.UnknownLicenses > 0 {
			recs = append(recs, fmt.Sprintf("Identify the license of %d component(s) with no or unrecognised license", l.UnlicensedComponents+l.UnknownLicenses))
		}
	}

	if d := r.DependencyResults; d != nil && d.Status == models.ScanTypeCompleted && d.TotalDependencies > 0 {
		summary = append(summary, fmt.Sprintf("%d of %d components vulnerable", d.VulnerableDependencies, d.TotalDependencies))
	}

	if score < 0 {
		score = 0
	}
	if len(recs) == 0 {
		recs = []string{"No issues found. Artifact appears secure."}
	}
	r.OverallScore = score
	r.RiskLevel = risk
	r.Summary = strings.Join(summary, "; ")
	r.Recommendations = recs
}

func skipComponent(c sbom.Component) bool {
	switch c.Type {
	case "file", "operating-system":
		return true
	}
	return c.Name == ""
}

func componentLabel(c sbom.Component) string {
	if c.Version == "" {
		return c.Name
	}
	return c.Name + "@" + c.Version
}

// ecosystemOf reads the package type from a purl: pkg:npm/... -> npm.
func ecosystemOf(purl string) string {
	if !strings.HasPrefix(purl, "pkg:") {
		return "unknown"
	}
	t := strings.TrimPrefix(purl, "pkg:")
	if i := strings.IndexByte(t, '/'); i > 0 {
		return strings.ToLower(t[:i])
	}
	return "unknown"
}

func riskRank(level string) int {
	switch strings.ToLower(level) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

func severityScore(level string) int {
	return riskRank(level) * 25
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
