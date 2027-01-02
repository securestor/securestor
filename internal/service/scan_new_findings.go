package service

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/alerts"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/notify"
)

// findingIndex finds a finding in a list by its ID or CVE and its package.
// Scanners write package names differently (org.apache:log4j-core, log4j-core),
// so only the last part counts, and not the version: an artifact known to have a
// vulnerability in a package gets no second report for another copy of it.
type findingIndex map[string]int

func findingKeys(v models.VulnerabilityItem) []string {
	name := strings.ToLower(strings.TrimSpace(v.Component))
	if i := strings.LastIndexAny(name, "/:"); i >= 0 {
		name = name[i+1:]
	}
	var keys []string
	for _, id := range []string{v.ID, v.CVE} {
		if id != "" {
			keys = append(keys, strings.ToUpper(id)+"|"+name)
		}
	}
	return keys
}

func indexFindings(items []models.VulnerabilityItem) findingIndex {
	index := findingIndex{}
	for i, v := range items {
		for _, key := range findingKeys(v) {
			// of several copies, the most severe
			if at, ok := index[key]; !ok || severityRank(v) > severityRank(items[at]) {
				index[key] = i
			}
		}
	}
	return index
}

func (x findingIndex) find(v models.VulnerabilityItem) (int, bool) {
	for _, key := range findingKeys(v) {
		if i, ok := x[key]; ok {
			return i, true
		}
	}
	return 0, false
}

func severityRank(v models.VulnerabilityItem) int {
	return riskRank(strings.ToLower(strings.TrimSpace(v.Severity)))
}

// newFindings returns what is in current but not in previous, or was less
// severe there: many CVEs are published first and rated days later.
func newFindings(previous, current []models.VulnerabilityItem) []models.VulnerabilityItem {
	known := indexFindings(previous)
	var out []models.VulnerabilityItem
	for _, v := range current {
		if i, ok := known.find(v); !ok || severityRank(v) > severityRank(previous[i]) {
			out = append(out, v)
		}
	}
	return out
}

// earlierFindings are those of the artifact's latest completed scan. rescan is
// false when its present content was never scanned before.
func (s *ScanService) earlierFindings(artifactID uuid.UUID) (items []models.VulnerabilityItem, rescan bool, err error) {
	scan, err := s.scanRepo.LatestCompleted(artifactID, false)
	if err != nil || scan == nil || scan.Results == nil || scan.Results.VulnerabilityResults == nil {
		return nil, false, err
	}
	return scan.Results.VulnerabilityResults.Vulnerabilities, true, nil
}

// reportKey identifies a finding people were told about.
func reportKey(v models.VulnerabilityItem) string {
	return strings.ToLower(strings.Join([]string{findingID(v), v.Component, v.Version, v.Severity}, "|"))
}

func findingID(v models.VulnerabilityItem) string {
	if v.CVE != "" {
		return v.CVE
	}
	return v.ID
}

// tellNewFindings notifies people of new critical and high findings, in the
// app and through the configured alerts. all is everything the scan found; in a
// rescan the message names what is new.
func (s *ScanService) tellNewFindings(artifact *models.Artifact, all *models.VulnerabilityResults, found []models.VulnerabilityItem, rescan bool) {
	critical, high := 0, 0
	var names, keys []string
	for _, rank := range []int{riskRank("critical"), riskRank("high")} { // the worst first
		for _, v := range found {
			if severityRank(v) != rank {
				continue
			}
			if rank == riskRank("critical") {
				critical++
			} else {
				high++
			}
			name := findingID(v)
			if v.Component != "" {
				name += " (" + v.Component + ")"
			}
			names, keys = append(names, name), append(keys, reportKey(v))
		}
	}
	if critical+high == 0 {
		return
	}
	names = uniqueStrings(names)
	slices.Sort(keys)
	sum := sha256.Sum256([]byte(strings.Join(keys, "\n")))

	severity := notify.SeverityHigh
	if critical > 0 {
		severity = notify.SeverityCritical
	}
	message := fmt.Sprintf("The latest scan found %d critical, %d high, %d medium and %d low findings.", all.Critical, all.High, all.Medium, all.Low)
	title := fmt.Sprintf("%s %s: %d critical, %d high vulnerabilities", artifact.Name, artifact.Version, critical, high)
	event := alerts.Event{
		Type:         alerts.EventVulnerabilitiesFound,
		TenantID:     artifact.TenantID.String(),
		ArtifactID:   artifact.ID.String(),
		ArtifactName: artifact.Name,
		Version:      artifact.Version,
		ArtifactType: artifact.Type,
		Critical:     all.Critical,
		High:         all.High,
		Medium:       all.Medium,
		Low:          all.Low,
	}
	if rescan {
		title = fmt.Sprintf("%s %s: %d new critical, %d new high vulnerabilities", artifact.Name, artifact.Version, critical, high)
		event.New = names
		shown, more := names, ""
		if len(shown) > 5 {
			shown, more = names[:5], fmt.Sprintf(" and %d more", len(names)-5)
		}
		message = "New: " + strings.Join(shown, ", ") + more + ". " + message
	}
	s.notify.Publish(notify.Event{
		TenantID: artifact.TenantID, Category: notify.CategoryVulnerabilities, Severity: severity,
		Title: title, Message: message,
		Link:         "artifact:" + artifact.ID.String(),
		ResourceType: "artifact", ResourceID: artifact.ID.String(),
		DedupeKey: "vulns:" + artifact.ID.String() + ":" + hex.EncodeToString(sum[:16]),
	})
	if s.alerts.ShouldAlert(critical, high) {
		s.alerts.SendAsync(event)
	}
}
