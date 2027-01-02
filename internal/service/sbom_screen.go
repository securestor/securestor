package service

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanner"
)

const (
	screenMaxPackages = 20_000 // different ones in memory at a time; Grype needs minutes for so many
	screenTimeout     = 20 * time.Minute
)

// mergeKey says which packages may be matched in one run: those of the same Linux
// distribution, whose storage zones have the same rules. What a confined zone
// holds goes only to scan workers in the zone.
type mergeKey struct {
	distro string
	limits scanner.Limits
}

// screened is an artifact whose packages are in merged SBOMs.
type screened struct {
	artifact *models.Artifact // with its owners only
	scanID   uuid.UUID
	sha      string
	places   map[mergeKey][]int
}

// ScreenSBOMs matches the stored SBOMs of many artifacts together, which takes
// about as long as one. Artifacts without news are recorded as checked. It
// returns the others, for RecheckSBOM: those with something new, which is only
// recorded after an exact match, and those that cannot be merged or failed.
func (s *ScanService) ScreenSBOMs(ctx context.Context, artifactIDs []uuid.UUID, built time.Time) []uuid.UUID {
	artifacts, err := s.artifactRepo.ArtifactOwners(ctx, artifactIDs)
	if err != nil {
		slog.WarnContext(ctx, "sboms not matched together, checking them one by one", "component", "scan", "error", err)
		return artifactIDs
	}
	done := map[uuid.UUID]bool{}
	var waiting []*screened
	merged := map[mergeKey]*scanner.MergedSBOM{}
	packages := func() (n int) {
		for _, m := range merged {
			n += m.Len()
		}
		return n
	}
	flush := func() {
		for _, a := range s.screenMerged(ctx, merged, waiting, built) {
			done[a] = true
		}
		waiting, merged = nil, map[mergeKey]*scanner.MergedSBOM{}
	}
	for _, id := range artifactIDs {
		if ctx.Err() != nil {
			break
		}
		artifact := artifacts[id]
		if artifact == nil {
			continue // RecheckSBOM reports it
		}
		if a := s.mergeSBOMs(ctx, artifact, merged); a != nil {
			waiting = append(waiting, a)
		}
		if packages() >= screenMaxPackages {
			flush()
		}
	}
	flush()
	if len(done) > 0 {
		slog.InfoContext(ctx, "stored sboms matched together", "component", "scan", "artifacts", len(artifactIDs), "without_news", len(done))
	}
	return slices.DeleteFunc(slices.Clone(artifactIDs), func(id uuid.UUID) bool { return done[id] })
}

// mergeSBOMs adds the artifact's packages to merged, or returns nil if it must be
// checked alone.
func (s *ScanService) mergeSBOMs(ctx context.Context, artifact *models.Artifact, merged map[mergeKey]*scanner.MergedSBOM) *screened {
	ctx, err := s.withZoneLimits(database.WithTenantScope(ctx, artifact.TenantID), artifact)
	if err != nil {
		return nil
	}
	base, documents, sha, err := s.sbomDocuments(ctx, artifact)
	if err != nil || base == nil || base.Results == nil || !matchedWithGrype(base.Results.VulnerabilityResults) {
		return nil
	}
	var all []*scanner.SBOMPackages
	for _, doc := range documents {
		p, err := scanner.ReadSBOMPackages(doc)
		if err != nil {
			return nil
		}
		all = append(all, p)
	}
	a := &screened{artifact: artifact, scanID: base.ID, sha: sha, places: map[mergeKey][]int{}}
	for _, p := range all {
		key := mergeKey{p.Distro, scanner.LimitsOf(ctx)}
		if merged[key] == nil {
			merged[key] = &scanner.MergedSBOM{}
		}
		a.places[key] = append(a.places[key], merged[key].Add(p)...)
	}
	return a
}

// screenMerged runs Grype once for each mergeKey and returns the artifacts
// without news.
func (s *ScanService) screenMerged(ctx context.Context, merged map[mergeKey]*scanner.MergedSBOM, artifacts []*screened, built time.Time) []uuid.UUID {
	found := map[mergeKey]map[int][]scanner.Vulnerability{}
	for key, m := range merged {
		users := 0
		for _, a := range artifacts {
			if _, ok := a.places[key]; ok {
				users++
			}
		}
		if users < 2 {
			continue // nothing to gain: check it alone
		}
		findings, err := s.matchMerged(ctx, key, m)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			slog.WarnContext(ctx, "sboms could not be matched together, checking them one by one", "component", "scan",
				"artifacts", users, "packages", m.Len(), "error", err)
			continue
		}
		found[key] = findings
	}
	var done []uuid.UUID
	for _, a := range artifacts {
		var list []scanner.Vulnerability
		complete := true
		for key, places := range a.places {
			findings, ok := found[key]
			complete = complete && ok
			for _, i := range places {
				list = append(list, findings[i]...)
			}
		}
		if !complete {
			continue
		}
		if ok, err := s.recordWithoutNews(ctx, a, list, built); err != nil {
			slog.WarnContext(ctx, "sbom check not recorded", "component", "scan", "artifact_id", a.artifact.ID, "error", err)
		} else if ok {
			done = append(done, a.artifact.ID)
		}
	}
	return done
}

func (s *ScanService) matchMerged(ctx context.Context, key mergeKey, m *scanner.MergedSBOM) (map[int][]scanner.Vulnerability, error) {
	if m.Len() == 0 {
		return map[int][]scanner.Vulnerability{}, nil
	}
	document, err := m.Document(key.distro)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(scanner.WithLimits(ctx, key.limits), screenTimeout)
	defer cancel()
	found, err := s.matchSBOM(ctx, document)
	if err != nil {
		return nil, err
	}
	return m.Findings(found)
}

// recordWithoutNews records the check if everything in found is known.
func (s *ScanService) recordWithoutNews(ctx context.Context, a *screened, found []scanner.Vulnerability, built time.Time) (bool, error) {
	ctx = database.WithTenantScope(ctx, a.artifact.TenantID)
	base, err := s.scanRepo.LatestCompleted(a.artifact.ID, true)
	if err != nil || base == nil || base.ID != a.scanID || base.Results == nil || base.Results.VulnerabilityResults == nil {
		return false, err // scanned again meanwhile
	}
	items := s.convertScannerResults([]*scanner.ScanResult{{Vulnerabilities: found}}).Vulnerabilities
	if _, changed := addFindings(base.Results.VulnerabilityResults, items); len(changed) > 0 {
		return false, nil
	}
	now := time.Now()
	check := &repository.SBOMCheck{ScanID: a.scanID, SBOMSHA256: a.sha, DataBuiltAt: built, CheckedAt: &now}
	last, err := s.scanRepo.GetSBOMCheck(ctx, a.artifact.TenantID, a.artifact.ID)
	if err != nil {
		return false, err
	}
	if last != nil {
		check.Reported = last.Reported
	}
	return true, s.scanRepo.SaveSBOMCheck(ctx, a.artifact.TenantID, a.artifact.ID, check)
}
