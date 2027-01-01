package service

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/securestor/securestor/internal/depversions"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/scanner"
)

// latestVersionLookup is what annotateOutdated needs from a version checker.
type latestVersionLookup interface {
	Enabled() bool
	MaxLookups() int
	LatestMany(ctx context.Context, pkgs []depversions.Package) map[depversions.Package]depversions.Result
}

// annotateOutdated looks up each listed component's latest release in its
// registry and marks the ones behind it. Components are looked up in the
// order listed (highest risk first) up to the checker's limit. A component
// whose latest version is unknown is never reported as outdated.
func annotateOutdated(ctx context.Context, checker latestVersionLookup, r *models.DependencyResults) {
	if r == nil || r.Status != models.ScanTypeCompleted || len(r.Dependencies) == 0 {
		return
	}
	if checker == nil || !checker.Enabled() {
		r.OutdatedNote = "Latest-version checks are turned off on this server (DEPENDENCY_OUTDATED_CHECK)."
		return
	}

	if scanner.LimitsOf(ctx).Offline {
		r.OutdatedNote = "Latest versions are not looked up, because the storage zone of this artifact allows no online lookups."
		return
	}

	pkgOf := make([]depversions.Package, len(r.Dependencies))
	eligible := make([]bool, len(r.Dependencies))
	var pkgs []depversions.Package
	limit := checker.MaxLookups()
	limited := false
	for i, d := range r.Dependencies {
		p, ok := depversions.ParsePURL(d.PURL)
		if !ok || d.CurrentVersion == "" || !depversions.Supported(p.Ecosystem) {
			continue
		}
		pkgOf[i], eligible[i] = p, true
		if limit > 0 && len(pkgs) >= limit {
			limited = true
			continue
		}
		pkgs = append(pkgs, p)
	}
	if len(pkgs) == 0 {
		r.OutdatedNote = "No component is from a registry SecureStor can check (npm, PyPI, Maven, Go, Cargo, NuGet, RubyGems)."
		return
	}

	found := checker.LatestMany(ctx, pkgs)
	var lookupFailed, unchecked, notInRegistry, eligibleCount int
	for i := range r.Dependencies {
		if !eligible[i] {
			continue
		}
		eligibleCount++
		res, ok := found[pkgOf[i]]
		switch {
		case !ok:
			unchecked++
		case res.Err != nil:
			lookupFailed++
		case res.NotFound:
			notInRegistry++
		default:
			d := &r.Dependencies[i]
			d.LatestVersion = res.Latest
			r.LatestKnown++
			if kind := depversions.UpdateKind(d.CurrentVersion, res.Latest); kind != "" {
				d.IsOutdated, d.UpdateType = true, kind
				r.OutdatedDependencies++
			}
		}
	}
	r.OutdatedChecked = r.LatestKnown > 0 || notInRegistry > 0
	if lookupFailed > 0 {
		slog.WarnContext(ctx, "dependency latest-version lookups failed", "component", "scan", "failed", lookupFailed, "checked", r.LatestKnown)
	}

	switch {
	case !r.OutdatedChecked && lookupFailed+unchecked > 0:
		r.OutdatedNote = "The package registries could not be reached, so outdated components are unknown."
	case lookupFailed+unchecked > 0 || limited:
		r.OutdatedNote = fmt.Sprintf("Latest version found for %d of %d components; %d could not be checked (registry unreachable, time or lookup limit).",
			r.LatestKnown, eligibleCount, lookupFailed+unchecked)
	case r.LatestKnown < len(r.Dependencies):
		r.OutdatedNote = fmt.Sprintf("Latest version found for %d of %d components; the others are unpublished, private or OS packages.",
			r.LatestKnown, len(r.Dependencies))
	}
}
