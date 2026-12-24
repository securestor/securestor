package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/depversions"
	"github.com/securestor/securestor/internal/models"
)

type fakeVersions struct {
	enabled bool
	limit   int
	latest  map[string]depversions.Result // by package name
	asked   []depversions.Package
}

func (f *fakeVersions) Enabled() bool   { return f.enabled }
func (f *fakeVersions) MaxLookups() int { return f.limit }
func (f *fakeVersions) LatestMany(_ context.Context, pkgs []depversions.Package) map[depversions.Package]depversions.Result {
	f.asked = append(f.asked, pkgs...)
	out := map[depversions.Package]depversions.Result{}
	for _, p := range pkgs {
		if r, ok := f.latest[p.Name]; ok {
			out[p] = r
		}
	}
	return out
}

func depResults(items ...models.DependencyItem) *models.DependencyResults {
	return &models.DependencyResults{
		ScanCoverage:      models.ScanCoverage{Status: models.ScanTypeCompleted},
		TotalDependencies: len(items),
		Dependencies:      items,
	}
}

func dep(purl, version string) models.DependencyItem {
	p, _ := depversions.ParsePURL(purl)
	return models.DependencyItem{ID: p.Name + "@" + version, Name: p.Name, PURL: purl, CurrentVersion: version}
}

func TestAnnotateOutdated(t *testing.T) {
	r := depResults(
		dep("pkg:npm/lodash@4.17.15", "4.17.15"),
		dep("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "2.14.1"),
		dep("pkg:pypi/django@5.1.4", "5.1.4"),
		dep("pkg:npm/internal-only@1.0.0", "1.0.0"),
		dep("pkg:deb/debian/openssl@3.0.11", "3.0.11"),
		dep("pkg:npm/express", ""),
	)
	f := &fakeVersions{enabled: true, latest: map[string]depversions.Result{
		"lodash":        {Latest: "4.17.21"},
		"log4j-core":    {Latest: "2.24.3"},
		"django":        {Latest: "5.1.4"},
		"internal-only": {NotFound: true},
	}}
	annotateOutdated(context.Background(), f, r)

	if len(f.asked) != 4 {
		t.Fatalf("looked up %d packages, want 4 (no OS packages, no unknown versions)", len(f.asked))
	}
	if !r.OutdatedChecked || r.OutdatedDependencies != 2 || r.LatestKnown != 3 {
		t.Fatalf("checked=%v outdated=%d known=%d", r.OutdatedChecked, r.OutdatedDependencies, r.LatestKnown)
	}
	if d := r.Dependencies[0]; !d.IsOutdated || d.LatestVersion != "4.17.21" || d.UpdateType != depversions.UpdatePatch {
		t.Fatalf("lodash = %+v", d)
	}
	if d := r.Dependencies[1]; !d.IsOutdated || d.UpdateType != depversions.UpdateMinor {
		t.Fatalf("log4j = %+v", d)
	}
	if d := r.Dependencies[2]; d.IsOutdated || d.LatestVersion != "5.1.4" {
		t.Fatalf("current django = %+v", d)
	}
	if d := r.Dependencies[3]; d.IsOutdated || d.LatestVersion != "" {
		t.Fatalf("a package missing from the registry is not outdated: %+v", d)
	}
	if !strings.Contains(r.OutdatedNote, "3 of 6") {
		t.Fatalf("note = %q", r.OutdatedNote)
	}
}

func TestAnnotateOutdatedUnreachableAndLimits(t *testing.T) {
	down := &fakeVersions{enabled: true, latest: map[string]depversions.Result{"lodash": {Err: errors.New("dial tcp: i/o timeout")}}}
	r := depResults(dep("pkg:npm/lodash@4.17.15", "4.17.15"))
	annotateOutdated(context.Background(), down, r)
	if r.OutdatedChecked || r.Dependencies[0].IsOutdated || !strings.Contains(r.OutdatedNote, "could not be reached") {
		t.Fatalf("unreachable registry: %+v", r)
	}

	limited := &fakeVersions{enabled: true, limit: 1, latest: map[string]depversions.Result{"a": {Latest: "2.0.0"}, "b": {Latest: "2.0.0"}}}
	r = depResults(dep("pkg:npm/a@1.0.0", "1.0.0"), dep("pkg:npm/b@1.0.0", "1.0.0"))
	annotateOutdated(context.Background(), limited, r)
	if len(limited.asked) != 1 || limited.asked[0].Name != "a" || r.OutdatedDependencies != 1 {
		t.Fatalf("limit: asked %+v, outdated %d", limited.asked, r.OutdatedDependencies)
	}
	if !strings.Contains(r.OutdatedNote, "1 could not be checked") {
		t.Fatalf("note = %q", r.OutdatedNote)
	}

	off := &fakeVersions{enabled: false}
	r = depResults(dep("pkg:npm/a@1.0.0", "1.0.0"))
	annotateOutdated(context.Background(), off, r)
	if r.OutdatedChecked || len(off.asked) != 0 || !strings.Contains(r.OutdatedNote, "turned off") {
		t.Fatalf("disabled: %+v", r)
	}
	annotateOutdated(context.Background(), nil, depResults()) // nothing to do, no panic
}
