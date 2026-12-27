package vulndb

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/vulndb/semantic"
)

const maxVersionLength = 256

// Match is an advisory that affects a package version.
type Match struct {
	AdvisoryID string
	Aliases    []string
	Summary    string
	Severity   string
	CVSS       string
	Published  time.Time
	FixedIn    string // the first fixed version after this one, if known
	// WholePackage: the advisory is about every version of the package.
	WholePackage bool
}

// Result is what the database says about a package version.
type Result struct {
	Package
	// Checked is false when the version cannot be compared, or the ecosystem
	// has not been downloaded.
	Checked bool
	Matches []Match
	// Others are advisories and aliases for other versions of the package.
	Others []string
}

// Match looks packages up. Results are in the order of packages.
func (d *DB) Match(ctx context.Context, packages []Package) ([]Result, error) {
	sources, err := d.Sources(ctx)
	if err != nil {
		return nil, err
	}
	ready := map[string]bool{}
	for _, s := range sources {
		ready[s.Ecosystem] = s.LastSuccess != nil
	}
	results := make([]Result, len(packages))
	versions := make([]semantic.Version, len(packages))
	at := map[packageKey][]int{}
	var ecosystems, names []string
	for i, p := range packages {
		p.Name = normalizeName(p.Ecosystem, p.Name)
		results[i].Package = p
		if !ready[p.Ecosystem] || !checkable(p.Version) {
			continue
		}
		v, err := semantic.Parse(p.Version, p.Ecosystem)
		if err != nil {
			continue
		}
		results[i].Checked, versions[i] = true, v
		key := packageKey{p.Ecosystem, p.Name}
		if at[key] == nil {
			ecosystems, names = append(ecosystems, p.Ecosystem), append(names, p.Name)
		}
		at[key] = append(at[key], i)
	}
	if len(names) == 0 {
		return results, nil
	}

	rows, err := d.db.QueryContext(ctx, `
		SELECT f.ecosystem, f.package, f.affected, a.advisory_id, a.aliases, a.summary, a.severity, a.cvss_vector,
			COALESCE(a.published, a.modified)
		FROM unnest($1::text[], $2::text[]) AS q(ecosystem, package)
		JOIN vulndb_affected f ON f.ecosystem = q.ecosystem AND f.package = q.package
		JOIN vulndb_advisories a ON a.advisory_id = f.advisory_id
		ORDER BY a.advisory_id`, pq.Array(ecosystems), pq.Array(names))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key packageKey
		var raw []byte
		var m Match
		if err := rows.Scan(&key.ecosystem, &key.name, &raw, &m.AdvisoryID, pq.Array(&m.Aliases), &m.Summary, &m.Severity, &m.CVSS, &m.Published); err != nil {
			return nil, err
		}
		var list []affected
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, err
		}
		for _, i := range at[key] {
			if hit, fixed := affects(list, packages[i].Version, versions[i], key.ecosystem); hit {
				m := m
				m.FixedIn = fixed
				m.WholePackage = wholePackage(list)
				results[i].Matches = append(results[i].Matches, m)
			} else {
				results[i].Others = append(append(results[i].Others, m.AdvisoryID), m.Aliases...)
			}
		}
	}
	return results, rows.Err()
}

// checkable refuses text that is no version, such as an unresolved Maven
// property: comparing it would give an answer, but a meaningless one.
func checkable(version string) bool {
	return len(version) <= maxVersionLength && strings.ContainsAny(version, "0123456789") && !strings.ContainsAny(version, "${} ")
}

// affects evaluates an advisory as the OSV schema describes.
func affects(list []affected, version string, v semantic.Version, ecosystem string) (hit bool, fixed string) {
	for _, a := range list {
		for _, listed := range a.Versions {
			if listed == version || strings.TrimPrefix(listed, "v") == strings.TrimPrefix(version, "v") {
				hit = true
				break
			}
		}
		for _, r := range a.Ranges {
			inRange, next := r.contains(v, ecosystem)
			hit = hit || inRange
			if inRange && fixed == "" {
				fixed = next
			}
		}
	}
	return hit, fixed
}

var errBadEvent = errors.New("version in the advisory cannot be read")

// contains also gives the end of the range, if that is a fixed version.
func (r versionRange) contains(v semantic.Version, ecosystem string) (in bool, fixed string) {
	type point struct {
		at   semantic.Version // nil: before every version
		text string
		kind int // at the same version: ends first, then a new start
	}
	const ends, endsAfter, starts = 0, 1, 2
	var points []point
	add := func(text string, kind int) error {
		p := point{text: text, kind: kind}
		if text != "0" || kind != starts {
			if len(text) > maxVersionLength {
				return errBadEvent
			}
			at, err := semantic.Parse(text, ecosystem)
			if err != nil {
				return errBadEvent
			}
			p.at = at
		}
		points = append(points, p)
		return nil
	}
	for _, e := range r.Events {
		var err error
		switch {
		case e.Introduced != "":
			err = add(e.Introduced, starts)
		case e.Fixed != "":
			err = add(e.Fixed, ends)
		case e.LastAffected != "":
			err = add(e.LastAffected, endsAfter)
		case e.Limit != "" && e.Limit != "*":
			err = add(e.Limit, ends)
		}
		if err != nil {
			return false, ""
		}
	}
	compare := func(a, b semantic.Version) int {
		switch {
		case a == nil && b == nil:
			return 0
		case a == nil:
			return -1
		case b == nil:
			return 1
		}
		c, _ := a.Compare(b) // same ecosystem: cannot fail
		return c
	}
	sort.SliceStable(points, func(i, j int) bool {
		if c := compare(points[i].at, points[j].at); c != 0 {
			return c < 0
		}
		return points[i].kind < points[j].kind
	})
	for _, p := range points {
		c := compare(v, p.at)
		if p.kind == starts && c >= 0 {
			in = true
		} else if p.kind == ends && c >= 0 || p.kind == endsAfter && c > 0 {
			in = false
		} else if c < 0 && in {
			if p.kind == ends {
				fixed = p.text
			}
			break
		}
	}
	return in, fixed
}
