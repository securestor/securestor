package vulndb

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/sbom"
)

// ScannerFindings are the package vulnerabilities one scanner reported.
type ScannerFindings struct {
	Scanner  string
	Findings []ScannerFinding
}

// ScannerFinding names a vulnerability by its ID, its CVE, or both.
type ScannerFinding struct {
	ID, CVE, Package, Version string
}

// Why only one side found something.
const (
	ReasonMalicious    = "malicious_package" // blocks the download
	ReasonNewer        = "newer_advisory"    // published after the scanners' data
	ReasonMissed       = "not_reported"
	ReasonNotInOSV     = "not_in_osv"
	ReasonOtherVersion = "other_versions" // OSV says this version is not affected
)

// Difference is a vulnerability only one side found, or a malicious package
// (whoever found it): the download gate reads those from here.
type Difference struct {
	IDs      []string `json:"ids"`
	Package  string   `json:"package"`
	Version  string   `json:"version"`
	Scanners []string `json:"scanners,omitempty"` // empty: only the database
	Reason   string   `json:"reason"`
	// WholePackage: a malicious package of which every version is malware.
	WholePackage bool `json:"whole_package,omitempty"`
}

// ScannerScore compares one scanner with the database and the other scanners.
type ScannerScore struct {
	Found      int `json:"found"`
	InDatabase int `json:"in_database"`
	OnlyThis   int `json:"only_this"` // neither the database nor another scanner has it
}

// Comparison sets the database's findings for a scan beside the scanners'.
// Only packages the database can check count, on both sides.
type Comparison struct {
	Packages     int                     `json:"packages"`
	Unchecked    int                     `json:"unchecked"`
	Both         int                     `json:"both"`
	DatabaseOnly int                     `json:"database_only"`
	ScannersOnly int                     `json:"scanners_only"`
	Scanners     map[string]ScannerScore `json:"scanners"`
	Differences  []Difference            `json:"differences"`
}

const maxDifferences = 200

// finding is a vulnerability in one package, under all its IDs.
type finding struct {
	pkg       int
	ids       map[string]bool
	inDB      bool
	published time.Time
	scanners  map[string]bool
	malicious bool
	whole     bool // malicious in every version
}

// findings merges reports of the same vulnerability in the same package,
// also when only a third report shows that two IDs belong together.
type findings struct {
	list []*finding
	at   map[string]*finding // "<package index> <id>"
}

func (f *findings) add(pkg int, ids []string) *finding {
	into := &finding{pkg: pkg, ids: map[string]bool{}, scanners: map[string]bool{}}
	key := func(id string) string { return strconv.Itoa(pkg) + " " + id }
	for _, id := range ids {
		if id == "" {
			continue
		}
		into.ids[id] = true
		old := f.at[key(id)]
		if old == nil || old == into {
			continue
		}
		for id := range old.ids {
			into.ids[id] = true
		}
		for s := range old.scanners {
			into.scanners[s] = true
		}
		into.inDB = into.inDB || old.inDB
		into.malicious = into.malicious || old.malicious
		into.whole = into.whole || old.whole
		if into.published.IsZero() || !old.published.IsZero() && old.published.Before(into.published) {
			into.published = old.published
		}
		old.ids = nil // absorbed
		for id := range into.ids {
			f.at[key(id)] = into
		}
	}
	for id := range into.ids {
		f.at[key(id)] = into
	}
	f.list = append(f.list, into)
	return into
}

// compare is the part of Compare that needs no database.
func compare(results []Result, names []string, scanners []ScannerFindings, scannerData time.Time) Comparison {
	c := Comparison{Scanners: map[string]ScannerScore{}, Differences: []Difference{}}
	all := &findings{at: map[string]*finding{}}
	index := map[[2]string]int{} // name and version, as a scanner may write them
	others := map[int]map[string]bool{}
	for i, r := range results {
		if !r.Checked {
			c.Unchecked++
			continue
		}
		c.Packages++
		for _, name := range []string{r.Name, names[i], shortName(r.Package)} {
			for _, n := range []string{name, normalizeName(r.Ecosystem, name)} {
				key := [2]string{n, plainVersion(r.Version)}
				if _, taken := index[key]; !taken {
					index[key] = i
				}
			}
		}
		for _, m := range r.Matches {
			f := all.add(i, append([]string{m.AdvisoryID}, m.Aliases...))
			f.inDB = true
			if malicious(m.AdvisoryID) {
				f.whole = m.WholePackage && (!f.malicious || f.whole) // one that names this version wins
				f.malicious = true
			}
			if f.published.IsZero() || m.Published.Before(f.published) {
				f.published = m.Published
			}
		}
		others[i] = map[string]bool{}
		for _, id := range r.Others {
			others[i][id] = true
		}
	}
	for _, s := range scanners {
		for _, v := range s.Findings {
			i, known := index[[2]string{v.Package, plainVersion(v.Version)}]
			if known && (v.ID != "" || v.CVE != "") {
				all.add(i, []string{v.ID, v.CVE}).scanners[s.Scanner] = true
			}
		}
	}

	for _, f := range all.list {
		if f.ids == nil {
			continue
		}
		for name := range f.scanners {
			score := c.Scanners[name]
			score.Found++
			if f.inDB {
				score.InDatabase++
			} else if len(f.scanners) == 1 {
				score.OnlyThis++
			}
			c.Scanners[name] = score
		}
		if f.inDB && len(f.scanners) > 0 {
			c.Both++
			if !f.malicious {
				continue
			}
		}
		d := Difference{IDs: keys(f.ids), Package: results[f.pkg].Name, Version: results[f.pkg].Version, Scanners: keys(f.scanners)}
		if f.malicious {
			d.Reason, d.WholePackage = ReasonMalicious, f.whole
			if len(f.scanners) == 0 {
				c.DatabaseOnly++
			}
		} else if f.inDB {
			c.DatabaseOnly++
			d.Reason = ReasonMissed
			if !scannerData.IsZero() && f.published.After(scannerData) {
				d.Reason = ReasonNewer
			}
		} else {
			c.ScannersOnly++
			d.Reason = ReasonNotInOSV
			for id := range f.ids {
				if others[f.pkg][id] {
					d.Reason = ReasonOtherVersion
				}
			}
		}
		c.Differences = append(c.Differences, d)
	}
	sort.Slice(c.Differences, func(i, j int) bool {
		a, b := c.Differences[i], c.Differences[j]
		if am, bm := a.Reason == ReasonMalicious, b.Reason == ReasonMalicious; am != bm {
			return am // never cut off below
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return strings.Join(a.IDs, " ") < strings.Join(b.IDs, " ")
	})
	if len(c.Differences) > maxDifferences {
		c.Differences = c.Differences[:maxDifferences]
	}
	return c
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// shortName is what scanners call a Maven package: its artifact ID.
func shortName(p Package) string {
	if p.Ecosystem == "Maven" {
		return p.Name[strings.LastIndex(p.Name, ":")+1:]
	}
	return p.Name
}

func plainVersion(v string) string {
	return strings.TrimPrefix(strings.TrimPrefix(v, "go"), "v")
}

// Compare matches the SBOM's packages and stores how that differs from what
// the scanners found. scannerData is the age of the scanners' own database.
// Components the database does not cover are left out.
func (d *DB) Compare(ctx context.Context, tenantID, artifactID, scanID uuid.UUID, components []sbom.Component, scanners []ScannerFindings, scannerData time.Time) (*Comparison, error) {
	var packages []Package
	var names []string
	for _, c := range components {
		p, ok := ParsePURL(c.PURL)
		if !ok {
			continue
		}
		if p.Version == "" {
			p.Version = c.Version
		}
		packages, names = append(packages, p), append(names, c.Name)
	}
	if len(packages) == 0 {
		return nil, nil
	}
	results, err := d.Match(ctx, packages)
	if err != nil {
		return nil, err
	}
	c := compare(results, names, scanners, scannerData)
	scores, err := json.Marshal(c.Scanners)
	if err != nil {
		return nil, err
	}
	differences, err := json.Marshal(c.Differences)
	if err != nil {
		return nil, err
	}
	_, err = d.db.ExecContext(ctx, `
		INSERT INTO vulndb_comparisons (artifact_id, tenant_id, scan_id, compared_at, packages, unchecked, both_found, database_only, scanners_only, scanners, differences)
		VALUES ($1, $2, $3, NOW(), $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (artifact_id) DO UPDATE SET scan_id = EXCLUDED.scan_id, compared_at = EXCLUDED.compared_at, packages = EXCLUDED.packages,
			unchecked = EXCLUDED.unchecked, both_found = EXCLUDED.both_found, database_only = EXCLUDED.database_only,
			scanners_only = EXCLUDED.scanners_only, scanners = EXCLUDED.scanners, differences = EXCLUDED.differences`,
		artifactID, tenantID, scanID, c.Packages, c.Unchecked, c.Both, c.DatabaseOnly, c.ScannersOnly, string(scores), string(differences))
	return &c, err
}

// Summary adds up the comparisons of a tenant's artifacts.
type Summary struct {
	Artifacts    int                     `json:"artifacts"`
	Packages     int                     `json:"packages"`
	Unchecked    int                     `json:"unchecked"`
	Both         int                     `json:"both"`
	DatabaseOnly int                     `json:"database_only"`
	ScannersOnly int                     `json:"scanners_only"`
	Scanners     map[string]ScannerScore `json:"scanners"`
	Reasons      map[string]int          `json:"reasons"`
}

// Summary reads the totals for tenantID.
func (d *DB) Summary(ctx context.Context, tenantID uuid.UUID) (Summary, error) {
	s := Summary{Scanners: map[string]ScannerScore{}, Reasons: map[string]int{}}
	err := d.db.QueryRowContext(ctx, `
		SELECT count(*), COALESCE(sum(packages), 0), COALESCE(sum(unchecked), 0), COALESCE(sum(both_found), 0),
			COALESCE(sum(database_only), 0), COALESCE(sum(scanners_only), 0)
		FROM vulndb_comparisons WHERE tenant_id = $1`, tenantID).
		Scan(&s.Artifacts, &s.Packages, &s.Unchecked, &s.Both, &s.DatabaseOnly, &s.ScannersOnly)
	if err != nil {
		return s, err
	}
	rows, err := d.db.QueryContext(ctx, `
		SELECT e.key, sum((e.value->>'found')::int), sum((e.value->>'in_database')::int), sum((e.value->>'only_this')::int)
		FROM vulndb_comparisons c, jsonb_each(c.scanners) e WHERE c.tenant_id = $1 GROUP BY e.key`, tenantID)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var score ScannerScore
		if err := rows.Scan(&name, &score.Found, &score.InDatabase, &score.OnlyThis); err != nil {
			return s, err
		}
		s.Scanners[name] = score
	}
	if err := rows.Err(); err != nil {
		return s, err
	}
	reasons, err := d.db.QueryContext(ctx, `
		SELECT x->>'reason', count(*) FROM vulndb_comparisons c, jsonb_array_elements(c.differences) x
		WHERE c.tenant_id = $1 GROUP BY 1`, tenantID)
	if err != nil {
		return s, err
	}
	defer reasons.Close()
	for reasons.Next() {
		var reason string
		var n int
		if err := reasons.Scan(&reason, &n); err != nil {
			return s, err
		}
		s.Reasons[reason] = n
	}
	return s, reasons.Err()
}

// ArtifactComparison is the latest comparison of one artifact.
type ArtifactComparison struct {
	ArtifactID uuid.UUID `json:"artifact_id"`
	Name       string    `json:"name"`
	Version    string    `json:"version"`
	Type       string    `json:"type"`
	ScanID     uuid.UUID `json:"scan_id"`
	ComparedAt time.Time `json:"compared_at"`
	Comparison
}

// Comparisons lists a tenant's comparisons that differ, most differences first.
func (d *DB) Comparisons(ctx context.Context, tenantID uuid.UUID, limit int) ([]ArtifactComparison, error) {
	rows, err := d.db.QueryContext(ctx, `
		SELECT c.artifact_id, a.name, a.version, a.type, c.scan_id, c.compared_at, c.packages, c.unchecked,
			c.both_found, c.database_only, c.scanners_only, c.scanners, c.differences
		FROM vulndb_comparisons c JOIN artifacts a ON a.artifact_id = c.artifact_id AND a.tenant_id = c.tenant_id
		WHERE c.tenant_id = $1 AND c.database_only + c.scanners_only > 0
		ORDER BY c.database_only + c.scanners_only DESC, c.artifact_id LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ArtifactComparison{}
	for rows.Next() {
		var a ArtifactComparison
		var scores, differences []byte
		if err := rows.Scan(&a.ArtifactID, &a.Name, &a.Version, &a.Type, &a.ScanID, &a.ComparedAt, &a.Packages, &a.Unchecked,
			&a.Both, &a.DatabaseOnly, &a.ScannersOnly, &scores, &differences); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(scores, &a.Scanners); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(differences, &a.Differences); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
