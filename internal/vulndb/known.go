package vulndb

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/securestor/securestor/internal/vulndb/semantic"
)

// Known is what the advisories say about one package, for all its versions.
// The zero value knows nothing.
type Known struct {
	ecosystem  string
	advisories []knownAdvisory
}

type knownAdvisory struct {
	id       string
	affected []affected
}

// EcosystemOf is the ecosystem of a repository format, "" if not covered.
func EcosystemOf(format string) string { return purlEcosystems[strings.ToLower(format)] }

// Known reads the advisories of a package. It knows nothing when the database
// is off or has not been downloaded yet.
func (d *DB) Known(ctx context.Context, ecosystem, name string) (Known, error) {
	k := Known{ecosystem: ecosystem}
	if !d.Enabled() || ecosystem == "" || name == "" {
		return k, nil
	}
	rows, err := d.db.QueryContext(ctx, `
		SELECT advisory_id, affected FROM vulndb_affected
		WHERE ecosystem = $1 AND package = $2 ORDER BY advisory_id`, ecosystem, normalizeName(ecosystem, name))
	if err != nil {
		return k, err
	}
	defer rows.Close()
	for rows.Next() {
		var a knownAdvisory
		var raw []byte
		if err := rows.Scan(&a.id, &raw); err != nil {
			return k, err
		}
		if err := json.Unmarshal(raw, &a.affected); err != nil {
			return k, err
		}
		k.advisories = append(k.advisories, a)
	}
	return k, rows.Err()
}

// Malicious returns the advisory that says this version is malware, or "".
func (k Known) Malicious(version string) string {
	for _, a := range k.advisories {
		if !malicious(a.id) {
			continue
		}
		v, err := semantic.Parse(version, k.ecosystem)
		if err != nil || !checkable(version) {
			// Not comparable: only a listed version or a package that is
			// malware as a whole can match
			if wholePackage(a.affected) || listed(a.affected, version) {
				return a.id
			}
			continue
		}
		if hit, _ := affects(a.affected, version, v, k.ecosystem); hit {
			return a.id
		}
	}
	return ""
}

// Fixes reports whether this version is the one that fixes a vulnerability.
func (k Known) Fixes(version string) bool {
	if !checkable(version) {
		return false
	}
	v, err := semantic.Parse(version, k.ecosystem)
	if err != nil {
		return false
	}
	for _, a := range k.advisories {
		if malicious(a.id) {
			continue
		}
		for _, pkg := range a.affected {
			for _, r := range pkg.Ranges {
				for _, e := range r.Events {
					if e.Fixed == "" || !checkable(e.Fixed) {
						continue
					}
					fixed, err := semantic.Parse(e.Fixed, k.ecosystem)
					if err != nil {
						continue
					}
					if c, err := v.Compare(fixed); err == nil && c == 0 {
						return true
					}
				}
			}
		}
	}
	return false
}

func listed(list []affected, version string) bool {
	for _, a := range list {
		for _, v := range a.Versions {
			if v == version {
				return true
			}
		}
	}
	return false
}

// wholePackage reports whether an advisory is about every version there is:
// a package made to attack, not one that was taken over for some versions.
func wholePackage(list []affected) bool {
	for _, a := range list {
		for _, r := range a.Ranges {
			from, ends := false, false
			for _, e := range r.Events {
				from = from || e.Introduced == "0"
				ends = ends || e.Fixed != "" || e.LastAffected != "" || e.Limit != "" && e.Limit != "*"
			}
			if from && !ends {
				return true
			}
		}
	}
	return false
}
