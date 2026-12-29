package vulndb

import (
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/vulndb/semantic"
)

const (
	maxRecordBytes = 32 << 20
	maxNameLength  = 500
)

// advisoryID also keeps IDs from a feed safe to use in a URL or a path.
var advisoryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)

// record is an OSV record (https://ossf.github.io/osv-schema/), the parts used.
type record struct {
	ID        string     `json:"id"`
	Modified  time.Time  `json:"modified"`
	Published *time.Time `json:"published"`
	Withdrawn *time.Time `json:"withdrawn"`
	Aliases   []string   `json:"aliases"`
	Summary   string     `json:"summary"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Database json.RawMessage `json:"database_specific"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		affected
	} `json:"affected"`
}

// affected says which versions of a package are vulnerable: those listed, and
// those in the ranges.
type affected struct {
	Ranges   []versionRange `json:"ranges,omitempty"`
	Versions []string       `json:"versions,omitempty"`
}

type versionRange struct {
	Type   string  `json:"type"`
	Events []event `json:"events"`
}

type event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

type packageKey struct{ ecosystem, name string }

func parseRecord(r io.Reader) (*record, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxRecordBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRecordBytes {
		return nil, errors.New("record too large")
	}
	var rec record
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, err
	}
	if !advisoryID.MatchString(rec.ID) || rec.Modified.IsZero() {
		return nil, errors.New("record without a valid id or date")
	}
	// Postgres stores no NUL characters
	rec.Summary = strings.ReplaceAll(rec.Summary, "\x00", "")
	for i, a := range rec.Aliases {
		rec.Aliases[i] = strings.ReplaceAll(a, "\x00", "")
	}
	return &rec, nil
}

// packages groups what the record says by package. Ranges of commits are left
// out: packages have versions.
func (r *record) packages() map[packageKey][]affected {
	out := map[packageKey][]affected{}
	if r.Withdrawn != nil {
		return out
	}
	for _, a := range r.Affected {
		eco, _, _ := strings.Cut(a.Package.Ecosystem, ":") // "Maven:https://..." names a registry
		if !supported(eco) || a.Package.Name == "" || len(a.Package.Name) > maxNameLength {
			continue
		}
		if strings.ContainsRune(a.Package.Name, 0) {
			continue
		}
		var keep affected
		for _, vr := range a.Ranges {
			if vr.Type == "SEMVER" || vr.Type == "ECOSYSTEM" {
				keep.Ranges = append(keep.Ranges, vr)
			}
		}
		// OSV often lists every version of a range as well: keep the others
		for _, v := range a.Versions {
			if !strings.ContainsRune(v, 0) && !inRanges(keep.Ranges, v, eco) {
				keep.Versions = append(keep.Versions, v)
			}
		}
		if len(keep.Ranges)+len(keep.Versions) == 0 {
			continue
		}
		key := packageKey{eco, normalizeName(eco, a.Package.Name)}
		out[key] = append(out[key], keep)
	}
	return out
}

func inRanges(ranges []versionRange, version, ecosystem string) bool {
	if len(ranges) == 0 || !checkable(version) {
		return false
	}
	v, err := semantic.Parse(version, ecosystem)
	if err != nil {
		return false
	}
	for _, r := range ranges {
		if in, _ := r.contains(v, ecosystem); in {
			return true
		}
	}
	return false
}

func supported(ecosystem string) bool {
	for _, e := range Ecosystems {
		if e == ecosystem {
			return true
		}
	}
	return false
}

// severity is the advisory database's own rating, in the scanners' words.
func (r *record) severity() string {
	var d struct {
		Severity string `json:"severity"`
	}
	_ = json.Unmarshal(r.Database, &d) // free-form: other shapes have no rating
	switch s := strings.ToUpper(d.Severity); s {
	case "MODERATE":
		return "MEDIUM"
	case "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return s
	}
	return ""
}

// cvss is the vector of the newest CVSS version that starts with prefix.
func (r *record) cvss(prefix string) string {
	best := ""
	for _, s := range r.Severity {
		if strings.HasPrefix(s.Type, "CVSS_V") && strings.HasPrefix(s.Score, prefix) && s.Score > best { // "CVSS:4.0/…" > "CVSS:3.1/…"
			best = s.Score
		}
	}
	return best
}

func malicious(id string) bool { return strings.HasPrefix(id, "MAL-") }
