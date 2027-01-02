package scanner

import (
	"encoding/json"
	"maps"
	"slices"

	"github.com/securestor/securestor/internal/cvss"
)

// grypeCVSS is a score in Grype's output.
type grypeCVSS struct {
	Type    string `json:"type"` // Primary: from the vulnerability's own source
	Version string `json:"version"`
	Vector  string `json:"vector"`
	Metrics struct {
		BaseScore float64 `json:"baseScore"`
	} `json:"metrics"`
}

// grypeRelated is the same vulnerability in another source, usually NVD.
type grypeRelated struct {
	ID         string      `json:"id"`
	DataSource string      `json:"dataSource"`
	CVSS       []grypeCVSS `json:"cvss"`
}

// grypeScore returns the score of a match: its own, or else the one that
// another source gives the same CVE. Linux distributions often have none.
func grypeScore(own []grypeCVSS, cve string, related []grypeRelated) float64 {
	if score := bestGrypeCVSS(own); score > 0 || cve == "" {
		return score
	}
	for _, r := range related {
		if ExtractCVE(r.ID) == cve {
			if score := bestGrypeCVSS(r.CVSS); score > 0 {
				return score
			}
		}
	}
	return 0
}

func bestGrypeCVSS(list []grypeCVSS) float64 {
	rank, best := 0, 0.0
	for _, c := range list {
		score := c.Metrics.BaseScore
		if score <= 0 {
			score = cvss.Score(c.Vector)
		}
		version := c.Version
		if version == "" {
			version = c.Vector
		}
		r := 2 * cvss.Rank(version)
		if c.Type == "Primary" {
			r++
		}
		if score > 0 && (r > rank || r == rank && score > best) {
			rank, best = r, score
		}
	}
	return best
}

// trivyCVSS is the rating of one source in Trivy's output.
type trivyCVSS struct {
	V2Score  float64 `json:"V2Score"`
	V3Score  float64 `json:"V3Score"`
	V40Score float64 `json:"V40Score"`
}

// trivyScore returns the CVSS 3 score, else 4, else 2; of each, NVD's, then
// GitHub's, then that of the next source by name.
func trivyScore(sources map[string]trivyCVSS) float64 {
	names := append([]string{"nvd", "ghsa"}, slices.Sorted(maps.Keys(sources))...)
	for _, score := range []func(trivyCVSS) float64{
		func(c trivyCVSS) float64 { return c.V3Score },
		func(c trivyCVSS) float64 { return c.V40Score },
		func(c trivyCVSS) float64 { return c.V2Score },
	} {
		for _, name := range names {
			if s := score(sources[name]); s > 0 {
				return s
			}
		}
	}
	return 0
}

// osvRating returns the severity and score of an OSV advisory: the severity
// its database states, or else the one of the score. Without either it stays
// at medium, so that the finding is not overlooked.
func osvRating(v OSVVulnerability) (severity string, score float64) {
	vectors := make([]string, 0, len(v.Severity))
	for _, s := range v.Severity {
		vectors = append(vectors, s.Score)
	}
	score = cvss.Best(vectors...)
	var stated struct {
		Severity string `json:"severity"`
	}
	_ = json.Unmarshal(v.DatabaseSpecific, &stated) // free-form: other shapes state none
	if severity = normalizeSeverity(stated.Severity); severity == "UNKNOWN" {
		severity = cvss.Severity(score)
	}
	if severity == "" {
		severity = "MEDIUM"
	}
	return severity, score
}
