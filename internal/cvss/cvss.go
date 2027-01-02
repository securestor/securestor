// Package cvss works out the score of a CVSS vector.
package cvss

import (
	"strings"

	gocvss20 "github.com/pandatix/go-cvss/20"
	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"
)

// Score returns the base score of a CVSS 2, 3.0, 3.1 or 4.0 vector, or 0 if it
// is not a valid one.
func Score(vector string) float64 {
	vector = strings.TrimSpace(vector)
	switch {
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		if v, err := gocvss40.ParseVector(vector); err == nil {
			return v.Score()
		}
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		if v, err := gocvss31.ParseVector(vector); err == nil {
			return v.BaseScore()
		}
	case strings.HasPrefix(vector, "CVSS:3.0/"):
		if v, err := gocvss30.ParseVector(vector); err == nil {
			return v.BaseScore()
		}
	default:
		if v, err := gocvss20.ParseVector(strings.Trim(vector, "()")); err == nil {
			return v.BaseScore()
		}
	}
	return 0
}

// Rank orders the versions of CVSS when a vulnerability has more than one
// score. Version 3 comes first: nearly every source has it, so the scores in a
// list can be compared. Then 4, then 2. version is "3.1", or a whole vector.
func Rank(version string) int {
	switch v := strings.TrimPrefix(strings.TrimSpace(version), "CVSS:"); {
	case strings.HasPrefix(v, "3"):
		return 3
	case strings.HasPrefix(v, "4"):
		return 2
	case v != "":
		return 1
	}
	return 0
}

// Best returns the score to show for a vulnerability with several vectors: of
// the version that Rank puts first, the highest.
func Best(vectors ...string) float64 {
	rank, best := 0, 0.0
	for _, v := range vectors {
		if score, r := Score(v), Rank(v); score > 0 && (r > rank || r == rank && score > best) {
			rank, best = r, score
		}
	}
	return best
}

// Severity is the rating that CVSS 3 and 4 give a score, in the scanners'
// words; "" for 0.
func Severity(score float64) string {
	switch {
	case score >= 9:
		return "CRITICAL"
	case score >= 7:
		return "HIGH"
	case score >= 4:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	}
	return ""
}
