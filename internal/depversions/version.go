// Package depversions finds the latest released version of a package in its
// public registry, so dependency scan results can say which components are
// outdated and by how much.
package depversions

import (
	"strconv"
	"strings"
	"unicode"
)

// Update kinds, from the first version segment that differs.
const (
	UpdateMajor = "major"
	UpdateMinor = "minor"
	UpdatePatch = "patch"
	UpdateOther = "other" // a later build or pre-release qualifier only
)

// version is a release split into its numeric core and any qualifier
// (1.2.3-rc.1 -> [1 2 3], "rc.1").
type version struct {
	core []int
	pre  string
}

// parse reads versions of the shapes registries publish: 1.2.3, v1.2.3,
// 1.2.3-beta.1, 1.2.3.Final, 2.0.0rc1 (PEP 440), 1.2.3+build. It reports false
// for anything without a leading number, such as a commit hash or "latest".
func parse(s string) (version, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if i := strings.IndexByte(s, '+'); i >= 0 { // build metadata never orders
		s = s[:i]
	}
	if i := strings.IndexByte(s, '!'); i >= 0 { // PEP 440 epoch: compare the release
		s = s[i+1:]
	}
	var v version
	rest := s
	for {
		j := 0
		for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
			j++
		}
		if j == 0 {
			break
		}
		n, err := strconv.Atoi(rest[:j])
		if err != nil {
			return version{}, false
		}
		v.core = append(v.core, n)
		rest = rest[j:]
		if len(rest) > 1 && rest[0] == '.' && rest[1] >= '0' && rest[1] <= '9' {
			rest = rest[1:]
			continue
		}
		break
	}
	if len(v.core) == 0 {
		return version{}, false
	}
	v.pre = strings.ToLower(strings.TrimLeft(rest, ".-_"))
	return v, true
}

// releaseQualifiers mark a final release, not a pre-release (Maven).
var releaseQualifiers = map[string]bool{"": true, "final": true, "ga": true, "release": true, "re": true}

// IsPrerelease reports whether a version carries a pre-release qualifier
// (alpha, beta, rc, snapshot, dev, ...).
func IsPrerelease(s string) bool {
	v, ok := parse(s)
	if !ok {
		return true
	}
	if releaseQualifiers[v.pre] {
		return false
	}
	// Maven/OSGi style service releases (1.0.0.sp1) and PEP 440 post releases
	// count as releases.
	return !(strings.HasPrefix(v.pre, "post") || strings.HasPrefix(v.pre, "sp") || strings.HasPrefix(v.pre, "jre") || strings.HasPrefix(v.pre, "android"))
}

// Compare orders two versions: -1 when a is older than b, 0 when equal or not
// comparable, 1 when newer. ok is false when either cannot be parsed.
func Compare(a, b string) (cmp int, ok bool) {
	va, okA := parse(a)
	vb, okB := parse(b)
	if !okA || !okB {
		return 0, false
	}
	n := max(len(va.core), len(vb.core))
	for i := 0; i < n; i++ {
		x, y := seg(va.core, i), seg(vb.core, i)
		if x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	return comparePre(va.pre, vb.pre), true
}

func seg(core []int, i int) int {
	if i < len(core) {
		return core[i]
	}
	return 0
}

// comparePre orders qualifiers: a pre-release is older than the release.
func comparePre(a, b string) int {
	ra, rb := !isPreQualifier(a), !isPreQualifier(b)
	switch {
	case a == b:
		return 0
	case ra && rb:
		return 0
	case ra:
		return 1
	case rb:
		return -1
	}
	// Both pre-releases: compare piece by piece, numbers numerically.
	pa, pb := splitQualifier(a), splitQualifier(b)
	for i := 0; i < min(len(pa), len(pb)); i++ {
		if c := compareIdent(pa[i], pb[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(pa) < len(pb):
		return -1
	case len(pa) > len(pb):
		return 1
	}
	return 0
}

func isPreQualifier(q string) bool {
	if releaseQualifiers[q] {
		return false
	}
	for _, p := range []string{"post", "sp", "jre", "android"} {
		if strings.HasPrefix(q, p) {
			return false
		}
	}
	return true
}

func splitQualifier(q string) []string {
	return strings.FieldsFunc(q, func(r rune) bool { return r == '.' || r == '-' || r == '_' || unicode.IsSpace(r) })
}

func compareIdent(a, b string) int {
	na, errA := strconv.Atoi(a)
	nb, errB := strconv.Atoi(b)
	switch {
	case errA == nil && errB == nil:
		if na != nb {
			if na < nb {
				return -1
			}
			return 1
		}
		return 0
	case errA == nil:
		return -1
	case errB == nil:
		return 1
	}
	return strings.Compare(a, b)
}

// UpdateKind says how far current is behind latest: major, minor, patch or
// other, and "" when current is not older (or either cannot be parsed).
func UpdateKind(current, latest string) string {
	cmp, ok := Compare(current, latest)
	if !ok || cmp >= 0 {
		return ""
	}
	vc, _ := parse(current)
	vl, _ := parse(latest)
	for i, kind := range []string{UpdateMajor, UpdateMinor, UpdatePatch} {
		if seg(vc.core, i) != seg(vl.core, i) {
			return kind
		}
	}
	return UpdateOther
}
