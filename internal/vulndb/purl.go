package vulndb

import (
	"net/url"
	"regexp"
	"strings"
)

// Package is a package version to look up.
type Package struct {
	Ecosystem string
	Name      string
	Version   string
}

var purlEcosystems = map[string]string{
	"npm": "npm", "maven": "Maven", "pypi": "PyPI", "golang": "Go", "cargo": "crates.io",
	"nuget": "NuGet", "gem": "RubyGems", "composer": "Packagist",
}

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// normalizeName gives a package the one spelling its registry treats as equal.
func normalizeName(ecosystem, name string) string {
	switch ecosystem {
	case "PyPI":
		return pypiSeparators.ReplaceAllString(strings.ToLower(name), "-")
	case "NuGet", "Packagist":
		return strings.ToLower(name)
	}
	return name
}

// ParsePURL reads a package URL (pkg:type/namespace/name@version?qualifiers#subpath).
// ok is false for ecosystems the database does not cover.
func ParsePURL(purl string) (p Package, ok bool) {
	rest, isPURL := strings.CutPrefix(purl, "pkg:")
	if !isPURL {
		return p, false
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	kind, rest, _ := strings.Cut(strings.TrimLeft(rest, "/"), "/")
	p.Ecosystem = purlEcosystems[strings.ToLower(kind)]
	if p.Ecosystem == "" {
		return p, false
	}
	// "@" starts the version, unless it begins the name: npm scopes are not always escaped
	if at := strings.LastIndex(rest, "@"); at > 0 && !strings.Contains(rest[at:], "/") {
		version, err := url.PathUnescape(rest[at+1:])
		if err != nil {
			return p, false
		}
		p.Version, rest = version, rest[:at]
	}
	name, err := url.PathUnescape(strings.Trim(rest, "/"))
	if err != nil || name == "" {
		return p, false
	}
	switch p.Ecosystem {
	case "Maven":
		if i := strings.LastIndex(name, "/"); i > 0 {
			name = name[:i] + ":" + name[i+1:]
		}
	case "Go":
		if name == "stdlib" {
			p.Version = strings.TrimPrefix(p.Version, "go")
		}
	}
	p.Name = normalizeName(p.Ecosystem, name)
	return p, true
}
