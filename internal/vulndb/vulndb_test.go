package vulndb

import (
	"strings"
	"testing"
	"time"

	"github.com/securestor/securestor/internal/vulndb/semantic"
)

func TestParsePURL(t *testing.T) {
	for purl, want := range map[string]Package{
		"pkg:npm/lodash@4.17.21":                                            {"npm", "lodash", "4.17.21"},
		"pkg:npm/%40babel/traverse@7.23.0":                                  {"npm", "@babel/traverse", "7.23.0"},
		"pkg:npm/@babel/traverse@7.23.0":                                    {"npm", "@babel/traverse", "7.23.0"},
		"pkg:npm/@babel/traverse":                                           {"npm", "@babel/traverse", ""},
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar":     {"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"},
		"pkg:pypi/Flask_Login@0.6.0":                                        {"PyPI", "flask-login", "0.6.0"},
		"pkg:golang/github.com/docker/docker@v27.3.1%2Bincompatible#client": {"Go", "github.com/docker/docker", "v27.3.1+incompatible"},
		"pkg:golang/stdlib@go1.24.1":                                        {"Go", "stdlib", "1.24.1"},
		"pkg:cargo/tokio@1.0.0":                                             {"crates.io", "tokio", "1.0.0"},
		"pkg:nuget/Newtonsoft.Json@12.0.1":                                  {"NuGet", "newtonsoft.json", "12.0.1"},
		"pkg:gem/rails@7.0.0":                                               {"RubyGems", "rails", "7.0.0"},
		"pkg:composer/Laravel/Framework@v9.0.0":                             {"Packagist", "laravel/framework", "v9.0.0"},
	} {
		if got, ok := ParsePURL(purl); !ok || got != want {
			t.Errorf("%s: %+v %v", purl, got, ok)
		}
	}
	for _, purl := range []string{"", "lodash", "pkg:deb/debian/curl@7", "pkg:npm/", "pkg:npm/a%zz@1", "pkg:generic/x@1"} {
		if got, ok := ParsePURL(purl); ok {
			t.Errorf("%q accepted: %+v", purl, got)
		}
	}
}

func TestAffects(t *testing.T) {
	r := func(kind string, events ...event) affected {
		return affected{Ranges: []versionRange{{Type: kind, Events: events}}}
	}
	for _, tc := range []struct {
		name, eco, version string
		a                  affected
		hit                bool
		fixed              string
	}{
		{"before the fix", "npm", "4.17.20", r("SEMVER", event{Introduced: "0"}, event{Fixed: "4.17.21"}), true, "4.17.21"},
		{"the fix", "npm", "4.17.21", r("SEMVER", event{Introduced: "0"}, event{Fixed: "4.17.21"}), false, ""},
		{"a prerelease of the fix", "npm", "4.17.21-rc.1", r("SEMVER", event{Introduced: "0"}, event{Fixed: "4.17.21"}), true, "4.17.21"},
		{"numbers, not text", "npm", "10.0.0", r("SEMVER", event{Introduced: "9.0.0"}, event{Fixed: "11.0.0"}), true, "11.0.0"},
		{"before it began", "npm", "1.0.0", r("SEMVER", event{Introduced: "2.0.0"}, event{Fixed: "3.0.0"}), false, ""},
		{"never fixed", "npm", "99.0.0", r("SEMVER", event{Introduced: "0"}), true, ""},
		{"last affected", "Maven", "2.0", r("ECOSYSTEM", event{Introduced: "1.0"}, event{LastAffected: "2.0"}), true, ""},
		{"after the last affected", "Maven", "2.0.1", r("ECOSYSTEM", event{Introduced: "1.0"}, event{LastAffected: "2.0"}), false, ""},
		{"second of two ranges, events unsorted", "Go", "v2.1.0", r("SEMVER", event{Fixed: "2.2.0"}, event{Introduced: "2.0.0"}, event{Fixed: "1.5.0"}, event{Introduced: "0"}), true, "2.2.0"},
		{"between two ranges", "Go", "v1.6.0", r("SEMVER", event{Introduced: "0"}, event{Fixed: "1.5.0"}, event{Introduced: "2.0.0"}), false, ""},
		{"maven qualifier", "Maven", "2.0-beta9", r("ECOSYSTEM", event{Introduced: "2.0-beta9"}, event{Fixed: "2.15.0"}), true, "2.15.0"},
		{"python prerelease", "PyPI", "2.0rc1", r("ECOSYSTEM", event{Introduced: "0"}, event{Fixed: "2.0"}), true, "2.0"},
		{"listed version", "npm", "1.2.3", affected{Versions: []string{"1.2.3"}}, true, ""},
		{"version not listed", "npm", "1.2.4", affected{Versions: []string{"1.2.3"}}, false, ""},
		{"listed with a v", "Packagist", "1.2.3", affected{Versions: []string{"v1.2.3"}}, true, ""},
		{"unreadable event", "PyPI", "1.0", r("ECOSYSTEM", event{Introduced: "0"}, event{Fixed: "not a version"}), false, ""},
	} {
		v, err := semantic.Parse(tc.version, tc.eco)
		if err != nil {
			t.Fatal(err)
		}
		if hit, fixed := affects([]affected{tc.a}, tc.version, v, tc.eco); hit != tc.hit || fixed != tc.fixed {
			t.Errorf("%s: %v %q", tc.name, hit, fixed)
		}
	}
	for v, want := range map[string]bool{"1.0": true, "": false, "${project.version}": false, "unspecified": false, strings.Repeat("1", 300): false} {
		if checkable(v) != want {
			t.Errorf("checkable(%.20q) = %v", v, !want)
		}
	}
}

func TestParseRecord(t *testing.T) {
	r, err := parseRecord(strings.NewReader(`{"id":"GHSA-x","modified":"2026-01-02T03:04:05Z","summary":"a\u0000b","details":"\\u0000` + "`" + `",
		"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N"},{"type":"CVSS_V4","score":"CVSS:4.0/AV:N"}],
		"database_specific":{"severity":"MODERATE"},"affected":[
		{"package":{"ecosystem":"npm","name":"a"},"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]},
		{"package":{"ecosystem":"PyPI","name":"A_b"},"versions":["1","1.5","3"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2"}]}]},
		{"package":{"ecosystem":"Maven:https://repo.example","name":"g:a"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
		{"package":{"ecosystem":"Debian:12","name":"curl"},"versions":["1"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	p := r.packages()
	if len(p) != 2 || p[packageKey{"PyPI", "a-b"}] == nil || p[packageKey{"Maven", "g:a"}] == nil {
		t.Errorf("packages: %+v", p)
	}
	if v := p[packageKey{"PyPI", "a-b"}][0].Versions; len(v) != 1 || v[0] != "3" {
		t.Errorf("versions beyond the range: %v", v)
	}
	if r.severity() != "MEDIUM" || r.cvss("") != "CVSS:4.0/AV:N" || r.cvss("CVSS:3.") != "CVSS:3.1/AV:N" || r.Summary != "ab" {
		t.Errorf("%s %s %q", r.severity(), r.cvss(""), r.Summary)
	}
	now := time.Now()
	r.Withdrawn = &now
	if len(r.packages()) != 0 {
		t.Error("a withdrawn record still affects packages")
	}
	for _, bad := range []string{`{}`, `{"id":"../../etc/passwd","modified":"2026-01-02T03:04:05Z"}`, `[`} {
		if _, err := parseRecord(strings.NewReader(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestCompare(t *testing.T) {
	built := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	old, recent := built.AddDate(0, -1, 0), built.AddDate(0, 0, 1)
	results := []Result{
		{Package: Package{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"}, Checked: true, Others: []string{"GHSA-other", "CVE-2017-5645"},
			Matches: []Match{{AdvisoryID: "GHSA-jfh8", Aliases: []string{"CVE-2021-44228"}, Published: old}, {AdvisoryID: "GHSA-new", Published: recent}}},
		{Package: Package{"Go", "golang.org/x/net", "v0.1.0"}, Checked: true,
			Matches: []Match{{AdvisoryID: "GHSA-net", Aliases: []string{"CVE-2"}, Published: old}, {AdvisoryID: "GO-1", Aliases: []string{"CVE-2", "GHSA-net"}, Published: old}}},
		{Package: Package{"npm", "evil", "1.0.0"}, Checked: true, Matches: []Match{{AdvisoryID: "MAL-1", Published: old}}},
		{Package: Package{"npm", "strange", "?"}},
	}
	names := []string{"log4j-core", "golang.org/x/net", "evil", "strange"}
	c := compare(results, names, []ScannerFindings{
		{"Grype", []ScannerFinding{
			{"GHSA-jfh8", "CVE-2021-44228", "log4j-core", "2.14.1"},
			{"CVE-2", "", "golang.org/x/net", "0.1.0"},
			{"CVE-2017-5645", "", "log4j-core", "2.14.1"},
			{"CVE-9", "", "strange", "?"},  // not checkable: does not count
			{"CVE-8", "", "libc6", "2.36"}, // an operating system package
		}},
		{"OSV-Scanner", []ScannerFinding{{"CVE-2021-44228", "", "log4j-core", "2.14.1"}, {"CVE-77", "", "log4j-core", "2.14.1"}}},
	}, built)
	if c.Packages != 3 || c.Unchecked != 1 || c.Both != 2 || c.DatabaseOnly != 2 || c.ScannersOnly != 2 {
		t.Errorf("%+v", c)
	}
	reasons := map[string]string{}
	for _, d := range c.Differences {
		reasons[d.IDs[0]] = d.Reason
	}
	for id, want := range map[string]string{"GHSA-new": ReasonNewer, "MAL-1": ReasonMalicious, "CVE-2017-5645": ReasonOtherVersion, "CVE-77": ReasonNotInOSV} {
		if reasons[id] != want {
			t.Errorf("%s: %q, want %q", id, reasons[id], want)
		}
	}
	if g := c.Scanners["Grype"]; g != (ScannerScore{Found: 3, InDatabase: 2, OnlyThis: 1}) {
		t.Errorf("Grype: %+v", g)
	}
}

func TestConfigFromEnv(t *testing.T) {
	env := map[string]string{"VULNDB_ECOSYSTEMS": "NPM, maven,cobol", "VULNDB_SYNC_INTERVAL": "1s", "VULNDB_ENABLED": "maybe"}
	c := ConfigFromEnv(func(k, fallback string) string {
		if v, ok := env[k]; ok {
			return v
		}
		return fallback
	})
	if !c.Enabled || c.Interval != time.Hour || strings.Join(c.Ecosystems, ",") != "npm,Maven" || c.SourceURL != DefaultSourceURL {
		t.Errorf("%+v", c)
	}
}
