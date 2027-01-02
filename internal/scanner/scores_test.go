package scanner

import "testing"

func TestOSVSeverityAndScore(t *testing.T) {
	const critical, v4 = `{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}`, `{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}`
	for _, tt := range []struct {
		name, advisory, severity string
		score                    float64
	}{
		{"from the score", `"severity":[` + critical + `]`, "CRITICAL", 9.8},
		{"low", `"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"}]`, "LOW", 2.2},
		{"version 3 before 4", `"severity":[` + v4 + `,` + critical + `]`, "CRITICAL", 9.8},
		{"only version 4", `"severity":[` + v4 + `]`, "CRITICAL", 9.3},
		{"stated by GitHub", `"severity":[` + critical + `],"database_specific":{"severity":"HIGH"}`, "HIGH", 9.8},
		{"stated without a score", `"database_specific":{"severity":"MODERATE"}`, "MEDIUM", 0},
		{"another shape", `"severity":[` + critical + `],"database_specific":{"severity":["x"]}`, "CRITICAL", 9.8},
		{"no rating", `"severity":[{"type":"Ubuntu","score":"high"}]`, "MEDIUM", 0},
	} {
		found, err := NewOSVScanner().parseOSVOutput([]byte(`{"results":[{"packages":[{"package":{"name":"a","version":"1","ecosystem":"npm"},"vulnerabilities":[{"id":"GHSA-1",` + tt.advisory + `}]}]}]}`))
		if err != nil || len(found) != 1 || found[0].Severity != tt.severity || found[0].CVSS != tt.score {
			t.Errorf("%s: %+v %v, want %s %v", tt.name, found, err, tt.severity, tt.score)
		}
	}
}

func TestGrypeScore(t *testing.T) {
	const own = `"cvss":[{"type":"Secondary","version":"3.1","metrics":{"baseScore":9.9}},{"type":"Primary","version":"3.1","metrics":{"baseScore":8.1}},
		{"type":"Primary","version":"2.0","metrics":{"baseScore":10}}]`
	const nvd = `{"id":"CVE-2024-1","cvss":[{"version":"3.1","vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`
	for _, tt := range []struct {
		name, vulnerability, related string
		want                         float64
	}{
		{"its own, from the primary source", `"id":"CVE-2024-1",` + own, nvd, 8.1},
		{"from NVD, worked out from the vector", `"id":"CVE-2024-1","cvss":[]`, nvd, 9.8},
		{"not that of another CVE", `"id":"CVE-2024-2"`, nvd, 0},
		{"none", `"id":"CVE-2024-1"`, ``, 0},
	} {
		found, err := (&DockerManifestScanner{}).parseGrypeOutput([]byte(`{"matches":[{"vulnerability":{` + tt.vulnerability + `},"artifact":{"name":"a","version":"1"},"relatedVulnerabilities":[` + tt.related + `]}]}`))
		if err != nil || len(found) != 1 || found[0].CVSS != tt.want {
			t.Errorf("%s: %+v %v, want %v", tt.name, found, err, tt.want)
		}
	}
}

func TestTrivyScore(t *testing.T) {
	for sources, want := range map[string]float64{
		`{"nvd":{"V2Score":5,"V3Score":7.5},"ghsa":{"V3Score":9.8}}`: 7.5,
		`{"redhat":{"V3Score":6.1},"ghsa":{"V3Score":9.8}}`:          9.8,
		`{"nvd":{"V2Score":5},"redhat":{"V3Score":6.1}}`:             6.1,
		`{"bitnami":{"V3Vector":"x"},"ghsa":{"V40Score":8.7}}`:       8.7,
		`{"nvd":{"V2Score":5}}`:                                      5,
		`null`:                                                       0,
	} {
		found, err := (&TrivyScanner{}).parseTrivyOutput([]byte(`{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2024-1","CVSS":` + sources + `}]}]}`))
		if err != nil || len(found) != 1 || found[0].CVSS != want {
			t.Errorf("%s: %+v %v, want %v", sources, found, err, want)
		}
	}
}
