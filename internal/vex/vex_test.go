package vex

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/findings"
)

var now = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

func day(s string) *time.Time { t, _ := time.Parse("2006-01-02", s); return &t }

func row(a uuid.UUID, cve, comp, fixed string) findings.Row {
	return findings.Row{ArtifactID: a, ID: "GHSA-" + cve, CVE: cve, Severity: "HIGH", Title: "Bad " + cve,
		Component: comp, InstalledVersion: "1.0", FixedVersion: fixed}
}

func waiver(a uuid.UUID, vuln, justification string) findings.Waiver {
	id := a
	return findings.Waiver{VulnerabilityID: vuln, Scope: findings.ScopeArtifact, ArtifactID: &id,
		Reason: "Reviewed by the security team", ExpiresAt: now.Add(30 * 24 * time.Hour), VEXJustification: justification}
}

func TestAssessStatuses(t *testing.T) {
	a := uuid.New()
	rows := []findings.Row{
		row(a, "CVE-2026-0001", "libfoo", "1.2"),
		row(a, "CVE-2026-0001", "libfoo-extra", ""), // second component, same CVE
		row(a, "CVE-2026-0002", "libbar", ""),
		row(a, "CVE-2026-0003", "libbaz", "2.0"),
	}
	waivers := []findings.Waiver{
		waiver(a, "CVE-2026-0002", "vulnerable_code_not_in_execute_path"),
		waiver(a, "CVE-2026-0003", ""),
	}
	got := Assess(rows, waivers, now)[a]
	if len(got) != 3 {
		t.Fatalf("got %d assessments", len(got))
	}
	if got[0].Status != StatusUnderInvestigation || len(got[0].Components) != 2 || got[0].Aliases[0] != "GHSA-CVE-2026-0001" {
		t.Errorf("0001: %+v", got[0])
	}
	if !strings.Contains(got[0].Action, "libfoo to 1.2") {
		t.Errorf("0001 action: %q", got[0].Action)
	}
	if got[1].Status != StatusNotAffected || got[1].Justification != "vulnerable_code_not_in_execute_path" || got[1].Impact == "" {
		t.Errorf("0002: %+v", got[1])
	}
	if got[2].Status != StatusAffected || !strings.HasPrefix(got[2].Action, "Risk accepted until") || !strings.Contains(got[2].Action, "libbaz to 2.0") {
		t.Errorf("0003: %+v", got[2])
	}
}

func TestBuildOpenVEX(t *testing.T) {
	scanned, unscanned := uuid.New(), uuid.New()
	arts := []Artifact{
		{ID: scanned, Name: "fw", Version: "1.0", Type: "firmware", Checksum: "sha256:abc", ScannedAt: &now},
		{ID: unscanned, Name: "fw", Version: "1.1", Type: "firmware"},
	}
	assessed := Assess([]findings.Row{row(scanned, "CVE-2026-0002", "libbar", "")},
		[]findings.Waiver{waiver(scanned, "CVE-2026-0002", "component_not_present")}, now)
	doc := BuildOpenVEX("ACME PSIRT", arts, assessed, now)
	if doc.Context != OpenVEXContext || !strings.HasPrefix(doc.ID, "urn:uuid:") || len(doc.Statements) != 1 {
		t.Fatalf("doc: %+v", doc)
	}
	st := doc.Statements[0]
	if st.Status != StatusNotAffected || st.Justification != "component_not_present" || st.ImpactStatement == "" {
		t.Errorf("statement: %+v", st)
	}
	if st.Products[0].ID != "pkg:generic/fw@1.0?checksum=sha256:abc" || st.Products[0].Hashes["sha-256"] != "abc" {
		t.Errorf("product: %+v", st.Products[0])
	}
	b, _ := json.Marshal(doc)
	if !strings.Contains(string(b), `"@context":"https://openvex.dev/ns/v0.2.0"`) {
		t.Errorf("json: %s", b)
	}
}

func TestPURL(t *testing.T) {
	cases := map[string]Artifact{
		"pkg:npm/left-pad@1.0.0":                                 {Name: "left-pad", Version: "1.0.0", Type: "npm"},
		"pkg:maven/org.acme/core@2.1":                            {Name: "org.acme:core", Version: "2.1", Type: "maven"},
		"pkg:golang/example.com/a/b@v1.0.0":                      {Name: "example.com/a/b", Version: "v1.0.0", Type: "go"},
		"pkg:deb/hello@1.0-1?arch=amd64":                         {Name: "hello", Version: "1.0-1_amd64", Type: "apt"},
		"pkg:rpm/a@1-2.el9?arch=noarch&epoch=3":                  {Name: "a", Version: "3:1-2.el9.noarch", Type: "rpm"},
		"pkg:conan/zlib@1.3.1?rrev=ab":                           {Name: "zlib", Version: "1.3.1#ab", Type: "conan"},
		"pkg:conan/fmt@1?channel=stable&prev=ef&rrev=ab&user=me": {Name: "fmt", Version: "1@me/stable#ab:cd#ef", Type: "conan"},
		"pkg:npm/%40acme/ui@1.0.0":                               {Name: "@acme/ui", Version: "1.0.0", Type: "npm"},
		"pkg:pypi/my-lib@1.0":                                    {Name: "My_Lib", Version: "1.0", Type: "pypi"},
		"pkg:oci/app@sha256:ff?tag=1.0":                          {Name: "team/App", Version: "1.0", Type: "docker", Checksum: "sha256:ff"},
		"pkg:oci/app@sha256:ff":                                  {Name: "app", Version: "sha256:ff", Type: "docker", Checksum: "sha256:ff"},
		"pkg:generic/fw@1?checksum=sha256:ff":                    {Name: "fw", Version: "1", Type: "firmware", Checksum: "sha256:ff"},
	}
	for want, a := range cases {
		if got := a.PURL(); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

// product builds three releases: 1.0 has the CVE (unassessed), 1.1 accepted
// the risk, 2.0 no longer has it. 0.9 predates it; 3.0 is not scanned.
func product(t *testing.T) (Product, map[uuid.UUID][]Assessment) {
	t.Helper()
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()}
	mk := func(i int, scanned bool) Artifact {
		a := Artifact{ID: ids[i], Name: "fw", Version: "v", Type: "firmware"}
		if scanned {
			a.ScannedAt = &now
		}
		return a
	}
	p := Product{ID: uuid.New(), Name: "Gateway", Manufacturer: "ACME", Namespace: "https://acme.example",
		Releases: []Release{
			{ID: uuid.New(), Version: "2.0", ReleasedAt: day("2026-09-01"), Artifacts: []Artifact{mk(2, true)}},
			{ID: uuid.New(), Version: "1.0", ReleasedAt: day("2026-01-01"), Artifacts: []Artifact{mk(0, true)}},
			{ID: uuid.New(), Version: "0.9", ReleasedAt: day("2025-06-01"), Artifacts: []Artifact{mk(4, true)}},
			{ID: uuid.New(), Version: "1.1", ReleasedAt: day("2026-04-01"), Artifacts: []Artifact{mk(1, true)}},
			{ID: uuid.New(), Version: "3.0", Artifacts: []Artifact{mk(3, false)}},
		}}
	rows := []findings.Row{row(ids[0], "CVE-2026-0001", "libfoo", "1.2"), row(ids[1], "CVE-2026-0001", "libfoo", "1.2")}
	return p, Assess(rows, []findings.Waiver{waiver(ids[1], "CVE-2026-0001", "")}, now)
}

func TestProductVulnerabilities(t *testing.T) {
	p, assessed := product(t)
	vulns := ProductVulnerabilities(p, assessed)
	if len(vulns) != 1 {
		t.Fatalf("got %d", len(vulns))
	}
	got := map[string]string{}
	for _, r := range vulns[0].Releases {
		got[r.Version] = r.Status
	}
	want := map[string]string{"0.9": StatusNotAffected, "1.0": StatusUnderInvestigation, "1.1": StatusAffected, "2.0": StatusFixed}
	if len(got) != len(want) {
		t.Fatalf("statuses %v", got)
	}
	for v, s := range want {
		if got[v] != s {
			t.Errorf("%s: %s, want %s", v, got[v], s)
		}
	}
	if vulns[0].Affected != 1 || vulns[0].Open != 1 {
		t.Errorf("counts: %+v", vulns[0])
	}
}

// The store lists releases newest first, and their dates have no time.
func TestReleasesOfTheSameDay(t *testing.T) {
	day := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	release := func(version string, date *time.Time, hour int) Release {
		return Release{ID: uuid.New(), Version: version, ReleasedAt: date, CreatedAt: day.Add(time.Duration(hour) * time.Hour),
			Artifacts: []Artifact{{ID: uuid.New(), ScannedAt: &day}}}
	}
	earlier := day.AddDate(0, 0, -1)
	// 1.0 is older although it was recorded last
	p := Product{Releases: []Release{release("undated 2", nil, 4), release("undated 1", nil, 3), release("2.1", &day, 2), release("2.0", &day, 1), release("1.0", &earlier, 5)}}
	var order []string
	for _, r := range SortedReleases(p.Releases) {
		order = append(order, r.Version)
	}
	if got := strings.Join(order, ", "); got != "1.0, 2.0, 2.1, undated 1, undated 2" {
		t.Errorf("order: %s", got)
	}
	vulns := ProductVulnerabilities(p, map[uuid.UUID][]Assessment{p.Releases[3].Artifacts[0].ID: {{VulnID: "CVE-1", Status: StatusUnderInvestigation}}})
	status := map[string]string{}
	for _, r := range vulns[0].Releases {
		status[r.Version] = r.Status
	}
	if status["2.1"] != StatusFixed || status["2.0"] != StatusUnderInvestigation || status["1.0"] != StatusNotAffected {
		t.Errorf("status: %v", status)
	}
}
