package findings

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func ptr[T any](v T) *T { return &v }

func TestCreateRequestNormalize(t *testing.T) {
	artifact := uuid.New()
	repo := uuid.New()
	inMonth := now.Add(30 * 24 * time.Hour)
	valid := func() CreateRequest {
		return CreateRequest{
			VulnerabilityID: " cve-2024-3094 ", Scope: ScopeArtifact, ArtifactID: &artifact,
			Reason: "Not reachable: xz is only used at build time", ExpiresAt: &inMonth,
		}
	}

	r := valid()
	r.RepositoryID = &repo
	if err := r.Normalize(now); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	if r.VulnerabilityID != "CVE-2024-3094" || r.RepositoryID != nil {
		t.Errorf("not normalized: %+v", r)
	}

	justified := valid()
	justified.VEXJustification = " vulnerable_code_not_in_execute_path "
	if err := justified.Normalize(now); err != nil || justified.VEXJustification != "vulnerable_code_not_in_execute_path" {
		t.Errorf("justified waiver: err=%v justification=%q", err, justified.VEXJustification)
	}

	tenantWide := valid()
	tenantWide.Scope = ScopeTenant
	if err := tenantWide.Normalize(now); err != nil || tenantWide.ArtifactID != nil {
		t.Errorf("tenant waiver: err=%v artifact=%v", err, tenantWide.ArtifactID)
	}

	cases := map[string]func(*CreateRequest){
		"missing id":            func(r *CreateRequest) { r.VulnerabilityID = "  " },
		"id with spaces":        func(r *CreateRequest) { r.VulnerabilityID = "CVE 2024" },
		"unknown scope":         func(r *CreateRequest) { r.Scope = "global" },
		"artifact scope no id":  func(r *CreateRequest) { r.ArtifactID = nil },
		"repo scope no repo":    func(r *CreateRequest) { r.Scope = ScopeRepository },
		"short reason":          func(r *CreateRequest) { r.Reason = "ok" },
		"no expiry":             func(r *CreateRequest) { r.ExpiresAt = nil },
		"expiry in the past":    func(r *CreateRequest) { r.ExpiresAt = ptr(now.Add(-time.Hour)) },
		"expiry over a year":    func(r *CreateRequest) { r.ExpiresAt = ptr(now.Add(400 * 24 * time.Hour)) },
		"nil artifact uuid":     func(r *CreateRequest) { r.ArtifactID = ptr(uuid.Nil) },
		"reason over the limit": func(r *CreateRequest) { r.Reason = string(make([]byte, MaxReasonLength+1)) + "x" },
		"unknown justification": func(r *CreateRequest) { r.VEXJustification = "not_my_problem" },
	}
	for name, mutate := range cases {
		r := valid()
		mutate(&r)
		if err := r.Normalize(now); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}
}

func TestWaiverCoversAndStatus(t *testing.T) {
	artifact, other, repo := uuid.New(), uuid.New(), uuid.New()
	future := now.Add(time.Hour)
	w := Waiver{VulnerabilityID: "CVE-2024-1", Scope: ScopeArtifact, ArtifactID: &artifact, ExpiresAt: future}

	if !w.Covers("cve-2024-1", "", artifact, repo, now) {
		t.Error("should cover its own CVE in its artifact")
	}
	if !w.Covers("", "CVE-2024-1", artifact, repo, now) {
		t.Error("should match the scanner ID when no CVE is set")
	}
	if w.Covers("CVE-2024-2", "", artifact, repo, now) || w.Covers("CVE-2024-1", "", other, repo, now) {
		t.Error("should not cover another CVE or artifact")
	}
	if w.Covers("CVE-2024-1", "", artifact, repo, future) || w.StatusAt(future) != StatusExpired {
		t.Error("expired waiver must not apply")
	}
	revoked := w
	revoked.RevokedAt = &now
	if revoked.Covers("CVE-2024-1", "", artifact, repo, now) || revoked.StatusAt(now) != StatusRevoked {
		t.Error("revoked waiver must not apply")
	}

	repoWide := Waiver{VulnerabilityID: "GHSA-xxxx", Scope: ScopeRepository, RepositoryID: &repo, ExpiresAt: future}
	if !repoWide.Covers("", "ghsa-xxxx", other, repo, now) || repoWide.Covers("", "GHSA-xxxx", other, uuid.New(), now) {
		t.Error("repository waiver scope")
	}
	tenantWide := Waiver{VulnerabilityID: "CVE-2024-1", Scope: ScopeTenant, ExpiresAt: future}
	if !tenantWide.Covers("CVE-2024-1", "", other, uuid.New(), now) {
		t.Error("tenant waiver covers every artifact")
	}
}

func TestGroupAndSelect(t *testing.T) {
	repoA, repoB := uuid.New(), uuid.New()
	app1, app2, lib := uuid.New(), uuid.New(), uuid.New()
	row := func(art uuid.UUID, name string, repo uuid.UUID, repoName, cve, id, sev, comp, fixed string, score float64) Row {
		return Row{ArtifactID: art, ArtifactName: name, ArtifactVersion: "1.0", RepositoryID: repo, RepositoryName: repoName,
			ScannedAt: now, CVE: cve, ID: id, Severity: sev, Title: "t-" + id, Component: comp, FixedVersion: fixed, Score: score}
	}
	rows := []Row{
		row(app1, "app", repoA, "docker-prod", "CVE-2024-1", "CVE-2024-1", "HIGH", "openssl", "3.0.1", 7.5),
		row(app1, "app", repoA, "docker-prod", "CVE-2024-1", "CVE-2024-1", "critical", "libssl", "", 9.8), // same CVE, second package
		row(app2, "app", repoA, "docker-prod", "cve-2024-1", "", "high", "openssl", "3.0.1", 7.5),
		row(lib, "lib", repoB, "npm-internal", "", "GHSA-abcd", "moderate", "lodash", "", 5),
		row(lib, "lib", repoB, "npm-internal", "", "", "low", "x", "", 0), // no ID at all: dropped
	}
	waivers := []Waiver{
		{ID: uuid.New(), VulnerabilityID: "CVE-2024-1", Scope: ScopeArtifact, ArtifactID: &app2, ExpiresAt: now.Add(time.Hour)},
		{ID: uuid.New(), VulnerabilityID: "GHSA-ABCD", Scope: ScopeRepository, RepositoryID: &repoB, ExpiresAt: now.Add(time.Hour)},
	}

	all := Group(rows, waivers, now)
	if len(all) != 2 {
		t.Fatalf("want 2 findings, got %d: %+v", len(all), all)
	}
	cve := all[0]
	if cve.ID != "CVE-2024-1" || cve.Severity != "critical" || cve.Score != 9.8 {
		t.Errorf("CVE finding: %+v", cve)
	}
	if cve.AffectedArtifacts != 2 || cve.OpenArtifacts != 1 || cve.WaivedArtifacts != 1 || cve.Status != FindingPartiallyWaived {
		t.Errorf("CVE counts: %+v", cve)
	}
	if !cve.FixAvailable || len(cve.FixedVersions) != 1 || cve.Repositories != 1 {
		t.Errorf("CVE fix info: %+v", cve)
	}
	if cve.Artifacts[0].ArtifactID != app1 || len(cve.Artifacts[0].Packages) != 2 || !cve.Artifacts[1].Waived {
		t.Errorf("open artifacts first, packages merged: %+v", cve.Artifacts)
	}
	ghsa := all[1]
	if ghsa.Severity != "medium" || ghsa.Status != FindingWaived {
		t.Errorf("GHSA finding: %+v", ghsa)
	}

	open := Select(all, Query{})
	if open.Total != 1 || open.Findings[0].ID != "CVE-2024-1" {
		t.Errorf("default view shows findings that still need action: %+v", open)
	}
	if open.Summary.Total != 1 || open.Summary.Critical != 1 || open.Summary.Waived != 1 || open.Summary.Fixable != 1 {
		t.Errorf("summary: %+v", open.Summary)
	}
	if got := Select(all, Query{Status: "waived"}); got.Total != 2 {
		t.Errorf("waived view: %d", got.Total)
	}
	if got := Select(all, Query{Status: "all", Severity: "medium"}); got.Total != 1 || got.Findings[0].ID != "GHSA-ABCD" {
		t.Errorf("severity filter: %+v", got)
	}
	if got := Select(all, Query{Status: "all", Search: "lodash"}); got.Total != 1 {
		t.Errorf("search by package: %d", got.Total)
	}
	if got := Select(all, Query{Status: "all", Limit: 1, Offset: 1}); len(got.Findings) != 1 || got.Findings[0].ID != "GHSA-ABCD" {
		t.Errorf("paging: %+v", got)
	}
	if got := Select(all, Query{Status: "all", Offset: 10}); len(got.Findings) != 0 || got.Findings == nil {
		t.Errorf("page past the end must be an empty list: %+v", got.Findings)
	}
}
