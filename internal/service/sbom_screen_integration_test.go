package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanner"
)

// sbomsByArtifact is a store with a document for some artifacts.
type sbomsByArtifact map[uuid.UUID]string

func (sbomsByArtifact) StoreGeneratedSBOM(context.Context, uuid.UUID, uuid.UUID, []byte, string) (*embedded.SBOMSummary, error) {
	return nil, errors.New("not used")
}

func (f sbomsByArtifact) GetSBOMDocument(_ context.Context, _, id uuid.UUID) (*embedded.SBOMSummary, []byte, error) {
	if f[id] == "" {
		return nil, nil, embedded.ErrNotFound
	}
	return &embedded.SBOMSummary{SHA256: strings.Repeat("b", 64)}, []byte(f[id]), nil
}

func TestScreenSBOMs(t *testing.T) {
	db := retentionTestDB(t)
	f := seedRetentionTenant(t, db)
	ctx := context.Background()
	scans := repository.NewScanRepository(db)
	docs := sbomsByArtifact{}

	type input struct {
		Components []struct {
			Ref     string `json:"bom-ref"`
			Type    string `json:"type"`
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"components"`
	}
	var runs []input
	var fail error
	vulnerable := map[string]string{"lodash": "CVE-1"}
	s := &ScanService{
		scanRepo: scans, artifactRepo: repository.NewArtifactRepository(db), sbomStore: docs,
		matchSBOM: func(_ context.Context, doc []byte) ([]scanner.Vulnerability, error) {
			var in input
			if err := json.Unmarshal(doc, &in); err != nil {
				t.Error(err)
			}
			runs = append(runs, in)
			var out []scanner.Vulnerability
			for _, c := range in.Components {
				if id := vulnerable[c.Name]; id != "" {
					out = append(out, scanner.Vulnerability{ID: id, Package: c.Name, Version: c.Version, Severity: "HIGH", PackageRef: c.Ref})
				}
			}
			return out, fail
		},
	}
	sbom := func(distro string, names ...string) string {
		var list []string
		if distro != "" {
			list = append(list, fmt.Sprintf(`{"type":"operating-system","name":%q}`, distro))
		}
		for _, n := range names {
			list = append(list, fmt.Sprintf(`{"type":"library","bom-ref":"x","name":%q,"version":"1"}`, n))
		}
		return `{"bomFormat":"CycloneDX","components":[` + strings.Join(list, ",") + `]}`
	}
	add := func(name, document, declared, engine string, known ...string) uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := db.QueryRow(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum)
			SELECT tenant_id, repository_id, $2::text, '1', type, 1, $2::text FROM artifacts WHERE artifact_id = $1 RETURNING artifact_id`, f.artifact, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		docs[id] = document
		now := time.Now()
		scan := &models.SecurityScan{TenantID: f.tenant, ArtifactID: id, Status: "running", ScanType: "full", Priority: "normal", StartedAt: now, Metadata: map[string]interface{}{}}
		if declared != "" {
			scan.Metadata[scanner.DeclaredSBOMKey] = declared
		}
		if err := scans.Create(scan); err != nil {
			t.Fatal(err)
		}
		v := &models.VulnerabilityResults{ScanCoverage: models.ScanCoverage{Status: "completed", Engines: []string{engine}}}
		for _, k := range known {
			pkg, cve, _ := strings.Cut(k, " ")
			v.Vulnerabilities = append(v.Vulnerabilities, models.VulnerabilityItem{ID: cve, Component: pkg, Version: "1", Severity: "HIGH"})
		}
		if err := scans.SaveResults(&models.ScanResults{ScanID: scan.ID, TenantID: f.tenant, VulnerabilityResults: v, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		scan.Status, scan.CompletedAt = "completed", &now
		if err := scans.Update(scan); err != nil {
			t.Fatal(err)
		}
		return id
	}

	clean := add("clean", sbom("", "react"), "", "Syft/Grype")
	known := add("known", sbom("", "react", "lodash"), "", "Syft/Grype", "lodash CVE-1")
	manifest := add("manifest", "", sbom("", "lodash"), "Syft/Grype", "lodash CVE-1")
	fresh := add("fresh", sbom("", "lodash"), "", "Syft/Grype")
	spdx := add("spdx", `{"spdxVersion":"SPDX-2.3"}`, "", "Syft/Grype")
	trivy := add("trivy", sbom("", "react"), "", "Trivy")
	deb1, deb2 := add("deb1", sbom("debian", "react"), "", "Syft/Grype"), add("deb2", sbom("debian", "bash"), "", "Syft/Grype")
	alone := add("alone", sbom("alpine", "react"), "", "Syft/Grype") // no other one of its distribution
	all := []uuid.UUID{clean, known, manifest, fresh, spdx, trivy, deb1, deb2, alone, uuid.New()}

	built := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rest := s.ScreenSBOMs(ctx, all, built)
	if want := []uuid.UUID{fresh, spdx, trivy, alone, all[len(all)-1]}; !slices.Equal(rest, want) {
		t.Fatalf("to check alone: %v, want %v", rest, want)
	}
	sizes := []int{}
	for _, r := range runs {
		sizes = append(sizes, len(r.Components))
	}
	slices.Sort(sizes)
	if !slices.Equal(sizes, []int{2, 3}) { // react and lodash; debian with react and bash
		t.Errorf("runs: %+v", runs)
	}
	for _, id := range []uuid.UUID{clean, known, manifest, deb1, deb2} {
		if _, data, ok, err := s.SBOMCheckTimes(ctx, f.tenant, id); err != nil || !ok || !data.Equal(built) {
			t.Errorf("not recorded: %v %v %v", data, ok, err)
		}
		if scan, err := scans.LatestCompleted(id, true); err != nil || scan.ScanType != "full" {
			t.Errorf("a scan was added: %v, %v", scan, err)
		}
	}
	for _, id := range rest {
		if _, _, ok, _ := s.SBOMCheckTimes(ctx, f.tenant, id); ok {
			t.Error("recorded as checked, but it was not")
		}
	}

	// What a confined zone holds is not merged with anything else
	other := uuid.New()
	if _, err := db.Exec(`INSERT INTO repositories (repository_id, tenant_id, name, type) VALUES ($1, $2, 'confined', 'npm')`, other, f.tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE artifacts SET repository_id = $1 WHERE artifact_id IN ($2, $3)`, other, clean, known); err != nil {
		t.Fatal(err)
	}
	s.limits = func(_ context.Context, _, repo uuid.UUID) (scanner.Limits, error) {
		return scanner.Limits{Confined: repo == other}, nil
	}
	plain := s.matchSBOM
	confined := map[bool]int{}
	s.matchSBOM = func(ctx context.Context, doc []byte) ([]scanner.Vulnerability, error) {
		confined[scanner.LimitsOf(ctx).Confined]++
		if scanner.LimitsOf(ctx).Confined != strings.Contains(string(doc), "react") {
			t.Errorf("limits %+v for %s", scanner.LimitsOf(ctx), doc)
		}
		return plain(ctx, doc)
	}
	if rest := s.ScreenSBOMs(ctx, []uuid.UUID{clean, known, manifest, fresh}, built); !slices.Equal(rest, []uuid.UUID{fresh}) || confined[true] != 1 || confined[false] != 1 {
		t.Errorf("with zones: %v, runs %v", rest, confined)
	}
	s.limits, s.matchSBOM = nil, plain

	// Nothing counts as checked when the run fails or a finding has no owner
	two := []uuid.UUID{clean, known}
	fail = errors.New("grype broke")
	if rest := s.ScreenSBOMs(ctx, two, built); !slices.Equal(rest, two) {
		t.Errorf("after a failure: %v", rest)
	}
	fail = nil
	match := s.matchSBOM
	s.matchSBOM = func(ctx context.Context, doc []byte) ([]scanner.Vulnerability, error) {
		found, err := match(ctx, doc)
		for i := range found {
			found[i].PackageRef = ""
		}
		return found, err
	}
	if rest := s.ScreenSBOMs(ctx, two, built); !slices.Equal(rest, two) {
		t.Errorf("with unassigned findings: %v", rest)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if rest := s.ScreenSBOMs(cancelled, two, built); !slices.Equal(rest, two) {
		t.Errorf("when stopped: %v", rest)
	}
}
