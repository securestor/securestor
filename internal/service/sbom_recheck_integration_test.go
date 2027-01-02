package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/alerts"
	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/monitoring"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanner"
)

type fixedSBOM struct{ sha string }

func (fixedSBOM) StoreGeneratedSBOM(context.Context, uuid.UUID, uuid.UUID, []byte, string) (*embedded.SBOMSummary, error) {
	return nil, errors.New("not used")
}

func (f fixedSBOM) GetSBOMDocument(context.Context, uuid.UUID, uuid.UUID) (*embedded.SBOMSummary, []byte, error) {
	return &embedded.SBOMSummary{SHA256: f.sha}, []byte(sbomTestDoc), nil
}

// noSBOM is the store of an artifact without an SBOM.
type noSBOM struct{ fixedSBOM }

func (noSBOM) GetSBOMDocument(context.Context, uuid.UUID, uuid.UUID) (*embedded.SBOMSummary, []byte, error) {
	return nil, nil, embedded.ErrNotFound
}

func TestRecheckSBOM(t *testing.T) {
	db := retentionTestDB(t)
	f := seedRetentionTenant(t, db)
	ctx := context.Background()

	sent := make(chan alerts.Event, 10)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var ev alerts.Event
		_ = json.NewDecoder(r.Body).Decode(&ev)
		sent <- ev
	}))
	defer hook.Close()
	alerted := func(want string) {
		t.Helper()
		select {
		case ev := <-sent:
			if got := strings.Join(ev.New, ", "); want == "" || got != want {
				t.Errorf("alert about %q, want %q", got, want)
			}
		case <-time.After(map[bool]time.Duration{true: 300 * time.Millisecond, false: 5 * time.Second}[want == ""]):
			if want != "" {
				t.Errorf("no alert about %s", want)
			}
		}
	}

	scans := repository.NewScanRepository(db)
	sha := strings.Repeat("a", 64)
	if _, err := db.Exec(`INSERT INTO artifact_sboms (tenant_id, artifact_id, format, spec_version, source, sha256, size_bytes, component_count, document)
		VALUES ($1, $2, 'cyclonedx', '1.5', 'generated', $3, 1, 1, 'x')`, f.tenant, f.artifact, sha); err != nil {
		t.Fatal(err)
	}
	var found []scanner.Vulnerability
	var matchErr error
	s := &ScanService{
		scanRepo: scans, artifactRepo: repository.NewArtifactRepository(db), complianceRepo: repository.NewComplianceRepository(db),
		sbomStore: fixedSBOM{sha}, alerts: alerts.New(alerts.Config{WebhookURL: hook.URL, MinSeverity: "high"}),
		matchSBOM: func(context.Context, []byte) ([]scanner.Vulnerability, error) { return found, matchErr },
	}

	fullScan := func(engine string, items ...models.VulnerabilityItem) uuid.UUID {
		t.Helper()
		scan := &models.SecurityScan{TenantID: f.tenant, ArtifactID: f.artifact, Status: "running", ScanType: "full", Priority: "normal",
			VulnerabilityScan: true, StartedAt: time.Now(), Metadata: map[string]interface{}{"workflow_id": "w1", "trigger_run_id": "r1"}}
		if err := scans.Create(scan); err != nil {
			t.Fatal(err)
		}
		v := &models.VulnerabilityResults{ScanCoverage: models.ScanCoverage{Status: "completed", Engines: []string{engine}}, Vulnerabilities: items}
		countFindings(v)
		if err := scans.SaveResults(&models.ScanResults{ScanID: scan.ID, TenantID: f.tenant, VulnerabilityResults: v,
			MalwareResults: &models.MalwareResults{ScanCoverage: models.ScanCoverage{Status: "completed"}, TotalScanned: 7},
			DependencyResults: &models.DependencyResults{ScanCoverage: models.ScanCoverage{Status: "completed"}, TotalDependencies: 1,
				Dependencies: []models.DependencyItem{{ID: "lodash", Name: "lodash", CurrentVersion: "4.17.21"}}},
			CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		scan.Status, scan.CompletedAt = "completed", &now
		if err := scans.Update(scan); err != nil {
			t.Fatal(err)
		}
		return scan.ID
	}
	latest := func() *models.SecurityScan {
		t.Helper()
		scan, err := scans.LatestCompleted(f.artifact, true)
		if err != nil || scan == nil {
			t.Fatalf("latest scan: %v, %v", scan, err)
		}
		return scan
	}
	built := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	due := func() bool {
		t.Helper()
		ids, err := monitoring.NewStore(db).DueSBOMChecks(ctx, built, time.Now().Add(-time.Hour), 100000)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range ids {
			if id == f.artifact {
				return true
			}
		}
		return false
	}
	recheck := func(want int) {
		t.Helper()
		if n, err := s.RecheckSBOM(ctx, f.artifact, built); err != nil || n != want {
			t.Fatalf("re-check found %d, %v; want %d", n, err, want)
		}
	}

	if due() {
		t.Error("an artifact without a scan is due")
	}
	old := models.VulnerabilityItem{ID: "GHSA-old", CVE: "CVE-2025-1", Component: "npm:lodash", Version: "4.17.21", Severity: "MEDIUM"}
	base := fullScan("Syft/Grype", old)
	if !due() {
		t.Error("a scanned artifact is not due")
	}

	// Nothing new: no scan is recorded, and it is not due again until there is new data
	known := scanner.Vulnerability{ID: "CVE-2025-1", Package: "lodash", Version: "4.17.21", Severity: "MEDIUM"}
	found = []scanner.Vulnerability{known}
	recheck(0)
	if latest().ID != base || due() {
		t.Errorf("a check without news: latest scan %s, due %v", latest().ID, due())
	}
	built = built.Add(24 * time.Hour)
	if !due() {
		t.Error("newer data does not make a check due")
	}

	// A new CVE: recorded beside what the scan found, which stays as it was
	fresh := scanner.Vulnerability{ID: "GHSA-new", CVE: "CVE-2026-9", Package: "lodash", Version: "4.17.21", Severity: "HIGH"}
	found = []scanner.Vulnerability{known, fresh, fresh}
	recheck(1)
	scan := latest()
	v := scan.Results.VulnerabilityResults
	if scan.ScanType != models.ScanKindSBOMRecheck || v.TotalFound != 2 || v.High != 1 || v.Medium != 1 {
		t.Fatalf("recorded %s with %+v", scan.ScanType, v)
	}
	if scan.Results.MalwareResults.TotalScanned != 7 || scan.Metadata["workflow_id"] != "w1" ||
		scan.Metadata["trigger_run_id"] != nil || scan.Metadata["based_on_scan"] != base.String() {
		t.Errorf("not carried over: %+v, %v", scan.Results.MalwareResults, scan.Metadata)
	}
	if d := scan.Results.DependencyResults; d.VulnerableDependencies != 1 || d.Dependencies[0].Vulnerabilities != 1 || d.Dependencies[0].MaxSeverity != "high" {
		t.Errorf("dependencies: %+v", d)
	}
	if before, _ := scans.GetByUUID(base); before.Results.VulnerabilityResults.TotalFound != 1 {
		t.Error("the earlier scan was changed")
	}
	alerted("CVE-2026-9 (lodash)")
	if due() {
		t.Error("its own record makes a check due")
	}

	// A known one is rated higher later
	built = built.Add(24 * time.Hour)
	known.Severity = "CRITICAL"
	found = []scanner.Vulnerability{known, fresh}
	recheck(1)
	if v := latest().Results.VulnerabilityResults; v.TotalFound != 2 || v.Critical != 1 || v.Medium != 0 {
		t.Errorf("after the new rating: %+v", v)
	}
	alerted("CVE-2025-1 (npm:lodash)")

	// A full scan that misses one: added again, but nobody is told twice
	fullScan("Syft/Grype", old)
	if !due() {
		t.Error("a new full scan does not make a check due")
	}
	recheck(2)
	alerted("")

	// Never against newer scans or other content
	stale := latest()
	fullScan("Syft/Grype", old)
	again := *stale
	if err := scans.AddRecheck(ctx, stale.ID, "sha256:test", &again, stale.Results); !errors.Is(err, repository.ErrScanOutdated) {
		t.Errorf("a newer scan was overruled: %v", err)
	}
	if err := scans.AddRecheck(ctx, latest().ID, "sha256:other", &again, stale.Results); !errors.Is(err, repository.ErrScanOutdated) {
		t.Errorf("recorded for replaced content: %v", err)
	}

	// A failure waits, and keeps the time of the last good check
	matchErr = errors.New("grype broke")
	if _, err := s.RecheckSBOM(ctx, f.artifact, built); err == nil || due() {
		t.Errorf("after a failure: %v, due %v", err, due())
	}
	if _, data, ok, err := s.SBOMCheckTimes(ctx, f.tenant, f.artifact); err != nil || !ok || !data.Equal(built) {
		t.Errorf("check times: %v %v %v", data, ok, err)
	}
	matchErr = nil

	// The workflow does not use Grype: its choice stands
	fullScan("Trivy", old)
	recheck(0)
	if latest().Results.VulnerabilityResults.TotalFound != 1 {
		t.Error("Grype findings were added to a scan without Grype")
	}
	if _, _, ok, _ := s.SBOMCheckTimes(ctx, f.tenant, f.artifact); ok {
		t.Error("shown as checked")
	}

	// A package without an SBOM: what its scan read in the manifest is matched, and
	// stays known for the check after this one
	if _, err := db.Exec(`DELETE FROM artifact_sboms WHERE artifact_id = $1`, f.artifact); err != nil {
		t.Fatal(err)
	}
	s.sbomStore = noSBOM{}
	declared := fullScan("Syft/Grype", old)
	if due() {
		t.Error("due with nothing to match")
	}
	if _, err := db.Exec(`UPDATE security_scans SET metadata = metadata || '{"declared_sbom": "the manifest"}' WHERE scan_id = $1`, declared); err != nil {
		t.Fatal(err)
	}
	var matched []string
	s.matchSBOM = func(_ context.Context, doc []byte) ([]scanner.Vulnerability, error) {
		matched = append(matched, string(doc))
		return found, nil
	}
	for _, want := range []int{2, 0} {
		if !due() {
			t.Error("the manifest's components are not due")
		}
		recheck(want)
		if due() {
			t.Error("still due after the check")
		}
		built = built.Add(24 * time.Hour)
	}
	if strings.Join(matched, ", ") != "the manifest, the manifest" {
		t.Errorf("matched %v", matched)
	}

	// The check obeys the storage zone, and does not run if that is unknown
	want, zoneErr := scanner.Limits{Confined: true, Offline: true}, error(nil)
	s.limits = func(context.Context, uuid.UUID, uuid.UUID) (scanner.Limits, error) { return want, zoneErr }
	calls := 0
	s.matchSBOM = func(ctx context.Context, _ []byte) ([]scanner.Vulnerability, error) {
		calls++
		if got := scanner.LimitsOf(ctx); got != want {
			t.Errorf("matched with %+v", got)
		}
		return nil, nil
	}
	recheck(0)
	zoneErr = errors.New("no database")
	if _, err := s.RecheckSBOM(ctx, f.artifact, built); !errors.Is(err, zoneErr) || calls != 1 {
		t.Errorf("zone unknown: %v, matched %d times", err, calls)
	}
}

func TestNewFindings(t *testing.T) {
	item := func(id, cve, component, severity string) models.VulnerabilityItem {
		return models.VulnerabilityItem{ID: id, CVE: cve, Component: component, Severity: severity}
	}
	before := []models.VulnerabilityItem{item("CVE-1", "CVE-1", "org.apache:log4j-core", "HIGH"), item("CVE-2", "", "zlib", "unknown")}
	got := newFindings(before, []models.VulnerabilityItem{
		item("GHSA-1", "CVE-1", "log4j-core", "high"), // another scanner's name for it
		item("CVE-2", "", "zlib", "CRITICAL"),         // rated now
		item("CVE-1", "", "log4j-api", "HIGH"),        // another package
	})
	if len(got) != 2 || got[0].ID != "CVE-2" || got[1].Component != "log4j-api" {
		t.Errorf("new: %+v", got)
	}
	if got := newFindings(nil, before); len(got) != 2 {
		t.Errorf("first scan: %+v", got)
	}
}
