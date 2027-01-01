package scanner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/sbom"
)

type fakeRemote struct {
	status *WorkerStatus
	result *JobResult
	err    error
	job    *Job
	files  []string
	may    Limits // the only limits besides none that its workers may have
}

func (f *fakeRemote) Run(_ context.Context, job *Job, files ...string) (*JobResult, error) {
	f.job, f.files = job, files
	return f.result, f.err
}
func (f *fakeRemote) Status() *WorkerStatus           { return f.status }
func (f *fakeRemote) Can(l Limits, _ string) bool     { return f.may == l }
func (f *fakeRemote) WaitReady(context.Context) error { return f.err }

func useFake(t *testing.T, f *fakeRemote) *ScannerManager {
	t.Helper()
	UseRemote(f)
	t.Cleanup(func() { UseRemote(nil) })
	return NewScannerManager()
}

// A worker must learn nothing that identifies the tenant, the user or the
// artifact, and metadata must not make the server send it other files.
func TestRemoteScanSendsOnlyWhatScannersNeed(t *testing.T) {
	f := &fakeRemote{result: &JobResult{Results: []*ScanResult{{ScannerName: "Trivy"}}}}
	sm := useFake(t, f)
	staged := filepath.Join(os.TempDir(), sbom.StagePrefix+uuid.NewString()+".json")
	if err := os.WriteFile(staged, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(staged)
	meta := map[string]interface{}{"original_filename": "a.jar", "tenant_id": "t1", "uploaded_by": "someone", "storage_path": "/app/storage/x",
		sbom.MetaPath: staged, sbom.MetaState: sbom.StateOK}
	results, err := sm.ScanWithAll(context.Background(), "/x/a.jar", "generic", meta)
	if err != nil || len(results) != 1 {
		t.Fatalf("%v, %v", results, err)
	}
	want := map[string]interface{}{"original_filename": "a.jar", sbom.MetaPath: "", sbom.MetaState: sbom.StateOK}
	if !reflect.DeepEqual(f.job.Metadata, want) {
		t.Errorf("metadata sent: %v", f.job.Metadata)
	}
	if !reflect.DeepEqual(f.files, []string{"/x/a.jar", staged}) {
		t.Errorf("files sent: %v", f.files)
	}
	if meta["tenant_id"] != "t1" || meta[sbom.MetaPath] != staged {
		t.Error("the caller's metadata was changed")
	}

	meta[sbom.MetaPath] = "/etc/passwd"
	if _, err := sm.ScanWithAll(context.Background(), "/x/a.jar", "generic", meta); err != nil {
		t.Fatal(err)
	}
	if len(f.files) != 1 {
		t.Errorf("a file named in the metadata was sent: %v", f.files)
	}
}

func TestRemoteFailureIsNeverAResult(t *testing.T) {
	ctx := context.Background()
	for name, f := range map[string]*fakeRemote{
		"no worker":      {err: errors.New("no worker")},
		"failed job":     {result: &JobResult{Error: "boom"}},
		"partial result": {result: &JobResult{Results: []*ScanResult{nil}}},
	} {
		sm := useFake(t, f)
		if res, err := sm.ScanWithAll(ctx, "x", "generic"); err == nil {
			t.Errorf("%s: ScanWithAll gave %v", name, res)
		}
		if res, err := sm.ScanWithSteps(ctx, "x", "generic", nil, StepRun{Scanners: []string{"Trivy"}}); err == nil {
			t.Errorf("%s: ScanWithSteps gave %v", name, res)
		}
		if res, err := NewMalwareEngineFromEnv().Scan(ctx, "x"); err == nil {
			t.Errorf("%s: malware scan gave %v", name, res)
		}
	}
}

func TestRemoteCatalog(t *testing.T) {
	f := &fakeRemote{}
	sm := useFake(t, f)
	if len(sm.Installed()) != 0 || len(sm.Tools()) == 0 || sm.Tools()[0].Status != ToolMissing || !strings.Contains(sm.Tools()[0].Message, "worker") {
		t.Errorf("before a worker connects: %v", sm.Tools())
	}
	if !NewMalwareEngineFromEnv().Available() {
		t.Error("malware scans would be left out until a worker connects")
	}
	built := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	f.status = &WorkerStatus{GrypeReady: true, GrypeBuilt: built, Tools: []ToolInfo{
		{Name: "Trivy", Status: ToolHealthy, SupportedTypes: []string{"docker"}}, {Name: "Bandit", Status: ToolDegraded}, {Name: "Checkov", Status: ToolMissing}}}
	if got := sm.Installed(); !reflect.DeepEqual(got, map[string]bool{"Trivy": true, "Bandit": true}) {
		t.Errorf("installed: %v", got)
	}
	if got, ok := GrypeDBBuilt(); !ok || !got.Equal(built) {
		t.Errorf("database: %v %v", got, ok)
	}
	if NewMalwareEngineFromEnv().Available() {
		t.Error("the worker has no ClamAV")
	}
	if !f.status.Capabilities()["Trivy"] || f.status.Capabilities()["Checkov"] || f.status.Capabilities()[CapMalware] {
		t.Errorf("capabilities: %v", f.status.Capabilities())
	}
}

func TestRemoteSBOMErrorsKeepTheirMeaning(t *testing.T) {
	f := &fakeRemote{status: &WorkerStatus{SBOM: true}}
	useFake(t, f)
	g := sbom.NewGenerator(sbom.GeneratorConfig{Enabled: true, MaxOutputBytes: 1 << 20}, nil)
	g.UseRemote(RemoteSBOMGenerator())
	if err := g.Ready(); err != nil {
		t.Error(err)
	}
	for _, status := range []string{sbom.GenStatusTimeout, sbom.GenStatusTooLarge, sbom.GenStatusEmpty, sbom.GenStatusUnavailable, sbom.GenStatusFailed} {
		f.result = &JobResult{Error: "x", SBOMStatus: status}
		if _, err := g.Generate(context.Background(), "x", "x", "npm"); sbom.GenerationStatus(err) != status {
			t.Errorf("%s became %v", status, err)
		}
	}
	f.result = &JobResult{SBOM: []byte(`not json`)}
	if _, err := g.Generate(context.Background(), "x", "x", "npm"); err == nil {
		t.Error("an invalid document was accepted")
	}
}

func TestRunJobRefusesWhatItCannotDo(t *testing.T) {
	sm := &ScannerManager{registry: NewScannerRegistry()}
	sm.pipeline = NewScanPipeline(sm.registry)
	for want, job := range map[string]*Job{
		"no file":           {Kind: JobScanAll},
		"does not know":     {Kind: "new-kind"},
		"Trivy":             {Kind: JobScanSteps, Steps: &StepRun{Scanners: []string{"Trivy"}}}, // not installed: not a partial scan
		"has no scanner":    {Kind: JobCheckTool, ToolID: "x"},
		"names no scanners": {Kind: JobScanSteps},
	} {
		files := []string{"x"}
		if want == "no file" {
			files = nil
		}
		if res := RunJob(context.Background(), sm, job, files); !strings.Contains(res.Error, want) {
			t.Errorf("%s: %+v", want, res)
		}
	}
}

func TestGrypeDBManagedElsewhereIsNeverUpdated(t *testing.T) {
	old := grypeDB
	t.Cleanup(func() { grypeDB = old })
	UseGrypeDB(GrypeDBState{Ready: true, Built: time.Now()})
	grypeDB.run = func(context.Context, string, ...string) (string, error) { t.Error("grype db was run"); return "", nil }
	if env, err := grypeDB.ensure(context.Background(), "grype"); err != nil || len(env) == 0 {
		t.Error(err)
	}
	grypeDB.startUpdate("grype")
	MaintainGrypeDB()
	UseGrypeDB(GrypeDBState{Detail: "no space"})
	if _, err := grypeDB.ensure(context.Background(), "grype"); err == nil || !strings.Contains(err.Error(), "no space") {
		t.Errorf("%v", err)
	}
}
