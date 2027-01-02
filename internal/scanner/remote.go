package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/sbom"
)

// Scanner programs run either in this process's place (the default) or in
// separate scan workers. With workers, UseRemote is called once at start-up,
// and everything in this package that would start a program sends a Job
// instead. The worker does it with RunJob.

// Kinds of job.
const (
	JobScanAll   = "scan-all"   // every scanner of the built-in workflow for the type
	JobScanSteps = "scan-steps" // the scanners a workflow names
	JobMalware   = "malware"
	JobSBOM      = "sbom"       // Syft on the artifact
	JobMavenSBOM = "maven-sbom" // cdxgen on a POM
	JobMatchSBOM = "match-sbom" // Grype on an SBOM
	JobCheckTool = "check-tool"
)

// Capabilities of a worker besides the scanners it has.
const (
	CapMalware   = "malware"
	CapSBOM      = "sbom"
	CapMavenSBOM = "maven-sbom"
	CapMatchSBOM = "match-sbom"
)

// Job is work for a scan worker. Files are sent separately. It names no
// tenant, user or artifact: a worker has no use for them.
type Job struct {
	Kind         string                 `json:"kind"`
	ArtifactType string                 `json:"artifact_type,omitempty"`
	Metadata     map[string]interface{} `json:"metadata,omitempty"`
	Steps        *StepRun               `json:"steps,omitempty"`
	NameHint     string                 `json:"name_hint,omitempty"`
	ToolID       string                 `json:"tool_id,omitempty"`
	Limits       Limits                 `json:"limits"`
	// Needs are the scanners and capabilities the job uses.
	Needs []string `json:"-"`
}

// JobResult is what a worker found. Error is set when the job failed.
type JobResult struct {
	Results    []*ScanResult  `json:"results,omitempty"`
	Malware    *MalwareReport `json:"malware,omitempty"`
	SBOM       []byte         `json:"sbom,omitempty"`
	ToolStatus string         `json:"tool_status,omitempty"`
	ToolChecks []ToolCheck    `json:"tool_checks,omitempty"`
	Error      string         `json:"error,omitempty"`
	SBOMStatus string         `json:"sbom_status,omitempty"` // why SBOM generation failed
}

// WorkerStatus is what a worker has installed.
type WorkerStatus struct {
	Tools         []ToolInfo `json:"tools"`
	GrypeReady    bool       `json:"grype_ready"`
	GrypeDetail   string     `json:"grype_detail,omitempty"`
	GrypeBuilt    time.Time  `json:"grype_built"`
	Malware       bool       `json:"malware"`
	MalwareEngine string     `json:"malware_engine,omitempty"` // how it runs, for administrators
	ClamVersion   string     `json:"clam_version,omitempty"`
	ClamSignature string     `json:"clam_signature,omitempty"`
	ClamDate      string     `json:"clam_date,omitempty"`
	SBOM          bool       `json:"sbom"`
	SBOMProblem   string     `json:"sbom_problem,omitempty"`
	MavenSBOM     bool       `json:"maven_sbom"`
	MatchSBOM     bool       `json:"match_sbom"`
	VerifySecrets bool       `json:"verify_secrets"`
}

// Capabilities lists the installed scanners and what else the worker can do.
func (s *WorkerStatus) Capabilities() map[string]bool {
	out := map[string]bool{}
	for _, t := range s.Tools {
		if t.Status != ToolMissing {
			out[t.Name] = true
		}
	}
	for name, has := range map[string]bool{CapMalware: s.Malware, CapSBOM: s.SBOM, CapMavenSBOM: s.MavenSBOM, CapMatchSBOM: s.MatchSBOM} {
		if has {
			out[name] = true
		}
	}
	return out
}

// Remote sends jobs to scan workers.
type Remote interface {
	// Run has a worker do a job on the files and waits for the result. An
	// error means that no worker finished it.
	Run(ctx context.Context, job *Job, files ...string) (*JobResult, error)
	// Status is the latest report of the best equipped worker, or nil when no
	// worker has connected since this server started.
	Status() *WorkerStatus
	// Can reports whether a connected worker with the capability may have files
	// with the limits.
	Can(l Limits, capability string) bool
	// WaitReady waits until a worker is connected that may have files with the
	// limits of ctx.
	WaitReady(ctx context.Context) error
}

var remote Remote

// UseRemote makes this package send its work to r. Call it before anything
// else here is used.
func UseRemote(r Remote) { remote = r }

// WaitReady waits until scans can start: at once, unless scan workers do the
// work and none is connected.
func WaitReady(ctx context.Context) error {
	if remote == nil {
		return nil
	}
	return remote.WaitReady(ctx)
}

// scannerMetadata are the metadata fields scanners read. Nothing else is sent.
var scannerMetadata = []string{"original_filename", sbom.MetaState, sbom.MetaPath, sbom.MetaError, sbom.MetaFormat, sbom.MetaSource,
	sbom.MetaComponents, sbom.MetaMissingVersion, sbom.MetaMissingPURL}

// runRemoteScan sends a scan of path, with the staged SBOM when there is one.
func runRemoteScan(ctx context.Context, job *Job, path string, metadata map[string]interface{}) ([]*ScanResult, error) {
	files := []string{path}
	if metadata != nil {
		job.Metadata = map[string]interface{}{}
		for _, key := range scannerMetadata {
			if v, ok := metadata[key]; ok {
				job.Metadata[key] = v
			}
		}
		if staged, ok := job.Metadata[sbom.MetaPath].(string); ok {
			// Metadata can come from users: send only what the server staged.
			if isStagedSBOM(staged) {
				files = append(files, staged)
			}
			job.Metadata[sbom.MetaPath] = "" // the worker has its own path
		}
	}
	res, err := remoteResult(sendJob(ctx, job, files...))
	if err != nil {
		return nil, err
	}
	for _, r := range res.Results {
		if r == nil {
			return nil, errors.New("the scan worker sent an incomplete result")
		}
	}
	if res.Results == nil {
		return []*ScanResult{}, nil
	}
	return res.Results, nil
}

// remoteResult turns a failure reported by the worker into an error.
func remoteResult(res *JobResult, err error) (*JobResult, error) {
	if err != nil {
		return nil, err
	}
	if res.Error != "" {
		return nil, errors.New(res.Error)
	}
	return res, nil
}

// VerifiesSecrets reports whether scans try found secrets at their provider,
// wherever the scans run.
func VerifiesSecrets() bool {
	if remote != nil {
		status := remote.Status()
		return status != nil && status.VerifySecrets
	}
	return VerifySecrets()
}

func remoteScanners() []ScannerInfo {
	out := []ScannerInfo{}
	status := remote.Status()
	if status == nil {
		return out
	}
	for _, t := range status.Tools {
		if t.Status != ToolMissing {
			out = append(out, ScannerInfo{Name: t.Name, SupportedTypes: append([]string(nil), t.SupportedTypes...)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// RemoteSBOM runs SBOM generation in scan workers.
type RemoteSBOM struct{}

// Ready reports why SBOMs cannot be generated, or nil.
func (RemoteSBOM) Ready() error {
	status := remote.Status()
	switch {
	case status == nil:
		return fmt.Errorf("%w: no scan worker is connected", sbom.ErrGeneratorUnavailable)
	case !status.SBOM:
		return fmt.Errorf("%w: %s", sbom.ErrGeneratorUnavailable, status.SBOMProblem)
	}
	return nil
}

// Generate returns the document a worker generated.
func (RemoteSBOM) Generate(ctx context.Context, path, nameHint, artifactType string) ([]byte, error) {
	res, err := sendJob(ctx, &Job{Kind: JobSBOM, ArtifactType: artifactType, NameHint: nameHint, Needs: []string{CapSBOM}}, path)
	if err != nil {
		return nil, err
	}
	if res.Error != "" {
		return nil, sbom.GenerationError(res.SBOMStatus, res.Error)
	}
	return res.SBOM, nil
}

// RemoteSBOMGenerator returns the generator to use instead of a local Syft,
// or nil when programs run on this server.
func RemoteSBOMGenerator() sbom.Remote {
	if remote == nil {
		return nil
	}
	return RemoteSBOM{}
}

// remoteMavenSBOM stores the SBOM a worker resolved from a POM in dir.
func remoteMavenSBOM(ctx context.Context, pomPath, dir string) (string, error) {
	res, err := remoteResult(sendJob(ctx, &Job{Kind: JobMavenSBOM, Needs: []string{CapMavenSBOM}}, pomPath))
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "maven-sbom-*.json")
	if err != nil {
		return "", err
	}
	_, err = f.Write(res.SBOM)
	if err := errors.Join(err, f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// LocalStatus describes what is installed here, for a worker's report.
func LocalStatus(ctx context.Context, sm *ScannerManager) *WorkerStatus {
	s := &WorkerStatus{Tools: sm.Tools(), MavenSBOM: IsCDXGenAvailable(), MatchSBOM: grypeInstalled(), VerifySecrets: VerifySecrets()}
	s.GrypeReady, s.GrypeDetail = GrypeDBStatus()
	s.GrypeBuilt, _ = GrypeDBBuilt()
	if engine := NewMalwareEngineFromEnv(); engine.Available() {
		s.Malware = true
		s.MalwareEngine = MalwareEngineStatus(ctx)
		s.ClamVersion, s.ClamSignature, s.ClamDate = engine.Version(ctx)
	}
	if err := localSBOMGenerator("").Ready(); err != nil {
		s.SBOMProblem = err.Error()
	} else {
		s.SBOM = true
	}
	return s
}

func localSBOMGenerator(tempDir string) *sbom.Generator {
	cfg := sbom.GeneratorConfigFromEnv(tempDir)
	cfg.Enabled = true // the server decides whether to ask
	return sbom.NewGenerator(cfg, nil)
}

// RunJob does a job with the programs installed here. files are the job's
// files, in the order they were sent.
func RunJob(ctx context.Context, sm *ScannerManager, job *Job, files []string) *JobResult {
	res := &JobResult{}
	ctx = WithLimits(ctx, job.Limits)
	if err := runJob(ctx, sm, job, files, res); err != nil {
		res.Error = err.Error()
		if res.Error == "" {
			res.Error = "the job failed"
		}
	}
	return res
}

func runJob(ctx context.Context, sm *ScannerManager, job *Job, files []string, res *JobResult) (err error) {
	if job.Kind != JobCheckTool && len(files) == 0 {
		return errors.New("the job has no file")
	}
	if len(files) > 1 && job.Metadata != nil {
		staged := filepath.Join(os.TempDir(), sbom.StagePrefix+"job.json")
		if err := os.Rename(files[1], staged); err != nil {
			return fmt.Errorf("stage the SBOM: %w", err)
		}
		job.Metadata[sbom.MetaPath] = staged
	}
	switch job.Kind {
	case JobScanAll:
		if job.Metadata == nil {
			res.Results, err = sm.ScanWithAll(ctx, files[0], job.ArtifactType)
		} else {
			res.Results, err = sm.ScanWithAll(ctx, files[0], job.ArtifactType, job.Metadata)
		}
	case JobScanSteps:
		if job.Steps == nil {
			return errors.New("the job names no scanners")
		}
		installed := sm.Installed()
		var absent []string
		for _, name := range job.Steps.Scanners {
			if !installed[name] {
				absent = append(absent, name)
			}
		}
		if len(absent) > 0 {
			return fmt.Errorf("not installed on the scan worker: %s", strings.Join(absent, ", "))
		}
		res.Results, err = sm.ScanWithSteps(ctx, files[0], job.ArtifactType, job.Metadata, *job.Steps)
	case JobMalware:
		res.Malware, err = NewMalwareEngineFromEnv().Scan(ctx, files[0])
	case JobSBOM:
		var gen *sbom.Generated
		if gen, err = localSBOMGenerator(os.TempDir()).Generate(ctx, files[0], job.NameHint, job.ArtifactType); err == nil {
			res.SBOM = gen.Data
		} else {
			res.SBOMStatus = sbom.GenerationStatus(err)
		}
	case JobMavenSBOM:
		var path string
		if path, err = NewSBOMGenerator(os.TempDir()).GenerateMavenSBOM(ctx, files[0], uuid.New(), uuid.New()); err == nil {
			res.SBOM, err = os.ReadFile(path)
		}
	case JobMatchSBOM:
		var found []Vulnerability
		if found, err = matchSBOMFile(ctx, files[0]); err == nil {
			res.Results = []*ScanResult{{ScannerName: syftGrypeScannerName, Vulnerabilities: found}}
		}
	case JobCheckTool:
		tool, ok := sm.Tool(job.ToolID)
		if !ok {
			return fmt.Errorf("the scan worker has no scanner %q", job.ToolID)
		}
		res.ToolStatus, res.ToolChecks = sm.CheckTool(ctx, tool)
	default:
		return fmt.Errorf("this scan worker does not know the job %q: update it to the server's version", job.Kind)
	}
	return err
}

// GrypeDBState is the state of the Grype database, to hand it to a process
// that must not update the database itself.
type GrypeDBState struct {
	Ready  bool      `json:"ready"`
	Detail string    `json:"detail,omitempty"`
	Built  time.Time `json:"built"`
}

// CurrentGrypeDB returns this process's view of the database.
func CurrentGrypeDB() GrypeDBState {
	s := GrypeDBState{}
	s.Ready, s.Detail = GrypeDBStatus()
	s.Built, _ = GrypeDBBuilt()
	return s
}

// InstalledGrypeDB looks at the database on disk without updating it.
func InstalledGrypeDB(ctx context.Context) GrypeDBState {
	bin, err := exec.LookPath("grype")
	if err != nil {
		return GrypeDBState{Detail: "grype is not installed"}
	}
	out, err := runGrypeDBCommand(ctx, bin, "db", "status")
	if err != nil {
		return GrypeDBState{Detail: err.Error()}
	}
	s := GrypeDBState{Ready: true}
	s.Built, _ = parseGrypeDBBuilt(out)
	return s
}

// UseGrypeDB takes over another process's view: scans here use the database as
// it is and never update it. Call it before NewScannerManager.
func UseGrypeDB(s GrypeDBState) {
	grypeDB = &grypeDBState{ready: s.Ready, built: s.Built, managedElsewhere: true}
	if !s.Ready {
		if s.Detail == "" {
			s.Detail = "it is not installed"
		}
		grypeDB.lastErr = errors.New(s.Detail)
	}
}

// workflowNeeds names the scanners of the built-in workflow for a type.
func (sm *ScannerManager) workflowNeeds(artifactType string) []string {
	if w := sm.registry.GetWorkflowForType(artifactType); w != nil {
		return append([]string(nil), w.Scanners...)
	}
	return nil
}
