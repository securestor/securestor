package scanner

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
)

// States of a tool.
const (
	ToolHealthy  = "healthy"
	ToolDegraded = "degraded" // installed, but cannot give full results at the moment
	ToolMissing  = "missing"  // its programs are not installed, so no scan can use it
)

// ToolInfo describes a scanner as it is on this server.
type ToolInfo struct {
	ID             string        `json:"id"` // the name in lower case with dashes: names contain slashes
	Name           string        `json:"name"`
	SupportedTypes []string      `json:"supported_types"`
	Status         string        `json:"status"`
	Message        string        `json:"message,omitempty"`
	Programs       []ToolProgram `json:"programs"`  // empty for scanners that are part of SecureStor
	Workflows      []string      `json:"workflows"` // built-in workflows that run it
}

// ToolProgram is an external program a scanner runs.
type ToolProgram struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"` // empty when it could not be read
}

// ToolCheck is one step of a health check.
type ToolCheck struct {
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Message string `json:"message,omitempty"`
}

// scannerPrograms names the programs each scanner runs. Scanners that are not
// listed are Go code in this server.
var scannerPrograms = map[string][]string{
	"Syft/Grype":                                     {"syft", "grype"},
	"OSV-Scanner (SBOM-based CVE)":                   {"osv-scanner"},
	"OWASP Dep-Scan":                                 {"depscan"},
	"Trivy OS/Container Scanner":                     {"trivy"},
	terraformScannerName:                             {"trivy"},
	"TruffleHog Secret Scanner":                      {"trufflehog"},
	"Bandit":                                         {"bandit"},
	blintScannerName:                                 {"blint"},
	nugetScannerName:                                 {"grype"},
	firmwareSBOMScannerName:                          {"grype"},
	"NPM Package Scanner (OWASP dep-scan + Blint)":   {"depscan"},
	"Docker/OCI Manifest Scanner (Syft+Grype+Trivy)": {"syft", "grype", "trivy"},
}

// programProbe says how to start a program cheaply and where a Python tool
// records its version.
type programProbe struct {
	args     []string
	distInfo string
}

var programProbes = map[string]programProbe{
	"grype":   {args: []string{"version"}},
	"bandit":  {args: []string{"--version"}, distInfo: "bandit-*.dist-info"},
	"depscan": {args: []string{"--help"}, distInfo: "owasp_depscan-*.dist-info"},
	"blint":   {args: []string{"--help"}, distInfo: "blint-*.dist-info"},
}

func probeFor(program string) programProbe {
	if p, ok := programProbes[program]; ok {
		return p
	}
	return programProbe{args: []string{"--version"}}
}

const programProbeTimeout = 30 * time.Second

var (
	toolIDSeparators = regexp.MustCompile(`[^a-z0-9]+`)
	versionPattern   = regexp.MustCompile(`\d+\.\d+[0-9A-Za-z.+-]*`)
)

// ToolID is the identifier of a scanner in URLs.
func ToolID(name string) string {
	return strings.Trim(toolIDSeparators.ReplaceAllString(strings.ToLower(name), "-"), "-")
}

// programVersions remembers versions: programs change only with the image.
var programVersions = struct {
	sync.Mutex
	known map[string]string
	retry map[string]time.Time // programs whose version could not be read
}{known: map[string]string{}, retry: map[string]time.Time{}}

// loadProgramVersions returns the versions of the given programs, starting
// those not seen before, a few at a time.
func loadProgramVersions(programs []string) map[string]string {
	v := &programVersions
	v.Lock()
	defer v.Unlock()
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		slot = make(chan struct{}, 3)
	)
	found := map[string]string{}
	for _, p := range programs {
		if v.known[p] != "" || time.Now().Before(v.retry[p]) {
			continue
		}
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			slot <- struct{}{}
			defer func() { <-slot }()
			// Not a request's context: a caller who leaves must not lose the answer.
			version := readProgramVersion(context.Background(), p)
			mu.Lock()
			found[p] = version
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	for p, version := range found {
		if version == "" {
			v.retry[p] = time.Now().Add(5 * time.Minute)
			continue
		}
		v.known[p] = version
	}
	out := make(map[string]string, len(programs))
	for _, p := range programs {
		out[p] = v.known[p]
	}
	return out
}

func readProgramVersion(ctx context.Context, program string) string {
	probe := probeFor(program)
	bin, err := exec.LookPath(program)
	if err != nil {
		return ""
	}
	if probe.distInfo != "" {
		if version := distInfoVersion(bin, probe.distInfo); version != "" {
			return version
		}
		if probe.args[0] == "--help" {
			return "" // numbers in a help text are not the version
		}
	}
	out, err := startProgram(ctx, bin, probe.args)
	if err != nil {
		return ""
	}
	return versionPattern.FindString(out)
}

// distInfoVersion reads a Python tool's version from its package metadata,
// next to the program or in the places the image installs Python tools.
func distInfoVersion(bin, pattern string) string {
	dirs := filepath.SplitList(os.Getenv("PYTHONPATH"))
	if real, err := filepath.EvalSymlinks(bin); err == nil {
		root := filepath.Dir(filepath.Dir(real))
		dirs = append(dirs, root, filepath.Join(root, "lib", "python3*", "site-packages"))
	}
	dirs = append(dirs, "/opt/blint/lib/python3*/site-packages")
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		matches, _ := filepath.Glob(filepath.Join(dir, pattern))
		if len(matches) == 1 {
			name := strings.TrimSuffix(filepath.Base(matches[0]), ".dist-info")
			return name[strings.LastIndex(name, "-")+1:]
		}
	}
	return ""
}

func startProgram(ctx context.Context, bin string, args []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, programProbeTimeout)
	defer cancel()
	cmd := toolenv.Command(ctx, bin, args...)
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return "", fmt.Errorf("did not finish within %s", programProbeTimeout)
	}
	return string(out), err
}

func usesGrype(programs []string) bool {
	for _, p := range programs {
		if p == "grype" {
			return true
		}
	}
	return false
}

// Tools describes every scanner this server knows, installed ones first.
func (sm *ScannerManager) Tools() []ToolInfo {
	missingMessage := "Not installed on this server, so scans skip it"
	if remote != nil {
		if status := remote.Status(); status != nil {
			return status.Tools
		}
		missingMessage = "No scan worker is connected, so scans wait"
	}
	workflows := map[string][]string{}
	for _, w := range sm.SystemWorkflows() {
		for _, name := range w.Scanners {
			workflows[name] = append(workflows[name], w.Name)
		}
	}
	describe := func(info ScannerInfo, status string) ToolInfo {
		t := ToolInfo{ID: ToolID(info.Name), Name: info.Name, SupportedTypes: info.SupportedTypes, Status: status,
			Programs: []ToolProgram{}, Workflows: workflows[info.Name]}
		if t.Workflows == nil {
			t.Workflows = []string{}
		}
		for _, p := range scannerPrograms[info.Name] {
			t.Programs = append(t.Programs, ToolProgram{Name: p})
		}
		return t
	}

	var tools []ToolInfo
	var programs []string
	dbReady, dbDetail := GrypeDBStatus()
	for _, info := range sm.Scanners() {
		t := describe(info, ToolHealthy)
		if usesGrype(scannerPrograms[info.Name]) && !dbReady {
			t.Status, t.Message = ToolDegraded, dbDetail
		}
		if slices.Contains(scannerPrograms[info.Name], depScanProgram) && t.Status == ToolHealthy {
			if problem := depScanDBProblem(); problem != "" {
				t.Status, t.Message = ToolDegraded, problem
			}
		}
		programs = append(programs, scannerPrograms[info.Name]...)
		tools = append(tools, t)
	}
	versions := loadProgramVersions(programs)
	for i := range tools {
		for j := range tools[i].Programs {
			tools[i].Programs[j].Version = versions[tools[i].Programs[j].Name]
		}
	}
	missing := append([]ScannerInfo(nil), sm.missing...)
	sort.Slice(missing, func(i, j int) bool { return missing[i].Name < missing[j].Name })
	for _, info := range missing {
		t := describe(info, ToolMissing)
		t.Message = missingMessage
		if info.Name == depScanScannerName && remote == nil && depScanOff() {
			t.Message = "Turned off in the server's settings, so scans skip it"
		}
		tools = append(tools, t)
	}
	return tools
}

// Tool returns one scanner by ID.
func (sm *ScannerManager) Tool(id string) (ToolInfo, bool) {
	for _, t := range sm.Tools() {
		if t.ID == id {
			return t, true
		}
	}
	return ToolInfo{}, false
}

// CheckTool starts the programs a scanner runs and looks at its vulnerability
// data.
func (sm *ScannerManager) CheckTool(ctx context.Context, t ToolInfo) (status string, checks []ToolCheck) {
	if remote != nil {
		res, err := remoteResult(remote.Run(ctx, &Job{Kind: JobCheckTool, ToolID: t.ID}))
		if err != nil {
			return ToolMissing, []ToolCheck{{Name: "Scan worker", Message: err.Error()}}
		}
		return res.ToolStatus, res.ToolChecks
	}
	status = ToolHealthy
	if len(t.Programs) == 0 {
		return status, []ToolCheck{{Name: "Part of SecureStor", Passed: true, Message: "Needs no external program"}}
	}
	for _, p := range t.Programs {
		check := ToolCheck{Name: p.Name + " starts", Passed: true, Message: p.Version}
		if bin, err := exec.LookPath(p.Name); err != nil {
			check.Passed, check.Message = false, "Not installed"
		} else if _, err := startProgram(ctx, bin, probeFor(p.Name).args); err != nil {
			check.Passed, check.Message = false, err.Error()
		}
		if !check.Passed {
			status = ToolMissing
		}
		checks = append(checks, check)
	}
	if usesGrype(scannerPrograms[t.Name]) {
		ready, detail := GrypeDBStatus()
		check := ToolCheck{Name: "Vulnerability database", Passed: ready, Message: detail}
		if built, ok := GrypeDBBuilt(); ready && ok {
			check.Message = "Built " + built.Format("2006-01-02 15:04") + " UTC"
		}
		if !ready && status == ToolHealthy {
			status = ToolDegraded
		}
		checks = append(checks, check)
	}
	if slices.Contains(scannerPrograms[t.Name], depScanProgram) && !depScanOff() {
		problem := depScanDBProblem()
		check := ToolCheck{Name: "dep-scan's vulnerability database", Passed: problem == "", Message: problem}
		if check.Passed {
			check.Message = "Installed"
		} else if status == ToolHealthy {
			status = ToolDegraded
		}
		checks = append(checks, check)
	}
	return status, checks
}
