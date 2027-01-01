package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/nuget"
)

// nugetScannerName is the scanner's registry name (workflows and tenant
// tool rows refer to it).
const nugetScannerName = "NuGet Package Scanner"

// NuGetScanner inspects .nupkg packages the way supply-chain tools do for
// .NET: it looks at the code a package runs on a developer's machine or build
// server (install-time PowerShell and MSBuild imports, the paths malicious
// NuGet packages use), flags likely typosquats of popular packages, and
// matches the package and its declared dependencies against the offline Grype
// vulnerability database through a CycloneDX SBOM of pkg:nuget components.
//
// Trivy, Syft and OSV-Scanner read NuGet lock files and .deps.json in built
// applications, not packages; this scanner covers the package itself.
type NuGetScanner struct {
	// grypePath is the Grype binary; "" or missing skips the dependency check.
	grypePath string
}

// NewNuGetScanner returns the scanner.
func NewNuGetScanner() *NuGetScanner { return &NuGetScanner{grypePath: "grype"} }

func (s *NuGetScanner) Name() string             { return nugetScannerName }
func (s *NuGetScanner) SupportedTypes() []string { return []string{"nuget"} }

// IsAvailable is always true: the package checks need no external tool.
func (s *NuGetScanner) IsAvailable() bool { return true }

func (s *NuGetScanner) Supports(artifactType string) bool {
	return strings.EqualFold(artifactType, "nuget")
}

// maxScriptBytes bounds each script or MSBuild file read from a package.
const maxScriptBytes = 1 << 20

var (
	psDownloadRe = regexp.MustCompile(`(?i)(invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|net\.webclient|downloadstring|downloadfile|downloaddata|start-bitstransfer|\bcurl(\.exe)?\s|\bwget(\.exe)?\s|bitsadmin|certutil(\.exe)?\s+-urlcache|system\.net\.http\.httpclient)`)
	psExecRe     = regexp.MustCompile(`(?i)(invoke-expression|\biex\b|\[scriptblock\]::create|start-process|rundll32|regsvr32|mshta|cmd(\.exe)?\s+/c)`)
	psEvalRe     = regexp.MustCompile(`(?i)(invoke-expression|\biex\b|\[scriptblock\]::create)`)
	psEncodedRe  = regexp.MustCompile(`(?i)(\s-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{24,}|frombase64string)`)
	psDefenderRe = regexp.MustCompile(`(?i)(set-mppreference|add-mppreference|disablerealtimemonitoring)`)
	psPersistRe  = regexp.MustCompile(`(?i)(schtasks|register-scheduledtask|currentversion\\run|new-service|new-itemproperty[^\n]*\\run)`)
	psHiddenRe   = regexp.MustCompile(`(?i)-w(indowstyle)?\s+hidden`)

	msbuildExecRe        = regexp.MustCompile(`(?is)<Exec\b[^>]*\bCommand\s*=\s*"([^"]*)"`)
	msbuildTaskFactoryRe = regexp.MustCompile(`(?i)TaskFactory\s*=\s*"(Roslyn)?CodeTaskFactory"`)
	msbuildDownloadRe    = regexp.MustCompile(`(?i)<DownloadFile\b`)
	shellRe              = regexp.MustCompile(`(?i)\b(powershell|pwsh|bash|sh|cmd)(\.exe)?\b`)
)

// popularNuGetIDs are widely used packages typosquats imitate.
var popularNuGetIDs = []string{
	"Newtonsoft.Json", "Serilog", "AutoMapper", "Moq", "xunit", "NUnit", "Polly", "Dapper",
	"FluentValidation", "MediatR", "Swashbuckle.AspNetCore", "NLog", "log4net", "RestSharp",
	"Castle.Core", "StackExchange.Redis", "Npgsql", "CsvHelper", "Humanizer", "BenchmarkDotNet",
	"FluentAssertions", "Microsoft.Extensions.Logging", "Microsoft.EntityFrameworkCore",
	"Microsoft.Extensions.DependencyInjection", "System.Text.Json", "Azure.Identity",
	"Azure.Storage.Blobs", "AWSSDK.Core", "AWSSDK.S3", "Google.Protobuf", "Grpc.Net.Client",
	"Hangfire", "MassTransit", "RabbitMQ.Client", "Bogus", "Shouldly", "NSubstitute",
	"coverlet.collector", "Microsoft.NET.Test.Sdk", "Selenium.WebDriver", "HtmlAgilityPack",
	"MongoDB.Driver", "Quartz", "Autofac", "IdentityModel", "Microsoft.Data.SqlClient",
	"Nethereum.Web3", "NBitcoin", "BouncyCastle.Cryptography", "SharpZipLib", "DotNetZip",
	"Stripe.net", "Twilio", "SendGrid", "Octokit", "Discord.Net", "Telegram.Bot",
}

func (s *NuGetScanner) Scan(ctx context.Context, artifactPath string, artifactType string) (*ScanResult, error) {
	start := time.Now()
	f, err := os.Open(artifactPath)
	if err != nil {
		return nil, fmt.Errorf("open package: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat package: %w", err)
	}
	pkg, err := nuget.Open(f, st.Size())
	if err != nil {
		return nil, fmt.Errorf("not a valid NuGet package: %w", err)
	}
	m := pkg.Manifest
	version, _ := nuget.NormalizeVersion(m.Version)

	var vulns []Vulnerability
	add := func(id, severity, title, description, file string) {
		vulns = append(vulns, Vulnerability{
			ID: id, Severity: severity, Title: title, Description: description,
			Package: m.ID, Version: version, References: []string{file},
		})
	}

	executables := pkg.ExecutableFiles()
	for _, ex := range executables {
		data, err := pkg.ReadFile(ex.Path, maxScriptBytes)
		if err != nil && !nuget.IsTruncated(err) {
			continue
		}
		text := string(data)
		switch ex.Kind {
		case nuget.InitScript, nuget.InstallScript:
			checkPowerShell(ex, text, add)
		case nuget.MSBuildImport:
			checkMSBuild(ex, text, add)
		}
	}

	if target, d := nearestPopular(m.ID); target != "" {
		add("NUGET-TYPOSQUAT", "MEDIUM", "Package ID resembles "+target,
			fmt.Sprintf("%q differs from the popular package %q by %d character(s); check that this is the package you meant to use.", m.ID, target, d), m.ID+".nuspec")
	}

	metadata := map[string]interface{}{
		"package_id":        m.ID,
		"package_version":   version,
		"purl":              nuget.PURL(m.ID, version),
		"signed":            pkg.Signed,
		"license":           firstNonEmpty(m.LicenseExpression, m.LicenseFile, m.LicenseURL),
		"target_frameworks": m.Frameworks,
		"dependencies":      len(m.Dependencies),
		"assemblies":        len(pkg.Assemblies()),
		"executable_files":  executables,
		"files":             len(pkg.Files),
	}

	// Dependency vulnerabilities: the package and the lowest version each
	// dependency range allows (what restore picks when nothing else constrains it)
	deps, err := s.matchDependencies(ctx, m, version)
	switch {
	case err != nil:
		metadata["dependency_check"] = "failed: " + err.Error()
	case deps == nil:
		metadata["dependency_check"] = "skipped: grype is not installed"
	default:
		metadata["dependency_check"] = "completed"
		vulns = append(vulns, deps...)
	}

	res := &ScanResult{
		ScannerName:     s.Name(),
		ScannerVersion:  "1.0.0",
		ArtifactType:    artifactType,
		Vulnerabilities: vulns,
		Summary:         calculateSummary(vulns),
		ScanDuration:    time.Since(start).Seconds(),
		Metadata:        metadata,
	}
	if err == nil && deps != nil {
		document, _ := nugetSBOM(m, version)
		declareSBOM(res, document)
	}
	return res, nil
}

type addFinding func(id, severity, title, description, file string)

// checkPowerShell judges an init.ps1 / install.ps1 script.
func checkPowerShell(ex nuget.ExecutableFile, text string, add addFinding) {
	when := "when the package is installed or removed (packages.config projects)"
	if ex.Kind == nuget.InitScript {
		when = "every time a solution that uses the package opens in Visual Studio"
	}
	download, exec, encoded := psDownloadRe.MatchString(text), psExecRe.MatchString(text), psEncodedRe.MatchString(text)
	switch {
	case download && exec:
		add("NUGET-PS-DOWNLOAD-EXEC", "CRITICAL", "PowerShell script downloads and runs code",
			ex.Path+" runs "+when+" and fetches content from the network and executes it, the pattern of known malicious NuGet packages.", ex.Path)
	case encoded && (exec || shellRe.MatchString(text)): // `powershell -enc <b64>` runs it
		add("NUGET-PS-ENCODED-EXEC", "CRITICAL", "PowerShell script runs encoded code",
			ex.Path+" runs "+when+" and executes base64-encoded or -EncodedCommand content, which hides what it does.", ex.Path)
	case download:
		add("NUGET-PS-DOWNLOAD", "HIGH", "PowerShell script downloads content",
			ex.Path+" runs "+when+" and fetches content from the network.", ex.Path)
	case psEvalRe.MatchString(text):
		add("NUGET-PS-EVAL", "HIGH", "PowerShell script evaluates dynamic code",
			ex.Path+" runs "+when+" and uses Invoke-Expression or ScriptBlock::Create.", ex.Path)
	}
	if psDefenderRe.MatchString(text) {
		add("NUGET-PS-DEFENDER", "CRITICAL", "PowerShell script changes Microsoft Defender settings",
			ex.Path+" changes Defender preferences (for example exclusions), a common step before dropping malware.", ex.Path)
	}
	if psPersistRe.MatchString(text) {
		add("NUGET-PS-PERSISTENCE", "HIGH", "PowerShell script sets up persistence",
			ex.Path+" creates a scheduled task, service or Run key.", ex.Path)
	}
	if psHiddenRe.MatchString(text) {
		add("NUGET-PS-HIDDEN", "MEDIUM", "PowerShell script starts hidden windows", ex.Path+" starts processes with a hidden window.", ex.Path)
	}
	// The script itself, so it is visible even when nothing above matched
	severity, title := "LOW", "Package runs an install script"
	if ex.Kind == nuget.InitScript {
		severity, title = "MEDIUM", "Package runs a PowerShell script when the solution opens"
	}
	add("NUGET-"+strings.ToUpper(strings.ReplaceAll(string(ex.Kind), "_", "-")), severity, title,
		ex.Path+" runs "+when+". Modern SDK-style projects ignore install.ps1, but Visual Studio still runs init.ps1.", ex.Path)
}

// checkMSBuild judges a .props / .targets file imported into every project
// that references the package (so it runs on every build, in CI too).
func checkMSBuild(ex nuget.ExecutableFile, text string, add addFinding) {
	for _, m := range msbuildExecRe.FindAllStringSubmatch(text, 20) {
		cmd := m[1]
		switch {
		case psDownloadRe.MatchString(cmd) && (psExecRe.MatchString(cmd) || shellRe.MatchString(cmd)),
			psEncodedRe.MatchString(cmd):
			add("NUGET-MSBUILD-EXEC-DOWNLOAD", "CRITICAL", "Build runs a command that downloads or decodes code",
				ex.Path+" is imported into every project that references the package and runs: "+truncate(cmd, 200), ex.Path)
		case shellRe.MatchString(cmd) || psExecRe.MatchString(cmd):
			add("NUGET-MSBUILD-EXEC-SHELL", "MEDIUM", "Build runs a shell command",
				ex.Path+" runs a shell during every build: "+truncate(cmd, 200), ex.Path)
		default:
			add("NUGET-MSBUILD-EXEC", "LOW", "Build runs a command",
				ex.Path+" runs an Exec task during every build: "+truncate(cmd, 200), ex.Path)
		}
	}
	if msbuildTaskFactoryRe.MatchString(text) {
		add("NUGET-MSBUILD-INLINE-TASK", "HIGH", "Build compiles and runs inline C# code",
			ex.Path+" defines an inline task (CodeTaskFactory / RoslynCodeTaskFactory): arbitrary code that runs during every build of a project that references the package.", ex.Path)
	}
	if msbuildDownloadRe.MatchString(text) {
		add("NUGET-MSBUILD-DOWNLOAD", "HIGH", "Build downloads files",
			ex.Path+" uses the DownloadFile task during the build.", ex.Path)
	}
}

// matchDependencies runs Grype on a CycloneDX SBOM of the package and its
// dependencies. It returns nil, nil when Grype is not installed.
func (s *NuGetScanner) matchDependencies(ctx context.Context, m *nuget.Manifest, version string) ([]Vulnerability, error) {
	if s.grypePath == "" {
		return nil, nil
	}
	grype, err := exec.LookPath(s.grypePath)
	if err != nil {
		return nil, nil
	}
	sbom, ranges := nugetSBOM(m, version)
	tmp, err := os.CreateTemp("", "nuget-sbom-*.cdx.json")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(sbom); err != nil {
		tmp.Close()
		return nil, err
	}
	tmp.Close()
	found, err := runGrype(ctx, grype, tmp.Name())
	if err != nil {
		return nil, err
	}
	out := make([]Vulnerability, 0, len(found))
	for _, v := range found {
		if v.Title == "" {
			v.Title = v.ID + " in " + v.Package + " " + v.Version
		}
		if r, ok := ranges[strings.ToLower(v.Package)]; ok && !strings.EqualFold(v.Package, m.ID) {
			v.Description = strings.TrimSpace(fmt.Sprintf("Dependency %s %s is the lowest version allowed by the range %s. %s", v.Package, v.Version, r, v.Description))
		}
		out = append(out, v)
	}
	return out, nil
}

// nugetSBOM builds a CycloneDX 1.5 document with the package and the lowest
// version of each dependency, and returns each dependency's declared range.
func nugetSBOM(m *nuget.Manifest, version string) ([]byte, map[string]string) {
	type component struct {
		Type    string `json:"type"`
		BOMRef  string `json:"bom-ref"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	}
	self := component{"library", nuget.PURL(m.ID, version), m.ID, version, nuget.PURL(m.ID, version)}
	comps := []component{self}
	ranges := map[string]string{}
	seen := map[string]bool{strings.ToLower(self.PURL): true}
	for _, d := range m.Dependencies {
		v := d.MinVersion()
		if v == "" {
			continue
		}
		purl := nuget.PURL(d.ID, v)
		if seen[strings.ToLower(purl)] {
			continue
		}
		seen[strings.ToLower(purl)] = true
		ranges[strings.ToLower(d.ID)] = d.Range
		comps = append(comps, component{"library", purl, d.ID, v, purl})
	}
	sort.SliceStable(comps[1:], func(i, j int) bool { return comps[1+i].PURL < comps[1+j].PURL })
	doc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"version":     1,
		"metadata":    map[string]any{"component": self},
		"components":  comps,
	}
	out, _ := json.Marshal(doc)
	return out, ranges
}

// nearestPopular returns the popular package id is one or two edits away
// from (and not itself, or a sub-package of it), with the distance.
func nearestPopular(id string) (string, int) {
	lower := strings.ToLower(id)
	if len(lower) < 6 {
		return "", 0
	}
	for _, p := range popularNuGetIDs {
		pl := strings.ToLower(p)
		if lower == pl || strings.HasPrefix(lower, pl+".") || len(pl) < 6 {
			continue
		}
		limit := 1
		if len(pl) >= 10 {
			limit = 2
		}
		if d := levenshtein(lower, pl, limit); d > 0 && d <= limit {
			return p, d
		}
	}
	return "", 0
}

// levenshtein is the edit distance between a and b, or limit+1 once it
// exceeds limit.
func levenshtein(a, b string, limit int) int {
	if d := len(a) - len(b); d > limit || -d > limit {
		return limit + 1
	}
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		best := cur[0]
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = prev[j] + 1
			if v := cur[j-1] + 1; v < cur[j] {
				cur[j] = v
			}
			if v := prev[j-1] + cost; v < cur[j] {
				cur[j] = v
			}
			if cur[j] < best {
				best = cur[j]
			}
		}
		if best > limit {
			return limit + 1
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func truncate(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
