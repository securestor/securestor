package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/sbom"
	"github.com/securestor/securestor/internal/toolenv"
)

const depScanScannerName = "OWASP Dep-Scan"

// DepScanScanner matches an artifact's packages against OWASP dep-scan's
// vulnerability database.
type DepScanScanner struct{}

func NewDepScanScanner() *DepScanScanner { return &DepScanScanner{} }

func (s *DepScanScanner) Name() string { return depScanScannerName }

func (s *DepScanScanner) SupportedTypes() []string {
	return []string{"npm", "maven", "pypi", "docker"}
}

func (s *DepScanScanner) IsAvailable() bool {
	_, err := exec.LookPath(depScanProgram)
	return err == nil && !depScanOff()
}

func (s *DepScanScanner) Supports(artifactType string) bool {
	return slices.Contains(s.SupportedTypes(), artifactType)
}

func (s *DepScanScanner) Scan(ctx context.Context, artifactPath string, artifactType string) (*ScanResult, error) {
	return s.ScanWithMetadata(ctx, artifactPath, artifactType, nil)
}

func (s *DepScanScanner) ScanWithMetadata(ctx context.Context, artifactPath string, artifactType string, metadata map[string]interface{}) (*ScanResult, error) {
	start := time.Now()
	found, packages, err := runDepScan(ctx, artifactPath, artifactType, metadata)
	if err != nil {
		return nil, err
	}
	return &ScanResult{
		ScannerName:     s.Name(),
		ScannerVersion:  "latest",
		ArtifactType:    artifactType,
		Vulnerabilities: found,
		Summary:         calculateSummary(found),
		ScanDuration:    time.Since(start).Seconds(),
		Metadata:        map[string]interface{}{"scan_type": "depscan", "packages": packages},
	}, nil
}

// runDepScan lists the artifact's packages and has dep-scan match them. It
// returns the findings and the number of packages.
//
// dep-scan can also read an artifact itself, but then it runs package managers
// on it. Given a list of packages, it only looks them up.
func runDepScan(ctx context.Context, artifactPath, artifactType string, metadata map[string]interface{}) ([]Vulnerability, int, error) {
	bom, packages, err := depScanInput(ctx, artifactPath, artifactType, metadata)
	if err != nil || packages == 0 {
		return []Vulnerability{}, 0, err
	}
	env, err := depScanDB.ensure(ctx)
	if err != nil {
		return nil, 0, err
	}
	dir, err := os.MkdirTemp("", "depscan-")
	if err != nil {
		return nil, 0, err
	}
	defer os.RemoveAll(dir)
	const name = "packages.json"
	input, reports := filepath.Join(dir, name), filepath.Join(dir, "reports")
	if err := os.WriteFile(input, bom, 0o600); err != nil {
		return nil, 0, err
	}
	for _, d := range []string{reports, filepath.Join(dir, "home")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return nil, 0, err
		}
	}

	cmd := toolenv.Command(ctx, "python3", "-m", "depscan.cli", "--bom", input, "--reports-dir", reports, "--no-banner", "--no-vuln-table")
	// Runs that share a home folder fail when they create its cache at the same time
	home := filepath.Join(dir, "home")
	cmd.Env = append(env, "HOME="+home, "XDG_CACHE_HOME="+filepath.Join(home, "cache"),
		"XDG_CONFIG_HOME="+filepath.Join(home, "config"), "XDG_DATA_HOME="+filepath.Join(home, "data"))
	if os.Getenv("PYTHONPATH") == "" {
		cmd.Env = append(cmd.Env, "PYTHONPATH=/opt/python-tools")
	}
	cmd.Dir = dir // it reads settings from the current folder
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return nil, 0, fmt.Errorf("dep-scan did not finish in time: %w", ctx.Err())
	}
	if err != nil { // findings do not change its exit code
		return nil, 0, fmt.Errorf("dep-scan failed: %w: %s", err, lastOutput(output))
	}
	// The report has the name of the input. When nothing matched there is none,
	// only this message.
	report, err := os.ReadFile(filepath.Join(reports, name))
	if errors.Is(err, os.ErrNotExist) && bytes.Contains(output, []byte("No vulnerabilities found!")) {
		return []Vulnerability{}, packages, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("dep-scan wrote no report: %s", lastOutput(output))
	}
	found, err := parseDepScanReport(report)
	if err != nil {
		return nil, 0, fmt.Errorf("dep-scan's report could not be read: %w", err)
	}
	return found, packages, nil
}

func lastOutput(output []byte) string {
	text := strings.TrimSpace(strings.ToValidUTF8(string(output), ""))
	if len(text) > 400 {
		text = strings.ToValidUTF8(text[len(text)-400:], "")
	}
	return text
}

// depScanInput returns a CycloneDX list of the artifact's packages: the
// artifact itself if it is one, or what Syft finds in it and its own manifest
// declares.
func depScanInput(ctx context.Context, path, artifactType string, metadata map[string]interface{}) ([]byte, int, error) {
	isSBOM, err := sbom.IsFile(path)
	if err != nil {
		return nil, 0, err
	}
	if isSBOM {
		return depScanSBOM(ctx, path)
	}

	staged, cleanup, err := stageForSyft(path, originalFilename(metadata), artifactType)
	if err != nil {
		return nil, 0, err
	}
	defer cleanup()
	_, doc, err := syftCycloneDX(ctx, staged)
	if err != nil {
		return nil, 0, err
	}
	var comps []packageComponent
	seen := map[string]bool{}
	add := func(c packageComponent) {
		if c.PURL != "" && !seen[c.PURL] {
			seen[c.PURL] = true
			comps = append(comps, c)
		}
	}
	for _, c := range doc.Components {
		purl, _, _ := strings.Cut(c.PURL, "#")
		add(packageComponent{Name: c.Name, Version: c.Version, PURL: purl})
	}
	if artifactType != "docker" {
		for _, c := range manifestComponents(ctx, staged) {
			add(c)
		}
	}
	data, err := withBOMMetadata(componentSBOM(comps))
	return data, len(comps), err
}

// depScanSBOM returns an SBOM as CycloneDX JSON, the only format of which
// dep-scan writes a report.
func depScanSBOM(ctx context.Context, path string) ([]byte, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	var doc cycloneDX
	if json.Unmarshal(data, &doc) != nil || doc.BOMFormat != "CycloneDX" {
		if data, doc, err = syftCycloneDX(ctx, "convert", path); err != nil {
			return nil, 0, err
		}
	}
	data, err = withBOMMetadata(data)
	return data, len(doc.Components), err
}

// syftCycloneDX runs Syft and returns its CycloneDX document.
func syftCycloneDX(ctx context.Context, args ...string) ([]byte, cycloneDX, error) {
	var doc cycloneDX
	var stdout, stderr bytes.Buffer
	cmd := toolenv.Command(ctx, "syft", append(args, "-o", "cyclonedx-json", "-q")...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, doc, fmt.Errorf("syft could not list the packages: %w: %s", err, lastOutput(stderr.Bytes()))
	}
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		return nil, doc, fmt.Errorf("syft's package list could not be read: %w", err)
	}
	return stdout.Bytes(), doc, nil
}

// withBOMMetadata adds the "metadata" that dep-scan needs to write its report
// (it crashes without it, though the format does not require it).
func withBOMMetadata(data []byte) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var metadata map[string]json.RawMessage
	if json.Unmarshal(doc["metadata"], &metadata) == nil && metadata != nil {
		return data, nil
	}
	doc["metadata"] = json.RawMessage(`{"tools":{"components":[]}}`)
	return json.Marshal(doc)
}

type cycloneDX struct {
	BOMFormat  string `json:"bomFormat"`
	Components []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"components"`
	Vulnerabilities *[]depScanFinding `json:"vulnerabilities"`
}

type depScanFinding struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Detail      string `json:"detail"`
	Affects     []struct {
		Ref      string `json:"ref"`
		Versions []struct {
			Version string `json:"version"`
			Status  string `json:"status"`
		} `json:"versions"`
	} `json:"affects"`
	Ratings []struct {
		Severity string          `json:"severity"`
		Score    json.RawMessage `json:"score"` // a number, or text
	} `json:"ratings"`
	Source struct {
		URL string `json:"url"`
	} `json:"source"`
	Advisories []struct {
		URL string `json:"url"`
	} `json:"advisories"`
}

// parseDepScanReport reads the findings of a CycloneDX vulnerability report.
func parseDepScanReport(data []byte) ([]Vulnerability, error) {
	var doc cycloneDX
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.Vulnerabilities == nil {
		return nil, fmt.Errorf("it has no list of vulnerabilities")
	}
	found := []Vulnerability{}
	for _, f := range *doc.Vulnerabilities {
		if f.ID == "" {
			continue
		}
		v := Vulnerability{ID: f.ID, CVE: ExtractCVE(f.ID), Severity: "UNKNOWN", Description: f.Description}
		if v.Description == "" {
			v.Description = f.Detail
		}
		for _, r := range f.Ratings {
			if s := normalizeSeverity(r.Severity); severityOrder[s] > severityOrder[v.Severity] {
				v.Severity = s
			}
			var score float64
			if json.Unmarshal([]byte(strings.Trim(string(r.Score), `"`)), &score) == nil && score > v.CVSS {
				v.CVSS = score
			}
		}
		if strings.HasPrefix(f.ID, "MAL-") { // a malicious package, often without a rating
			v.Severity = "CRITICAL"
		}
		if f.Source.URL != "" {
			v.References = append(v.References, f.Source.URL)
		}
		for _, a := range f.Advisories {
			if a.URL != "" && !slices.Contains(v.References, a.URL) {
				v.References = append(v.References, a.URL)
			}
		}
		packages := 0
		for _, a := range f.Affects {
			one := v
			one.Package, one.Version = packageOfPURL(a.Ref)
			if one.Package == "" {
				continue
			}
			for _, version := range a.Versions {
				if version.Status == "unaffected" && version.Version != "" && version.Version != "*" {
					one.FixedIn = version.Version
				}
			}
			one.Title = one.ID + " in " + one.Package
			found = append(found, one)
			packages++
		}
		if packages == 0 { // never lose a finding
			v.Title = v.ID
			found = append(found, v)
		}
	}
	return found, nil
}

var severityOrder = map[string]int{"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

// packageOfPURL returns the name and version the other scanners use for a
// package, so that the same finding from two scanners counts once.
func packageOfPURL(purl string) (name, version string) {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return "", ""
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	kind, rest, _ := strings.Cut(rest, "/")
	if i := strings.LastIndex(rest, "@"); i > 0 {
		rest, version = rest[:i], rest[i+1:]
	}
	if kind == "maven" { // the artifact ID alone
		rest = rest[strings.LastIndex(rest, "/")+1:]
	}
	decode := func(s string) string {
		if d, err := url.PathUnescape(s); err == nil {
			return d
		}
		return s
	}
	return decode(rest), decode(version)
}
