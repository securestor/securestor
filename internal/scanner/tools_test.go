package scanner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fakeTool struct {
	Scanner
	name      string
	available bool
}

func (f fakeTool) Name() string             { return f.name }
func (f fakeTool) SupportedTypes() []string { return []string{"npm"} }
func (f fakeTool) IsAvailable() bool        { return f.available }
func (f fakeTool) Supports(t string) bool   { return t == "npm" }

func writeProgram(t *testing.T, path, script string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestToolsDescribeInstalledAndMissingScanners(t *testing.T) {
	root := t.TempDir()
	t.Setenv("PATH", filepath.Join(root, "bin")+":/usr/bin:/bin")
	t.Setenv("PYTHONPATH", "")
	reset := func() { programVersions.known, programVersions.retry = map[string]string{}, map[string]time.Time{} }
	reset()
	t.Cleanup(reset)
	// TruffleHog writes its version to stderr; dep-scan keeps it in its package metadata.
	writeProgram(t, filepath.Join(root, "bin", "trufflehog"), `echo "trufflehog 3.100.1" >&2`)
	writeProgram(t, filepath.Join(root, "bin", "depscan"), `echo "usage 1.2.3"`)
	if err := os.MkdirAll(filepath.Join(root, "owasp_depscan-6.3.2.dist-info"), 0o755); err != nil {
		t.Fatal(err)
	}

	registry := NewScannerRegistry()
	sm := &ScannerManager{registry: registry, pipeline: NewScanPipeline(registry)}
	for _, s := range []fakeTool{{name: "TruffleHog Secret Scanner", available: true}, {name: "OWASP Dep-Scan", available: true},
		{name: "Helm Chart Scanner", available: true}, {name: "Trivy OS/Container Scanner"}} {
		sm.RegisterScanner(s)
	}

	tools := map[string]ToolInfo{}
	for _, tool := range sm.Tools() {
		tools[tool.ID] = tool
	}
	if got := tools["trufflehog-secret-scanner"]; got.Status != ToolHealthy || len(got.Programs) != 1 || got.Programs[0].Version != "3.100.1" || len(got.Workflows) == 0 {
		t.Errorf("trufflehog: %+v", got)
	}
	if got := tools["owasp-dep-scan"]; len(got.Programs) != 1 || got.Programs[0].Version != "6.3.2" {
		t.Errorf("dep-scan: %+v", got)
	}
	if got := tools["helm-chart-scanner"]; got.Status != ToolHealthy || len(got.Programs) != 0 {
		t.Errorf("helm: %+v", got)
	}
	if got := tools["trivy-os-container-scanner"]; got.Status != ToolMissing || got.Message == "" {
		t.Errorf("trivy: %+v", got)
	}

	status, checks := sm.CheckTool(context.Background(), tools["trufflehog-secret-scanner"])
	if status != ToolHealthy || len(checks) != 1 || !checks[0].Passed {
		t.Errorf("health: %s %+v", status, checks)
	}
	writeProgram(t, filepath.Join(root, "bin", "trufflehog"), "exit 3")
	if status, checks = sm.CheckTool(context.Background(), tools["trufflehog-secret-scanner"]); status == ToolHealthy || checks[0].Passed {
		t.Errorf("broken program: %s %+v", status, checks)
	}
}

// Every name in the program table must be a scanner that exists, or its
// version silently disappears from the tools page.
func TestScannerProgramNamesExist(t *testing.T) {
	registry := NewScannerRegistry()
	sm := &ScannerManager{registry: registry, pipeline: NewScanPipeline(registry)}
	sm.registerAllScanners()
	known := map[string]bool{}
	ids := map[string]bool{}
	for _, info := range append(sm.Scanners(), sm.missing...) {
		known[info.Name] = true
		if id := ToolID(info.Name); ids[id] {
			t.Errorf("two scanners share the ID %q", id)
		} else {
			ids[id] = true
		}
	}
	for name := range scannerPrograms {
		if !known[name] {
			t.Errorf("no scanner is named %q", name)
		}
	}
}
