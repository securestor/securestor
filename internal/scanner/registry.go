package scanner

import (
	"fmt"
	"log/slog"
	"sync"
)

// ScannerRegistry manages scanner registration and selection
type ScannerRegistry struct {
	scanners  map[string]Scanner
	workflows map[string]*WorkflowConfig
	mu        sync.RWMutex
}

// WorkflowConfig defines scanner workflows for different artifact types
type WorkflowConfig struct {
	Name          string
	ArtifactTypes []string
	Scanners      []string
	Parallel      bool
	Timeout       string
	Priority      []string
}

// NewScannerRegistry creates a new scanner registry
func NewScannerRegistry() *ScannerRegistry {
	registry := &ScannerRegistry{
		scanners:  make(map[string]Scanner),
		workflows: make(map[string]*WorkflowConfig),
	}

	// Initialize default workflows
	registry.initializeDefaultWorkflows()

	return registry
}

// RegisterScanner registers a new scanner
func (r *ScannerRegistry) RegisterScanner(scanner Scanner) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	name := scanner.Name()
	if _, exists := r.scanners[name]; exists {
		return fmt.Errorf("scanner %s already registered", name)
	}

	// Only register if scanner is available
	if !scanner.IsAvailable() {
		return fmt.Errorf("scanner %s is not available", name)
	}

	r.scanners[name] = scanner
	slog.Info("scanner registered", "scanner", name, "artifact_types", scanner.SupportedTypes())
	return nil
}

// GetScannersForType returns all scanners that support the given artifact type
func (r *ScannerRegistry) GetScannersForType(artifactType string) []Scanner {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var matchingScanners []Scanner
	for _, scanner := range r.scanners {
		for _, supportedType := range scanner.SupportedTypes() {
			if supportedType == artifactType || supportedType == "generic" {
				matchingScanners = append(matchingScanners, scanner)
				break
			}
		}
	}

	return matchingScanners
}

// GetScannersByWorkflow returns scanners for a specific workflow
func (r *ScannerRegistry) GetScannersByWorkflow(workflowName string) ([]Scanner, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	workflow, exists := r.workflows[workflowName]
	if !exists {
		return nil, fmt.Errorf("workflow %s not found", workflowName)
	}

	var scanners []Scanner
	for _, scannerName := range workflow.Scanners {
		if scanner, exists := r.scanners[scannerName]; exists {
			scanners = append(scanners, scanner)
		}
	}

	return scanners, nil
}

// RegisterWorkflow registers a new workflow configuration
func (r *ScannerRegistry) RegisterWorkflow(workflow *WorkflowConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.workflows[workflow.Name] = workflow
	slog.Debug("scan workflow registered", "workflow", workflow.Name, "artifact_types", workflow.ArtifactTypes)
}

// initializeDefaultWorkflows sets up the default scanning workflows
func (r *ScannerRegistry) initializeDefaultWorkflows() {
	// PyPI/Python Workflow - Comprehensive Python security scanning
	r.workflows["python"] = &WorkflowConfig{
		Name:          "python",
		ArtifactTypes: []string{"pypi", "python", "wheel", "sdist"},
		Scanners:      []string{"Syft/Grype", "OSV-Scanner (SBOM-based CVE)", "OWASP Dep-Scan", "Bandit", "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "5m",
		Priority:      []string{"Bandit", "Syft/Grype", "OWASP Dep-Scan"},
	}

	// Docker Workflow - Container security scanning
	r.workflows["docker"] = &WorkflowConfig{
		Name:          "docker",
		ArtifactTypes: []string{"docker"},
		Scanners:      []string{"Docker/OCI Manifest Scanner (Syft+Grype+Trivy)", "Syft/Grype", "Trivy OS/Container Scanner", "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "10m",
		Priority:      []string{"Trivy OS/Container Scanner", "Syft/Grype"},
	}

	// Maven Workflow - Java dependency scanning
	r.workflows["maven"] = &WorkflowConfig{
		Name:          "maven",
		ArtifactTypes: []string{"maven"},
		Scanners:      []string{"Syft/Grype", "OSV-Scanner (SBOM-based CVE)", "OWASP Dep-Scan", "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "5m",
		Priority:      []string{"Syft/Grype", "OWASP Dep-Scan"},
	}

	// NPM Workflow - JavaScript/Node.js security scanning
	r.workflows["npm"] = &WorkflowConfig{
		Name:          "npm",
		ArtifactTypes: []string{"npm", "nodejs", "javascript"},
		Scanners:      []string{"NPM Package Scanner (OWASP dep-scan + Blint)", "Syft/Grype", "OSV-Scanner (SBOM-based CVE)", "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "5m",
		Priority:      []string{"NPM Package Scanner (OWASP dep-scan + Blint)", "Syft/Grype"},
	}

	// NuGet Workflow - .NET packages: install-time code, dependency CVEs, secrets
	r.workflows["nuget"] = &WorkflowConfig{
		Name:          "nuget",
		ArtifactTypes: []string{"nuget", "nupkg", "dotnet"},
		Scanners:      []string{nugetScannerName, "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "5m",
		Priority:      []string{nugetScannerName},
	}

	// Go modules: known vulnerabilities of the versions go.mod requires, and secrets
	r.workflows["go"] = &WorkflowConfig{
		Name:          "go",
		ArtifactTypes: []string{"go", "golang"},
		Scanners:      []string{"Syft/Grype", "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "5m",
		Priority:      []string{"Syft/Grype"},
	}

	// Rust crates: known vulnerabilities of the versions in Cargo.lock, and secrets
	r.workflows["cargo"] = &WorkflowConfig{
		Name:          "cargo",
		ArtifactTypes: []string{"cargo", "crate"},
		Scanners:      []string{"Syft/Grype", "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "5m",
		Priority:      []string{"Syft/Grype"},
	}

	// Debian packages: known vulnerabilities of the programs and libraries they bring, and secrets
	r.workflows["apt"] = &WorkflowConfig{
		Name:          "apt",
		ArtifactTypes: []string{"apt", "deb"},
		Scanners:      []string{"Syft/Grype", "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "5m",
		Priority:      []string{"Syft/Grype"},
	}

	// RPM packages: the same as for Debian packages
	r.workflows["rpm"] = &WorkflowConfig{
		Name:          "rpm",
		ArtifactTypes: []string{"rpm"},
		Scanners:      []string{"Syft/Grype", "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "5m",
		Priority:      []string{"Syft/Grype"},
	}

	// Conan recipes and packages: known vulnerabilities of the library and what is built into it,
	// and secrets
	r.workflows["conan"] = &WorkflowConfig{
		Name:          "conan",
		ArtifactTypes: []string{"conan"},
		Scanners:      []string{"Syft/Grype", "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "5m",
		Priority:      []string{"Syft/Grype"},
	}

	// Terraform modules: insecure settings, secrets, and known vulnerabilities of programs they bring
	r.workflows["terraform"] = &WorkflowConfig{
		Name:          "terraform",
		ArtifactTypes: []string{"terraform", "opentofu"},
		Scanners:      []string{terraformScannerName, "Syft/Grype", "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "5m",
		Priority:      []string{terraformScannerName},
	}

	r.workflows["firmware"] = &WorkflowConfig{
		Name:          "firmware",
		ArtifactTypes: []string{"firmware"},
		Scanners:      []string{"Embedded Integrity Scanner", "Firmware Analysis Scanner", "Firmware SBOM Scanner", "Syft/Grype", "TruffleHog Secret Scanner", blintScannerName},
		Parallel:      true,
		Timeout:       "10m",
		Priority:      []string{"Embedded Integrity Scanner", "Firmware Analysis Scanner"},
	}

	r.workflows["ota"] = &WorkflowConfig{
		Name:          "ota",
		ArtifactTypes: []string{"ota"},
		Scanners:      []string{"Embedded Integrity Scanner", "Firmware Analysis Scanner", "Firmware SBOM Scanner", "Syft/Grype", "TruffleHog Secret Scanner", blintScannerName},
		Parallel:      true,
		Timeout:       "10m",
		Priority:      []string{"Embedded Integrity Scanner", "Firmware Analysis Scanner"},
	}

	r.workflows["sdk"] = &WorkflowConfig{
		Name:          "sdk",
		ArtifactTypes: []string{"sdk"},
		Scanners:      []string{"Embedded Integrity Scanner", "Firmware SBOM Scanner", "Syft/Grype", "OSV-Scanner (SBOM-based CVE)", "TruffleHog Secret Scanner", blintScannerName},
		Parallel:      true,
		Timeout:       "10m",
		Priority:      []string{"Embedded Integrity Scanner", "Firmware Analysis Scanner"},
	}

	r.workflows["fpga"] = &WorkflowConfig{
		Name:          "fpga",
		ArtifactTypes: []string{"fpga"},
		Scanners:      []string{"Embedded Integrity Scanner", "TruffleHog Secret Scanner", blintScannerName},
		Parallel:      true,
		Timeout:       "5m",
		Priority:      []string{"Embedded Integrity Scanner", "Firmware Analysis Scanner"},
	}

	// Helm charts: chart misconfiguration, RBAC and supply-chain checks, plus secrets.
	r.workflows["helm"] = &WorkflowConfig{
		Name:          "helm",
		ArtifactTypes: []string{"helm"},
		Scanners:      []string{"Helm Chart Scanner", "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "5m",
		Priority:      []string{"Helm Chart Scanner"},
	}

	// AI models: static model-loading safety (pickle, Keras, safetensors, GGUF, ONNX),
	// license terms and secrets. The weight-statistics backdoor scanner is advisory and
	// opt-in through tenant workflows. Models run to tens of gigabytes, hence the timeout;
	// the model scanner itself reads only headers, configs and pickle streams.
	r.workflows["model"] = &WorkflowConfig{
		Name:          "model",
		ArtifactTypes: []string{"model"},
		Scanners:      []string{"ai-model-security", "Firmware SBOM Scanner", "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "30m",
		Priority:      []string{"ai-model-security"},
	}

	// Datasets: PII, format and schema validation, poisoning indicators, CSV injection and
	// secrets, on bounded samples of the data.
	r.workflows["dataset"] = &WorkflowConfig{
		Name:          "dataset",
		ArtifactTypes: []string{"dataset"},
		Scanners:      []string{"dataset-security", "TruffleHog Secret Scanner"},
		Parallel:      true,
		Timeout:       "30m",
		Priority:      []string{"dataset-security"},
	}

	// Generic Workflow - Fallback for unknown types. Syft/Grype matches the packages found in
	// the file itself (a JAR, or a source zip with a pom.xml or lock file); the SBOM scanner
	// matches an SBOM the publisher uploaded or bundled, and otherwise has nothing to do.
	r.workflows["generic"] = &WorkflowConfig{
		Name:          "generic",
		ArtifactTypes: []string{"generic"},
		Scanners:      []string{"Firmware SBOM Scanner", "Syft/Grype", "TruffleHog Secret Scanner", blintScannerName},
		Parallel:      false,
		Timeout:       "5m",
		Priority:      []string{"TruffleHog Secret Scanner"},
	}
}

// GetWorkflowForType returns the appropriate workflow for an artifact type
func (r *ScannerRegistry) GetWorkflowForType(artifactType string) *WorkflowConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()

	for _, workflow := range r.workflows {
		for _, supportedType := range workflow.ArtifactTypes {
			if supportedType == artifactType {
				return workflow
			}
		}
	}

	// Return generic workflow as fallback
	return r.workflows["generic"]
}

// GetScannersByArtifactType returns scanners for a specific artifact type by finding the appropriate workflow
func (r *ScannerRegistry) GetScannersByArtifactType(artifactType string) ([]Scanner, error) {
	workflow := r.GetWorkflowForType(artifactType)
	if workflow == nil {
		return []Scanner{}, fmt.Errorf("no workflow found for artifact type: %s", artifactType)
	}

	return r.GetScannersByWorkflow(workflow.Name)
}
