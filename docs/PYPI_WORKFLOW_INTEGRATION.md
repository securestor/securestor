# PyPI Integration with Workflow System

> **Superseded.** `configs/workflows.json`, `internal/scanner/workflow.go` and
> `internal/config/workflow_config.go` were removed. Scan workflows are now
> defined per tenant and stored in the database; see
> [SCAN_WORKFLOWS.md](SCAN_WORKFLOWS.md). The built-in Python workflow lives in
> `internal/scanner/registry.go`.

This document explains how PyPI package scanning has been integrated with the existing SecureStore workflow registry system instead of creating separate standalone services.

## Architecture Changes

### Before: Standalone PyPI Services
- **PyPIScanner**: Separate service with own interfaces
- **PyPIComplianceService**: Standalone compliance checking
- **OPAService**: Separate OPA integration

### After: Workflow System Integration
- **PyPIScanner**: Implements `Scanner` interface for workflow compatibility
- **WorkflowRegistry**: Handles PyPI packages through existing infrastructure
- **Python Policy**: OPA policy integrated with workflow decision system

## Components

### 1. PyPI Scanner (`internal/scanner/pypi_scanner.go`)
Now implements the standard `Scanner` interface:
- `Name()`: Returns "pypi"
- `SupportedTypes()`: Returns ["python", "pypi", "wheel", "sdist"]
- `Scan()`: Performs safety + bandit scans, returns standard `ScanResult`
- `IsAvailable()`: Checks for safety/bandit dependencies
- `Supports()`: Validates artifact type compatibility

### 2. Workflow Configuration (`configs/workflows.json`)
Updated PythonWorkflow to include:
- **Artifact Types**: python, pypi, wheel, sdist
- **Scanners**: pypi (first), syft, depscan, grype
- **Policy Path**: `/v1/data/securestor/python_policy`

### 3. PyPI Scanner Registration (`internal/scanner/workflow.go`)
Added `NewPyPIAdapter()` function for workflow registration.

### 4. Workflow Builder (`internal/config/workflow_config.go`)
Added "pypi" case to scanner switch statement.

### 5. Python Policy (`policies/python_policy.rego`)
OPA policy that works with workflow scan results:
- Checks vulnerability counts and severity
- Validates Python package metadata
- Integrates with scanner output format
- Returns standard decision format

## Benefits of Integration

### 1. Unified Architecture
- Single scanning pipeline for all artifact types
- Consistent policy evaluation framework
- Shared orchestration and result processing

### 2. Reused Infrastructure
- Leverages existing workflow service
- Uses established OPA integration
- Benefits from existing monitoring and logging

### 3. Simplified Configuration
- Single workflow configuration file
- Consistent scanner registration process
- Unified policy management

### 4. Easier Maintenance
- Fewer separate services to maintain
- Consistent interfaces across scanners
- Shared error handling and retry logic

## Usage Example

```go
// Load workflow configuration
config, err := config.LoadWorkflowConfig("configs/workflows.json")

// Build workflow registry
registry, err := config.BuildWorkflowRegistry(config)

// Get Python workflow for PyPI packages
workflow := registry.Get("python")

// Workflow automatically includes PyPI scanner
// along with other configured scanners (syft, depscan, grype)
```

## Scan Flow

1. **Upload**: PyPI package uploaded via API
2. **Workflow Selection**: System identifies artifact as "python" type
3. **Scanner Execution**: 
   - PyPI scanner runs (safety + bandit)
   - Additional scanners run (syft, grype, etc.)
4. **Policy Evaluation**: Combined results sent to OPA python_policy
5. **Decision**: Allow/quarantine/block based on policy rules

## File Locations

- Scanner: `internal/scanner/pypi_scanner.go`
- Workflow Config: `configs/workflows.json`
- Scanner Registration: `internal/scanner/workflow.go`
- Config Builder: `internal/config/workflow_config.go`
- Policy: `policies/python_policy.rego`
- Test: `cmd/test-pypi-integration/main.go`

This integration provides a more maintainable and consistent approach to PyPI package security scanning while leveraging the existing proven workflow infrastructure.