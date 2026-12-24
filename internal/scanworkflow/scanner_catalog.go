package scanworkflow

import (
	"time"

	"github.com/securestor/securestor/internal/scanner"
)

// ScannerCatalog adapts the scanner manager to Catalog.
type ScannerCatalog struct {
	Manager *scanner.ScannerManager
}

func (c ScannerCatalog) Installed() map[string]bool { return c.Manager.Installed() }

func (c ScannerCatalog) SystemWorkflowFor(artifactType string) string {
	return c.Manager.SystemWorkflowFor(artifactType)
}

func (c ScannerCatalog) SystemWorkflows() []SystemWorkflow {
	built := c.Manager.SystemWorkflows()
	out := make([]SystemWorkflow, 0, len(built))
	for _, w := range built {
		timeout, _ := time.ParseDuration(w.Timeout)
		out = append(out, SystemWorkflow{Name: w.Name, ArtifactTypes: w.ArtifactTypes, Scanners: w.Scanners, Timeout: timeout})
	}
	return out
}
