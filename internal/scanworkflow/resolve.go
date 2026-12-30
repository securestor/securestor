package scanworkflow

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/models"
)

// cacheTTL bounds how long a replica uses a tenant's workflow list without
// reading it again. Changes made on the same replica apply at once; changes
// made on another replica apply within this time.
const cacheTTL = 30 * time.Second

type cachedList struct {
	workflows []Workflow
	at        time.Time
}

// SystemWorkflow is a built-in workflow from the scanner registry.
type SystemWorkflow struct {
	Name          string
	ArtifactTypes []string
	Scanners      []string
	Timeout       time.Duration
}

// Catalog is what the resolver needs from the scanners.
type Catalog interface {
	// Installed names the scanners present on this server.
	Installed() map[string]bool
	// SystemWorkflows lists the built-in workflows.
	SystemWorkflows() []SystemWorkflow
	// SystemWorkflowFor names the built-in workflow for an artifact type.
	SystemWorkflowFor(artifactType string) string
}

// workflowLister is the part of Store the resolver reads.
type workflowLister interface {
	ListEnabled(ctx context.Context, tenantID uuid.UUID) ([]Workflow, error)
}

// Resolver picks the workflow and step plan for a scan.
type Resolver struct {
	store   workflowLister
	catalog Catalog

	mu    sync.Mutex
	cache map[uuid.UUID]cachedList
	now   func() time.Time
}

func NewResolver(store *Store, catalog Catalog) *Resolver {
	return &Resolver{store: store, catalog: catalog}
}

// enabled returns the tenant's enabled workflows, cached for cacheTTL.
func (r *Resolver) enabled(ctx context.Context, tenantID uuid.UUID) ([]Workflow, error) {
	now := time.Now()
	if r.now != nil {
		now = r.now()
	}
	r.mu.Lock()
	if c, ok := r.cache[tenantID]; ok && now.Sub(c.at) < cacheTTL {
		r.mu.Unlock()
		return c.workflows, nil
	}
	r.mu.Unlock()
	workflows, err := r.store.ListEnabled(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[uuid.UUID]cachedList{}
	}
	r.cache[tenantID] = cachedList{workflows: workflows, at: now}
	r.mu.Unlock()
	return workflows, nil
}

// Invalidate drops the tenant's cached workflows after a change.
func (r *Resolver) Invalidate(tenantID uuid.UUID) {
	r.mu.Lock()
	delete(r.cache, tenantID)
	r.mu.Unlock()
}

// SubjectOf describes an artifact for matching. An AI model in a Docker repository is a model here.
func SubjectOf(a *models.Artifact) Subject {
	filename, _ := a.Metadata["original_filename"].(string)
	if filename == "" {
		filename = a.Name
	}
	return Subject{RepositoryID: a.RepositoryID, Type: a.ScanType(), Tags: a.Tags, SizeBytes: a.Size, Filename: filename}
}

// Resolution is the workflow that applies to an artifact and what it will do.
type Resolution struct {
	Workflow Workflow      `json:"workflow"`
	Plan     []PlannedStep `json:"plan"`
	// Blocking lists required steps that cannot run; under the
	// fail_on_required policy the scan fails.
	Blocking []PlannedStep `json:"blocking,omitempty"`
}

// SystemID is the id of a built-in workflow.
func SystemID(name string) string { return "system:" + name }

// IsSystemID reports whether id names a built-in workflow.
func IsSystemID(id string) bool { return strings.HasPrefix(id, "system:") }

// System returns the built-in workflows as read-only workflows.
func System(catalog Catalog) []Workflow {
	sys := catalog.SystemWorkflows()
	out := make([]Workflow, 0, len(sys))
	for _, s := range sys {
		out = append(out, systemWorkflow(s))
	}
	return out
}

func systemWorkflow(s SystemWorkflow) Workflow {
	timeout := int(s.Timeout / time.Second)
	if timeout <= 0 {
		timeout = DefaultStepTimeout
	}
	steps := make([]Step, 0, len(s.Scanners))
	for _, name := range s.Scanners {
		steps = append(steps, Step{Scanner: name, TimeoutSeconds: DefaultStepTimeout})
	}
	return Workflow{
		ID:     SystemID(s.Name),
		System: true,
		Definition: Definition{
			Name:        "System: " + s.Name,
			Description: "Built-in workflow, used when none of your workflows applies to the artifact.",
			Enabled:     true,
			Priority:    MaxPriority,
			Scope:       Scope{ArtifactTypes: append([]string(nil), s.ArtifactTypes...), RepositoryIDs: []uuid.UUID{}, Tags: []string{}},
			Steps:       steps,
			Execution:   Execution{MaxConcurrency: 10, FailurePolicy: FailureContinue, TimeoutSeconds: timeout},
		},
	}
}

// Resolve picks the tenant's workflow for subj, or the built-in one for its type.
func (r *Resolver) Resolve(ctx context.Context, tenantID uuid.UUID, subj Subject) (Resolution, error) {
	workflows, err := r.enabled(ctx, tenantID)
	if err != nil {
		return Resolution{}, err
	}
	installed := r.catalog.Installed()
	if w := Select(workflows, subj); w != nil {
		plan := w.Plan(subj, installed)
		return Resolution{Workflow: *w, Plan: plan, Blocking: Blocking(plan, w.Execution.FailurePolicy)}, nil
	}
	return r.systemResolution(subj, installed), nil
}

// Preview plans an unsaved or stored definition against subj, whether or not
// its scope matches, and says whether it would be chosen.
func (r *Resolver) Preview(d Definition, subj Subject) (plan []PlannedStep, inScope bool) {
	return d.Plan(subj, r.catalog.Installed()), d.Scope.Matches(subj)
}

func (r *Resolver) systemResolution(subj Subject, installed map[string]bool) Resolution {
	name := r.catalog.SystemWorkflowFor(subj.Type)
	for _, s := range r.catalog.SystemWorkflows() {
		if s.Name == name {
			w := systemWorkflow(s)
			return Resolution{Workflow: w, Plan: w.Plan(subj, installed)}
		}
	}
	w := systemWorkflow(SystemWorkflow{Name: name})
	return Resolution{Workflow: w, Plan: []PlannedStep{}}
}

// Installed exposes the catalog's installed scanners.
func (r *Resolver) Installed() map[string]bool { return r.catalog.Installed() }

// SystemWorkflows exposes the built-in workflows.
func (r *Resolver) SystemWorkflows() []Workflow { return System(r.catalog) }

// EmptyCatalog is a Catalog with no scanners, for servers without a scanner
// manager.
type EmptyCatalog struct{}

func (EmptyCatalog) Installed() map[string]bool        { return map[string]bool{} }
func (EmptyCatalog) SystemWorkflows() []SystemWorkflow { return nil }
func (EmptyCatalog) SystemWorkflowFor(string) string   { return "generic" }
