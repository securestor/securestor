package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/scanworkflow"
)

// WorkflowsHandler serves tenants' scan workflows: which scanners run, in what
// conditions, for which artifacts. Workflows are stored per tenant
// (scanworkflow.Store); built-in system workflows are listed read-only.
type WorkflowsHandler struct {
	store     *scanworkflow.Store
	resolver  *scanworkflow.Resolver
	scanners  *scanner.ScannerManager
	runs      *repository.WorkflowRepository
	artifacts artifactLookup
	// Triggers and gates; nil until SetAutomation.
	runner   *scanworkflow.Runner
	enforcer *scanworkflow.Enforcer
	vulnData scanworkflow.VulnerabilityData
	// runCtx bounds manual trigger runs, which outlive their request.
	runCtx context.Context
}

// SetAutomation enables trigger runs and gate evaluation. ctx is the server's
// lifetime; manual runs stop when it ends.
func (h *WorkflowsHandler) SetAutomation(ctx context.Context, runner *scanworkflow.Runner, enforcer *scanworkflow.Enforcer,
	vulnData scanworkflow.VulnerabilityData) {
	h.runCtx, h.runner, h.enforcer, h.vulnData = ctx, runner, enforcer, vulnData
}

type artifactLookup interface {
	GetByIDAndTenant(id, tenantID uuid.UUID) (*models.Artifact, error)
}

// NewWorkflowsHandler wires the handler. scanners may be nil when no scanner
// is installed; the catalog is then empty.
func NewWorkflowsHandler(store *scanworkflow.Store, resolver *scanworkflow.Resolver, scanners *scanner.ScannerManager,
	runs *repository.WorkflowRepository, artifacts artifactLookup) *WorkflowsHandler {
	if resolver == nil {
		resolver = scanworkflow.NewResolver(store, scanworkflow.EmptyCatalog{})
	}
	return &WorkflowsHandler{store: store, resolver: resolver, scanners: scanners, runs: runs, artifacts: artifacts}
}

// RegisterRoutes mounts the workflow API under rg (/api/v1).
func (h *WorkflowsHandler) RegisterRoutes(rg *gin.RouterGroup) {
	g := rg.Group("/workflows")
	g.GET("", h.List)
	g.GET("/scanners", h.Scanners)
	g.GET("/resolve", h.Resolve)
	g.POST("/dry-run", h.DryRun)
	g.POST("", h.Create)
	g.GET("/:id", h.Get)
	g.PUT("/:id", h.Update)
	g.DELETE("/:id", h.Delete)
	g.POST("/:id/enable", h.Enable)
	g.POST("/:id/disable", h.Disable)
	g.GET("/:id/versions", h.Versions)
	g.GET("/:id/statistics", h.Statistics)
	g.POST("/:id/dry-run", h.DryRunSaved)
	g.POST("/:id/run", h.RunNow)
	g.GET("/:id/runs", h.Runs)
}

func workflowCaller(c *gin.Context) (tenantID, userID uuid.UUID, ok bool) {
	t, _ := c.Get("tenant_id")
	u, _ := c.Get("user_id")
	tenantID, _ = t.(uuid.UUID)
	userID, _ = u.(uuid.UUID)
	if tenantID == uuid.Nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant context required"})
		return uuid.Nil, uuid.Nil, false
	}
	return tenantID, userID, true
}

// workflowID parses a stored workflow's id; system workflows are read-only.
func workflowID(c *gin.Context, write bool) (uuid.UUID, bool) {
	raw := c.Param("id")
	if scanworkflow.IsSystemID(raw) {
		if write {
			c.JSON(http.StatusForbidden, gin.H{"error": "Built-in workflows cannot be changed; create your own workflow instead"})
		} else {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Built-in workflows have no stored versions"})
		}
		return uuid.Nil, false
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
		return uuid.Nil, false
	}
	return id, true
}

func (h *WorkflowsHandler) installed() map[string]bool {
	if h.resolver == nil {
		return map[string]bool{}
	}
	return h.resolver.Installed()
}

func (h *WorkflowsHandler) system() []scanworkflow.Workflow {
	if h.resolver == nil {
		return []scanworkflow.Workflow{}
	}
	return h.resolver.SystemWorkflows()
}

// respondStoreError maps store errors to responses.
func respondStoreError(c *gin.Context, err error, what string) {
	switch {
	case errors.Is(err, scanworkflow.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
	case errors.Is(err, scanworkflow.ErrVersionConflict):
		c.JSON(http.StatusConflict, gin.H{"error": "Someone else changed this workflow. Reload it and apply your changes again."})
	case errors.Is(err, scanworkflow.ErrDuplicateName):
		c.JSON(http.StatusConflict, gin.H{"error": "A workflow with this name already exists"})
	default:
		respondInternal(c, err, what)
	}
}

// List handles GET /workflows: the tenant's workflows and the built-in ones.
func (h *WorkflowsHandler) List(c *gin.Context) {
	tenantID, _, ok := workflowCaller(c)
	if !ok {
		return
	}
	workflows, err := h.store.List(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "Failed to load workflows")
		return
	}
	c.JSON(http.StatusOK, gin.H{"workflows": workflows, "system": h.system()})
}

// Scanners handles GET /workflows/scanners: the installed scanners a step can use.
func (h *WorkflowsHandler) Scanners(c *gin.Context) {
	out := []scanner.ScannerInfo{}
	if h.scanners != nil {
		out = h.scanners.Scanners()
	}
	data := gin.H{"available": false}
	if h.vulnData != nil {
		if built, ok := h.vulnData(); ok {
			data = gin.H{"available": true, "built_at": built}
		}
	}
	c.JSON(http.StatusOK, gin.H{"scanners": out, "vulnerability_data": data})
}

// Get handles GET /workflows/:id, for stored and built-in workflows.
func (h *WorkflowsHandler) Get(c *gin.Context) {
	tenantID, _, ok := workflowCaller(c)
	if !ok {
		return
	}
	if raw := c.Param("id"); scanworkflow.IsSystemID(raw) {
		for _, w := range h.system() {
			if w.ID == raw {
				c.JSON(http.StatusOK, gin.H{"workflow": w})
				return
			}
		}
		c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
		return
	}
	id, ok := workflowID(c, false)
	if !ok {
		return
	}
	w, err := h.store.Get(c.Request.Context(), tenantID, id)
	if err != nil {
		respondStoreError(c, err, "Failed to load workflow")
		return
	}
	c.JSON(http.StatusOK, gin.H{"workflow": w})
}

type workflowRequest struct {
	scanworkflow.Definition
	// Version is the version being replaced (updates only).
	Version    int    `json:"version"`
	ChangeNote string `json:"change_note"`
}

// bindDefinition reads, normalizes and validates a definition. It answers the
// request itself when the definition is invalid.
func (h *WorkflowsHandler) bindDefinition(c *gin.Context) (workflowRequest, bool) {
	var req workflowRequest
	req.Priority = scanworkflow.DefaultPriority // when the request has none; 0 is a valid priority
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid workflow"})
		return req, false
	}
	req.Definition.Normalize()
	if strings.Contains(req.ChangeNote, "\x00") {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "Invalid workflow",
			"fields": []scanworkflow.FieldError{{Field: "change_note", Message: "Contains a character that cannot be stored (NUL)"}}})
		return req, false
	}
	if len(req.ChangeNote) > 500 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "Invalid workflow",
			"fields": []scanworkflow.FieldError{{Field: "change_note", Message: "Change note is longer than 500 characters"}}})
		return req, false
	}
	if errs := req.Definition.Validate(h.installed()); len(errs) > 0 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "Invalid workflow", "fields": errs})
		return req, false
	}
	return req, true
}

// Create handles POST /workflows.
func (h *WorkflowsHandler) Create(c *gin.Context) {
	tenantID, userID, ok := workflowCaller(c)
	if !ok {
		return
	}
	req, ok := h.bindDefinition(c)
	if !ok {
		return
	}
	note := req.ChangeNote
	if note == "" {
		note = "created"
	}
	w, err := h.store.Create(c.Request.Context(), tenantID, userID, req.Definition, note)
	if err != nil {
		respondStoreError(c, err, "Failed to create workflow")
		return
	}
	h.resolver.Invalidate(tenantID)
	c.JSON(http.StatusCreated, gin.H{"workflow": w})
}

// Update handles PUT /workflows/:id. The body names the version it replaces.
func (h *WorkflowsHandler) Update(c *gin.Context) {
	tenantID, userID, ok := workflowCaller(c)
	if !ok {
		return
	}
	id, ok := workflowID(c, true)
	if !ok {
		return
	}
	req, ok := h.bindDefinition(c)
	if !ok {
		return
	}
	if req.Version < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "version is required: send the version you edited"})
		return
	}
	w, err := h.store.Update(c.Request.Context(), tenantID, id, req.Version, userID, req.Definition, req.ChangeNote)
	if err != nil {
		respondStoreError(c, err, "Failed to update workflow")
		return
	}
	h.resolver.Invalidate(tenantID)
	c.JSON(http.StatusOK, gin.H{"workflow": w})
}

// Delete handles DELETE /workflows/:id.
func (h *WorkflowsHandler) Delete(c *gin.Context) {
	tenantID, _, ok := workflowCaller(c)
	if !ok {
		return
	}
	id, ok := workflowID(c, true)
	if !ok {
		return
	}
	if err := h.store.Delete(c.Request.Context(), tenantID, id); err != nil {
		respondStoreError(c, err, "Failed to delete workflow")
		return
	}
	h.resolver.Invalidate(tenantID)
	c.Status(http.StatusNoContent)
}

func (h *WorkflowsHandler) setEnabled(c *gin.Context, enabled bool) {
	tenantID, userID, ok := workflowCaller(c)
	if !ok {
		return
	}
	id, ok := workflowID(c, true)
	if !ok {
		return
	}
	w, err := h.store.SetEnabled(c.Request.Context(), tenantID, id, enabled, userID)
	if err != nil {
		respondStoreError(c, err, "Failed to update workflow")
		return
	}
	h.resolver.Invalidate(tenantID)
	c.JSON(http.StatusOK, gin.H{"workflow": w})
}

// Enable handles POST /workflows/:id/enable.
func (h *WorkflowsHandler) Enable(c *gin.Context) { h.setEnabled(c, true) }

// Disable handles POST /workflows/:id/disable.
func (h *WorkflowsHandler) Disable(c *gin.Context) { h.setEnabled(c, false) }

// Versions handles GET /workflows/:id/versions.
func (h *WorkflowsHandler) Versions(c *gin.Context) {
	tenantID, _, ok := workflowCaller(c)
	if !ok {
		return
	}
	id, ok := workflowID(c, false)
	if !ok {
		return
	}
	limit := 50
	if v, err := strconv.Atoi(c.Query("limit")); err == nil && v > 0 && v <= 200 {
		limit = v
	}
	versions, err := h.store.Versions(c.Request.Context(), tenantID, id, limit)
	if err != nil {
		respondStoreError(c, err, "Failed to load workflow versions")
		return
	}
	c.JSON(http.StatusOK, gin.H{"versions": versions})
}

// WorkflowStatistics summarises the scans that ran a workflow.
type WorkflowStatistics struct {
	TotalRuns        int        `json:"total_runs"`
	CompletedRuns    int        `json:"completed_runs"`
	FailedRuns       int        `json:"failed_runs"`
	SuccessRate      float64    `json:"success_rate"`
	AvgExecutionTime float64    `json:"avg_execution_time"`
	LastRun          *time.Time `json:"last_run"`
}

// Statistics handles GET /workflows/:id/statistics?period=7d|30d|90d|all.
// Built-in workflows have statistics too: scans record their system id.
func (h *WorkflowsHandler) Statistics(c *gin.Context) {
	tenantID, _, ok := workflowCaller(c)
	if !ok {
		return
	}
	since := map[string]time.Time{
		"7d":  time.Now().AddDate(0, 0, -7),
		"30d": time.Now().AddDate(0, 0, -30),
		"90d": time.Now().AddDate(0, 0, -90),
		"all": {},
	}
	period := c.DefaultQuery("period", "30d")
	from, valid := since[period]
	if !valid {
		c.JSON(http.StatusBadRequest, gin.H{"error": "period must be 7d, 30d, 90d or all"})
		return
	}
	runs, err := h.runs.RunStats(c.Request.Context(), tenantID, c.Param("id"), from)
	if err != nil {
		respondInternal(c, err, "Failed to load workflow statistics")
		return
	}
	stats := WorkflowStatistics{TotalRuns: int(runs.TotalRuns), CompletedRuns: int(runs.CompletedRuns), FailedRuns: int(runs.FailedRuns)}
	if runs.TotalRuns > 0 {
		stats.SuccessRate = float64(runs.CompletedRuns) / float64(runs.TotalRuns) * 100
	}
	if runs.AvgDuration.Valid {
		stats.AvgExecutionTime = runs.AvgDuration.Float64
	}
	if runs.LastRun.Valid {
		t := runs.LastRun.Time
		stats.LastRun = &t
	}
	c.JSON(http.StatusOK, gin.H{"statistics": stats, "period": period})
}

// subjectOf loads an artifact of the caller's tenant as a matching subject.
func (h *WorkflowsHandler) subjectOf(c *gin.Context, tenantID uuid.UUID, rawID string) (*models.Artifact, scanworkflow.Subject, bool) {
	id, err := uuid.Parse(rawID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "artifact_id must be an artifact id"})
		return nil, scanworkflow.Subject{}, false
	}
	a, err := h.artifacts.GetByIDAndTenant(id, tenantID)
	if err != nil || a == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Artifact not found"})
		return nil, scanworkflow.Subject{}, false
	}
	return a, scanworkflow.SubjectOf(a), true
}

type artifactSummary struct {
	ID         uuid.UUID `json:"id"`
	Name       string    `json:"name"`
	Version    string    `json:"version"`
	Type       string    `json:"type"`
	Repository string    `json:"repository"`
	Size       int64     `json:"size"`
}

func summarize(a *models.Artifact) artifactSummary {
	return artifactSummary{ID: a.ID, Name: a.Name, Version: a.Version, Type: a.Type, Repository: a.Repository, Size: a.Size}
}

// Resolve handles GET /workflows/resolve?artifact_id=: which workflow the
// artifact's next scan would run, and which of its steps.
func (h *WorkflowsHandler) Resolve(c *gin.Context) {
	tenantID, _, ok := workflowCaller(c)
	if !ok {
		return
	}
	a, subj, ok := h.subjectOf(c, tenantID, c.Query("artifact_id"))
	if !ok {
		return
	}
	res, err := h.resolver.Resolve(c.Request.Context(), tenantID, subj)
	if err != nil {
		respondInternal(c, err, "Failed to resolve workflow")
		return
	}
	c.JSON(http.StatusOK, gin.H{"artifact": summarize(a), "resolution": res})
}

// dryRun plans def against an artifact without scanning, and reports which
// workflow the artifact's scan would actually run.
func (h *WorkflowsHandler) dryRun(c *gin.Context, tenantID uuid.UUID, w scanworkflow.Workflow, artifactID string) {
	def, workflowID := w.Definition, w.ID
	a, subj, ok := h.subjectOf(c, tenantID, artifactID)
	if !ok {
		return
	}
	plan, inScope := h.resolver.Preview(def, subj)
	actual, err := h.resolver.Resolve(c.Request.Context(), tenantID, subj)
	if err != nil {
		respondInternal(c, err, "Failed to resolve workflow")
		return
	}
	gates := []scanworkflow.GateVerdict{}
	if h.enforcer != nil {
		if gates, err = h.enforcer.EvaluateDefinition(c.Request.Context(), a, w); err != nil {
			respondInternal(c, err, "Failed to evaluate the workflow's gates")
			return
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"artifact":  summarize(a),
		"plan":      plan,
		"in_scope":  inScope,
		"blocking":  scanworkflow.Blocking(plan, def.Execution.FailurePolicy),
		"would_run": workflowID != "" && actual.Workflow.ID == workflowID,
		"chosen":    gin.H{"id": actual.Workflow.ID, "name": actual.Workflow.Name, "system": actual.Workflow.System},
		"enabled":   def.Enabled,
		"gates":     gates,
	})
}

// DryRun handles POST /workflows/dry-run {workflow, artifact_id}: plan an
// unsaved definition against an artifact, from the editor.
func (h *WorkflowsHandler) DryRun(c *gin.Context) {
	tenantID, _, ok := workflowCaller(c)
	if !ok {
		return
	}
	var req struct {
		Workflow   scanworkflow.Definition `json:"workflow"`
		ArtifactID string                  `json:"artifact_id"`
		// WorkflowID and Version name the stored workflow the draft edits.
		WorkflowID string `json:"workflow_id"`
		Version    int    `json:"version"`
	}
	req.Workflow.Priority = scanworkflow.DefaultPriority
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid dry run request"})
		return
	}
	req.Workflow.Normalize()
	if errs := req.Workflow.Validate(nil); len(errs) > 0 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "Invalid workflow", "fields": errs})
		return
	}
	// Gates that require a scan by the current version compare against the
	// version saving the draft would create.
	draft := scanworkflow.Workflow{Definition: req.Workflow}
	if req.WorkflowID != "" && !scanworkflow.IsSystemID(req.WorkflowID) {
		draft.ID, draft.Version = req.WorkflowID, req.Version+1
	}
	h.dryRun(c, tenantID, draft, req.ArtifactID)
}

// DryRunSaved handles POST /workflows/:id/dry-run {artifact_id}.
func (h *WorkflowsHandler) DryRunSaved(c *gin.Context) {
	tenantID, _, ok := workflowCaller(c)
	if !ok {
		return
	}
	var req struct {
		ArtifactID string `json:"artifact_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid dry run request"})
		return
	}
	var w scanworkflow.Workflow
	if raw := c.Param("id"); scanworkflow.IsSystemID(raw) {
		found := false
		for _, s := range h.system() {
			if s.ID == raw {
				w, found = s, true
			}
		}
		if !found {
			c.JSON(http.StatusNotFound, gin.H{"error": "Workflow not found"})
			return
		}
	} else {
		id, ok := workflowID(c, false)
		if !ok {
			return
		}
		var err error
		if w, err = h.store.Get(c.Request.Context(), tenantID, id); err != nil {
			respondStoreError(c, err, "Failed to load workflow")
			return
		}
	}
	h.dryRun(c, tenantID, w, req.ArtifactID)
}

// RunNow handles POST /workflows/:id/run: rescan the workflow's artifacts now,
// as its triggers would. The run continues after the response (202).
func (h *WorkflowsHandler) RunNow(c *gin.Context) {
	tenantID, _, ok := workflowCaller(c)
	if !ok {
		return
	}
	id, ok := workflowID(c, true)
	if !ok {
		return
	}
	if h.runner == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Workflow runs are not available on this server"})
		return
	}
	w, err := h.store.Get(c.Request.Context(), tenantID, id)
	if err != nil {
		respondStoreError(c, err, "Failed to load workflow")
		return
	}
	if !w.Enabled {
		c.JSON(http.StatusConflict, gin.H{"error": "Enable the workflow before running it"})
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(h.runCtx, 30*time.Minute)
		defer cancel()
		if _, err := h.runner.RunWorkflow(ctx, tenantID, id, scanworkflow.TriggerManual, nil); err != nil {
			slog.ErrorContext(ctx, "manual workflow run failed", "component", "workflow-triggers", "workflow_id", id, "error", err)
		}
	}()
	c.JSON(http.StatusAccepted, gin.H{"status": "started", "max_artifacts": w.Triggers.MaxArtifactsPerRun})
}

// Runs handles GET /workflows/:id/runs: the workflow's trigger runs.
func (h *WorkflowsHandler) Runs(c *gin.Context) {
	tenantID, _, ok := workflowCaller(c)
	if !ok {
		return
	}
	id, ok := workflowID(c, false)
	if !ok {
		return
	}
	runs, err := h.store.Runs(c.Request.Context(), tenantID, id, 50)
	if err != nil {
		respondStoreError(c, err, "Failed to load workflow runs")
		return
	}
	c.JSON(http.StatusOK, gin.H{"runs": runs})
}
