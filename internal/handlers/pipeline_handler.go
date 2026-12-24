package handlers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/securestor/securestor/internal/repoaccess"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/artifacttypes"
	"github.com/securestor/securestor/internal/attestation"
	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/pipelinegate"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanworkflow"
)

// PipelineDeps are the services the pipeline endpoints read.
type PipelineDeps struct {
	// RepositoryID finds the tenant's repository by name.
	RepositoryID func(ctx context.Context, tenantID uuid.UUID, name string) (uuid.UUID, error)
	GetArtifact  func(id, tenantID uuid.UUID) (*models.Artifact, error)
	FindArtifact func(name, version string, repositoryID uuid.UUID) (*models.Artifact, error)
	ScanRunning  func(artifactID uuid.UUID) bool
	Gate         *downloadgate.Gate
	Trust        *embedded.Service
	Attestations *attestation.Store
	// Verifier reports whether the server can check provenance signatures.
	Verifier interface {
		Info(ctx context.Context) attestation.CosignInfo
	}
	// Workflows applies the promotion gate of the artifact's scan workflow.
	Workflows *scanworkflow.Enforcer
	// Builds finds the CI build that produced the artifact (require=ci).
	Builds func(ctx context.Context, tenantID, artifactID uuid.UUID) (*pipelinegate.BuildEvidence, error)
}

// PipelineHandler serves CI/CD integration:
//
//	GET  /policy/check?artifact_id=…|repository=…&name=…&version=…[&require=signature,sbom,provenance,ci]
//	POST /artifacts/:id/attestations      upload an in-toto / SLSA provenance attestation (raw JSON body)
//	GET  /artifacts/:id/attestations      list them (?document=true includes the documents)
//	GET  /attestations/:id                one attestation with its document
//	POST /attestations/:id/verify         check its signature again against the trust policy
//	GET  /attestation-verifier            whether signatures can be checked (cosign version, post-quantum scheme)
type PipelineHandler struct{ d PipelineDeps }

// NewPipelineHandler creates the handler.
func NewPipelineHandler(d PipelineDeps) *PipelineHandler {
	return &PipelineHandler{d: d}
}

// RegisterRoutes registers the routes.
func (h *PipelineHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.GET("/policy/check", h.Check)
	rg.POST("/artifacts/:id/attestations", h.AddAttestation)
	rg.GET("/artifacts/:id/attestations", h.ListAttestations)
	rg.GET("/attestations/:id", h.GetAttestation)
	rg.POST("/attestations/:id/verify", h.VerifyAttestation)
	rg.GET("/attestation-verifier", h.VerifierStatus)
}

// VerifierStatus answers GET /attestation-verifier.
func (h *PipelineHandler) VerifierStatus(c *gin.Context) {
	if h.d.Verifier == nil {
		c.JSON(http.StatusOK, attestation.CosignInfo{MinVersion: attestation.MinCosignVersion,
			PostQuantum: attestation.PQAlgorithm, Problem: "no signature verifier is configured"})
		return
	}
	c.JSON(http.StatusOK, h.d.Verifier.Info(c.Request.Context()))
}

// resolveArtifact finds the artifact by ID or by repository, name and version.
func (h *PipelineHandler) resolveArtifact(c *gin.Context, tenantID uuid.UUID) (*models.Artifact, bool) {
	notFound := func() (*models.Artifact, bool) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Artifact not found"})
		return nil, false
	}
	if raw := c.Query("artifact_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			return notFound()
		}
		a, err := h.d.GetArtifact(id, tenantID)
		if err != nil || a == nil || a.TenantID != tenantID {
			return notFound()
		}
		return a, repoaccess.Require(c, a.RepositoryID, repoaccess.Read)
	}
	repo, name, version := strings.TrimSpace(c.Query("repository")), strings.TrimSpace(c.Query("name")), strings.TrimSpace(c.Query("version"))
	if repo == "" || name == "" || version == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Give artifact_id, or repository, name and version"})
		return nil, false
	}
	if h.d.RepositoryID == nil {
		return notFound()
	}
	repoID, err := h.d.RepositoryID(c.Request.Context(), tenantID, repo)
	if errors.Is(err, repository.ErrNotFound) {
		return notFound()
	}
	if err != nil {
		respondInternal(c, err, "Failed to look up the repository")
		return nil, false
	}
	a, err := h.d.FindArtifact(name, version, repoID)
	if err != nil || a == nil || a.TenantID != tenantID {
		return notFound()
	}
	return a, repoaccess.Require(c, a.RepositoryID, repoaccess.Read)
}

// CheckResponse is the answer of GET /policy/check.
type CheckResponse struct {
	pipelinegate.Result
	Artifact gin.H                 `json:"artifact"`
	Counts   downloadgate.Counts   `json:"counts"`
	Waived   downloadgate.Counts   `json:"waived"`
	Trust    *embedded.TrustStatus `json:"trust,omitempty"`
}

// Check answers GET /policy/check.
func (h *PipelineHandler) Check(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	req, err := pipelinegate.ParseRequirements(c.Query("require"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	a, ok := h.resolveArtifact(c, tenantID)
	if !ok {
		return
	}
	resp, err := h.evaluate(c.Request.Context(), a, req)
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "pipeline policy check failed", "artifact_id", a.ID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to evaluate the policy"})
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (h *PipelineHandler) evaluate(ctx context.Context, a *models.Artifact, req pipelinegate.Requirements) (*CheckResponse, error) {
	in := pipelinegate.Input{Require: req, SignsInStore: artifacttypes.SignsBlob(a.Type)}
	if h.d.Gate != nil {
		state, verdict, err := h.d.Gate.Assess(ctx, a)
		if err != nil {
			return nil, err
		}
		in.Policy, in.State, in.Verdict = h.d.Gate.Policy(), state, verdict
	}
	if h.d.ScanRunning != nil {
		in.ScanRunning = h.d.ScanRunning(a.ID)
	}
	var trust *embedded.TrustStatus
	if h.d.Trust != nil {
		t, err := h.d.Trust.TrustStatus(ctx, a)
		if err != nil {
			return nil, err
		}
		trust = t
		in.RequireSig, in.SigStatus = t.RequireSignature, t.SignatureStatus
		in.RequireSBOM, in.HasSBOM, in.HasGenSBOM = t.RequireSBOM, t.HasSBOM, t.HasGeneratedSBOM
	}
	if h.d.Attestations != nil {
		n, err := h.d.Attestations.Count(ctx, a.TenantID, a.ID)
		if err != nil {
			return nil, err
		}
		in.Provenance, in.ProvenanceVerified, in.ProvenanceFailed = n.Total, n.Verified, n.Failed
		if in.ProvenanceTrust, err = h.d.Attestations.TrustConfigured(ctx, a.TenantID, a.RepositoryID); err != nil {
			return nil, err
		}
	}
	if h.d.Workflows != nil {
		v, err := h.d.Workflows.Evaluate(ctx, a, scanworkflow.GatePromotion)
		if err != nil {
			return nil, err
		}
		in.Workflow = workflowGateCheck(v, in.ScanRunning)
	}
	if h.d.Builds != nil {
		b, err := h.d.Builds(ctx, a.TenantID, a.ID)
		if err != nil {
			return nil, err
		}
		in.Build = b
	}
	return &CheckResponse{
		Result: pipelinegate.Decide(in),
		Artifact: gin.H{
			"id": a.ID, "name": a.Name, "version": a.Version, "type": a.Type,
			"repository_id": a.RepositoryID, "checksum": a.Checksum,
		},
		Counts: in.State.Counts,
		Waived: in.State.Waived,
		Trust:  trust,
	}, nil
}

func (h *PipelineHandler) artifactParam(c *gin.Context) (*models.Artifact, bool) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return nil, false
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Artifact not found"})
		return nil, false
	}
	a, err := h.d.GetArtifact(id, tenantID)
	if err != nil || a == nil || a.TenantID != tenantID {
		c.JSON(http.StatusNotFound, gin.H{"error": "Artifact not found"})
		return nil, false
	}
	return a, true
}

// AddAttestation answers POST /artifacts/:id/attestations.
func (h *PipelineHandler) AddAttestation(c *gin.Context) {
	if h.d.Attestations == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Attestations are not configured"})
		return
	}
	a, ok := h.artifactParam(c)
	if !ok {
		return
	}
	data, err := io.ReadAll(io.LimitReader(c.Request.Body, attestation.MaxBytes+1))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Could not read the request body"})
		return
	}
	by := ""
	if name, _ := c.Get("username"); name != nil {
		by, _ = name.(string)
	}
	att, err := h.d.Attestations.Add(c.Request.Context(), a.TenantID, a.ID, data, by)
	switch {
	case errors.Is(err, attestation.ErrInvalid), errors.Is(err, attestation.ErrMismatch):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, attestation.ErrVerification):
		// The repository names who may sign provenance and this is not them:
		// refuse it rather than keep evidence that proves nothing.
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
	case errors.Is(err, attestation.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Artifact not found"})
	case err != nil:
		slog.ErrorContext(c.Request.Context(), "attestation store failed", "artifact_id", a.ID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to store the attestation"})
	default:
		c.JSON(http.StatusCreated, att)
	}
}

// ListAttestations answers GET /artifacts/:id/attestations.
func (h *PipelineHandler) ListAttestations(c *gin.Context) {
	if h.d.Attestations == nil {
		c.JSON(http.StatusOK, gin.H{"attestations": []attestation.Attestation{}})
		return
	}
	a, ok := h.artifactParam(c)
	if !ok {
		return
	}
	list, err := h.d.Attestations.List(c.Request.Context(), a.TenantID, a.ID, c.Query("document") == "true")
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "attestation list failed", "artifact_id", a.ID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list attestations"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"attestations": list})
}

// GetAttestation answers GET /attestations/:id.
func (h *PipelineHandler) GetAttestation(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok || h.d.Attestations == nil {
		if ok {
			c.JSON(http.StatusNotFound, gin.H{"error": "Not found"})
		}
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Not found"})
		return
	}
	att, err := h.d.Attestations.Get(c.Request.Context(), tenantID, id, true)
	if errors.Is(err, attestation.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to load the attestation"})
		return
	}
	if !repoaccess.RequireArtifact(c, att.ArtifactID, repoaccess.Read) {
		return
	}
	c.JSON(http.StatusOK, att)
}

// VerifyAttestation answers POST /attestations/:id/verify: check the
// signature again against the repository's current trust settings.
func (h *PipelineHandler) VerifyAttestation(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil || h.d.Attestations == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Not found"})
		return
	}
	if known, err := h.d.Attestations.Get(c.Request.Context(), tenantID, id, false); err == nil &&
		!repoaccess.RequireArtifact(c, known.ArtifactID, repoaccess.Read) {
		return
	}
	att, err := h.d.Attestations.Verify(c.Request.Context(), tenantID, id)
	switch {
	case errors.Is(err, attestation.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Not found"})
	case err != nil:
		slog.ErrorContext(c.Request.Context(), "attestation verify failed", "attestation_id", id, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to verify the attestation"})
	default:
		c.JSON(http.StatusOK, att)
	}
}

// Evaluate runs the policy check for one of the tenant's artifacts with the
// repository's own requirements only.
func (h *PipelineHandler) Evaluate(ctx context.Context, tenantID, artifactID uuid.UUID) (*CheckResponse, error) {
	a, err := h.d.GetArtifact(artifactID, tenantID)
	if err != nil || a == nil || a.TenantID != tenantID {
		return nil, errArtifactNotFound
	}
	return h.evaluate(ctx, a, pipelinegate.Requirements{})
}

// EvaluateWith runs the policy check on an artifact with extra requirements
// (a lifecycle stage's gate).
func (h *PipelineHandler) EvaluateWith(ctx context.Context, tenantID, artifactID uuid.UUID, req pipelinegate.Requirements) (pipelinegate.Result, error) {
	a, err := h.d.GetArtifact(artifactID, tenantID)
	if err != nil || a == nil || a.TenantID != tenantID {
		return pipelinegate.Result{}, errArtifactNotFound
	}
	r, err := h.evaluate(ctx, a, req)
	if err != nil {
		return pipelinegate.Result{}, err
	}
	return r.Result, nil
}

var errArtifactNotFound = errors.New("artifact not found")

// workflowGateCheck turns a workflow's promotion gate into a pipeline check,
// or nil when the workflow has no promotion gate. A gate that fails only
// because a scan has not finished yet is pending while the scan runs.
func workflowGateCheck(v scanworkflow.GateVerdict, scanRunning bool) *pipelinegate.Check {
	if v.Mode == scanworkflow.GateOff {
		return nil
	}
	c := &pipelinegate.Check{Name: "workflow"}
	switch {
	case v.Passed:
		c.Status, c.Detail = pipelinegate.StatusPass, fmt.Sprintf("meets the promotion gate of workflow %q", v.WorkflowName)
	case scanRunning:
		c.Status, c.Detail = pipelinegate.StatusPending, "a security scan is running: "+v.Summary()
	case v.Blocked:
		c.Status, c.Detail = pipelinegate.StatusFail, v.Summary()
	default:
		c.Status, c.Detail = pipelinegate.StatusWarn, v.Summary()+" (the gate only warns)"
	}
	return c
}
