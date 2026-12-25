package handlers

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/artifacttypes"
	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repoaccess"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/sbom"
	"github.com/securestor/securestor/internal/service"
)

// EmbeddedHandler exposes embedded & IoT repository features: hardware metadata, Cosign trust
// policy, signature upload/verification and OTA rollout management.
type EmbeddedHandler struct {
	svc          *embedded.Service
	artifactRepo *repository.ArtifactRepository
	scanService  *service.ScanService
	auditLog     *service.AuditLogService
	onPolicy     func(tenantID, repositoryID uuid.UUID)
}

// OnPolicyChanged runs fn after a repository's trust policy is saved, for
// example to verify provenance signatures again. fn runs in the background.
func (h *EmbeddedHandler) OnPolicyChanged(fn func(tenantID, repositoryID uuid.UUID)) { h.onPolicy = fn }

// SetAuditLogService enables audit records for SBOM changes. It is optional.
func (h *EmbeddedHandler) SetAuditLogService(a *service.AuditLogService) { h.auditLog = a }

// NewEmbeddedHandler creates the handler.
func NewEmbeddedHandler(svc *embedded.Service, artifactRepo *repository.ArtifactRepository, scanService *service.ScanService) *EmbeddedHandler {
	return &EmbeddedHandler{svc: svc, artifactRepo: artifactRepo, scanService: scanService}
}

// RegisterRoutes registers the routes on the /api/v1 group.
func (h *EmbeddedHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.GET("/repository-types", h.ListTypes)
	rg.GET("/signing/overview", h.SigningOverview)

	e := rg.Group("/embedded")
	{
		e.GET("/repositories/:id/policy", h.GetPolicy)
		e.PUT("/repositories/:id/policy", h.PutPolicy)

		e.GET("/artifacts/:id/metadata", h.GetMetadata)
		e.PUT("/artifacts/:id/metadata", h.PutMetadata)
		e.GET("/artifacts/:id/signature", h.GetSignature)
		e.PUT("/artifacts/:id/signature", h.PutSignature)
		e.POST("/artifacts/:id/verify", h.Verify)

		e.PUT("/artifacts/:id/sbom", h.PutSBOM)
		e.GET("/artifacts/:id/sbom", h.GetSBOM)
		e.GET("/artifacts/:id/sbom/download", h.DownloadSBOM)
		e.GET("/artifacts/:id/sbom/components", h.ListSBOMComponents)
		e.GET("/components", h.SearchComponents)

		e.GET("/repositories/:id/ota/releases", h.ListReleases)
		e.POST("/repositories/:id/ota/check", h.CheckForUpdate)
		e.POST("/ota/releases", h.CreateRelease)
		e.GET("/ota/releases/:releaseId", h.GetRelease)
		e.POST("/ota/releases/:releaseId/rollout", h.Rollout)
		e.POST("/ota/releases/:releaseId/report", h.Report)
	}
}

func (h *EmbeddedHandler) tenant(c *gin.Context) (uuid.UUID, bool) {
	v, ok := c.Get("tenant_id")
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return uuid.Nil, false
	}
	id, ok := v.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid tenant ID format"})
		return uuid.Nil, false
	}
	return id, true
}

func (h *EmbeddedHandler) requireAdmin(c *gin.Context) bool {
	if !middleware.CallerIsAdmin(c) {
		c.JSON(http.StatusForbidden, gin.H{"error": "Admin role required"})
		return false
	}
	return true
}

func pathUUID(c *gin.Context, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param(name))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid " + name})
		return uuid.Nil, false
	}
	return id, true
}

// writeError maps service errors to HTTP statuses without leaking internals.
func (h *EmbeddedHandler) writeError(c *gin.Context, err error) {
	var pv *embedded.PolicyViolationError
	switch {
	case errors.Is(err, sbom.ErrTooLarge):
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": err.Error()})
	case errors.Is(err, embedded.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Not found"})
	case errors.Is(err, embedded.ErrInvalidInput):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.As(err, &pv):
		c.JSON(http.StatusConflict, gin.H{"error": pv.Error(), "code": "policy_violation"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal error"})
	}
}

// ListTypes returns every repository type grouped data for the UI.
func (h *EmbeddedHandler) ListTypes(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"types": artifacttypes.All()})
}

func (h *EmbeddedHandler) GetPolicy(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	repoID, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	p, err := h.svc.GetPolicy(c.Request.Context(), tenantID, repoID)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, p)
}

func (h *EmbeddedHandler) PutPolicy(c *gin.Context) {
	if !h.requireAdmin(c) {
		return
	}
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	repoID, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	p := embedded.DefaultPolicy(repoID)
	if err := c.ShouldBindJSON(p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	p.RepositoryID = repoID
	if err := h.svc.UpsertPolicy(c.Request.Context(), tenantID, p); err != nil {
		h.writeError(c, err)
		return
	}
	if h.onPolicy != nil {
		go h.onPolicy(tenantID, repoID)
	}
	c.JSON(http.StatusOK, p)
}

func (h *EmbeddedHandler) GetMetadata(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	m, err := h.svc.GetMetadata(c.Request.Context(), tenantID, id)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, m)
}

func (h *EmbeddedHandler) PutMetadata(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	var in embedded.MetadataInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	m, err := h.svc.UpsertMetadata(c.Request.Context(), tenantID, id, &in)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, m)
}

func (h *EmbeddedHandler) PutSignature(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 2<<20)
	var m embedded.SignatureMaterial
	if err := c.ShouldBindJSON(&m); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	if err := h.svc.StoreSignature(c.Request.Context(), tenantID, id, &m); err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"message": "Signature stored. Run POST /embedded/artifacts/:id/verify, or wait for the next scan, to verify it.",
	})
}

// Verify runs a scan so that signature verification happens on the decrypted artifact exactly as it does for uploads.
func (h *EmbeddedHandler) Verify(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	artifact, err := h.artifactRepo.GetByIDAndTenant(id, tenantID)
	if err != nil || artifact == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Artifact not found"})
		return
	}
	if !artifacttypes.SignsBlob(artifact.Type) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Artifacts of this type are signed in the registry, not as files"})
		return
	}
	if h.scanService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Scan service unavailable"})
		return
	}

	scan := &models.SecurityScan{
		TenantID: tenantID, ArtifactID: artifact.ID, Status: "initiated", ScanType: "full", Priority: "high",
		VulnerabilityScan: true, MalwareScan: true, LicenseScan: true, DependencyScan: true, StartedAt: time.Now(),
	}
	if err := h.scanService.CreateScan(scan); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create verification scan"})
		return
	}
	if err := h.scanService.Submit(c.Request.Context(), artifact, scan); err != nil {
		respondScanSubmitError(c, err)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"message": "Verification started", "scan_id": scan.ID})
}

func (h *EmbeddedHandler) CreateRelease(c *gin.Context) {
	if !h.requireAdmin(c) {
		return
	}
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	var in embedded.ReleaseInput
	if err := c.ShouldBindJSON(&in); err != nil || in.ArtifactID == uuid.Nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "artifact_id is required"})
		return
	}
	createdBy := ""
	if v, ok := c.Get("user_id"); ok && v != nil {
		createdBy = fmt.Sprint(v)
	}
	r, err := h.svc.CreateRelease(c.Request.Context(), tenantID, createdBy, &in)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusCreated, r)
}

func (h *EmbeddedHandler) ListReleases(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	repoID, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	rs, err := h.svc.ListReleases(c.Request.Context(), tenantID, repoID, c.Query("channel"))
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"releases": rs, "total": len(rs)})
}

func (h *EmbeddedHandler) GetRelease(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "releaseId")
	if !ok {
		return
	}
	r, err := h.svc.GetRelease(c.Request.Context(), tenantID, id)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, r)
}

func (h *EmbeddedHandler) Rollout(c *gin.Context) {
	if !h.requireAdmin(c) {
		return
	}
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "releaseId")
	if !ok {
		return
	}
	var a embedded.RolloutAction
	if err := c.ShouldBindJSON(&a); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	r, err := h.svc.UpdateRollout(c.Request.Context(), tenantID, id, &a)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, r)
}

func (h *EmbeddedHandler) CheckForUpdate(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	repoID, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	var d embedded.DeviceCheck
	if err := c.ShouldBindJSON(&d); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	offer, reason, err := h.svc.CheckForUpdate(c.Request.Context(), tenantID, repoID, c.Query("channel"), &d)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"update_available": offer != nil, "reason": reason, "update": offer})
}

func (h *EmbeddedHandler) Report(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "releaseId")
	if !ok {
		return
	}
	var rep embedded.DeviceReport
	if err := c.ShouldBindJSON(&rep); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	res, err := h.svc.ReportDevice(c.Request.Context(), tenantID, id, &rep)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, res)
}

// readSBOMBody reads an SBOM from the request: either the raw JSON body or a multipart "file"
// field (used by the browser upload). The read is capped so an oversized body is rejected
// without being buffered.
func readSBOMBody(c *gin.Context) ([]byte, error) {
	const limit = sbom.MaxDocumentBytes
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit+(1<<20))

	var r io.Reader = c.Request.Body
	if strings.HasPrefix(c.GetHeader("Content-Type"), "multipart/form-data") {
		file, _, err := c.Request.FormFile("file")
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				return nil, fmt.Errorf("%w: document exceeds %d MiB", sbom.ErrTooLarge, limit>>20)
			}
			return nil, fmt.Errorf("%w: a \"file\" form field with the SBOM is required", embedded.ErrInvalidInput)
		}
		defer file.Close()
		r = file
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return nil, fmt.Errorf("%w: document exceeds %d MiB", sbom.ErrTooLarge, limit>>20)
		}
		return nil, fmt.Errorf("%w: could not read the request body", embedded.ErrInvalidInput)
	}
	if len(data) > limit {
		return nil, fmt.Errorf("%w: document exceeds %d MiB", sbom.ErrTooLarge, limit>>20)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: the request body is empty", embedded.ErrInvalidInput)
	}
	return data, nil
}

// PutSBOM attaches a CycloneDX or SPDX JSON SBOM to an embedded artifact, replacing any previous one.
func (h *EmbeddedHandler) PutSBOM(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	data, err := readSBOMBody(c)
	if err != nil {
		h.writeError(c, err)
		return
	}
	userID := ""
	if v, ok := c.Get("user_id"); ok && v != nil {
		userID = fmt.Sprint(v)
	}
	sum, err := h.svc.IngestSBOM(c.Request.Context(), tenantID, id, data, embedded.SBOMSourceUploaded, "", userID)
	if err != nil {
		h.writeError(c, err)
		return
	}
	h.auditSBOM(c, tenantID, userID, sum)
	c.JSON(http.StatusOK, sum)
}

func (h *EmbeddedHandler) auditSBOM(c *gin.Context, tenantID uuid.UUID, userID string, sum *embedded.SBOMSummary) {
	if h.auditLog == nil {
		return
	}
	entry := &service.AuditLogEntry{
		TenantID: tenantID.String(), EventType: "sbom", Action: "sbom_upload",
		ResourceType: "artifact", ResourceID: sum.ArtifactID.String(), Success: true,
		IPAddress: c.ClientIP(), UserAgent: c.GetHeader("User-Agent"),
		Metadata: map[string]interface{}{
			"sbom_id": sum.ID.String(), "sha256": sum.SHA256, "format": sum.Format, "spec_version": sum.SpecVersion,
			"source": sum.Source, "component_count": sum.ComponentCount,
		},
	}
	if userID != "" {
		entry.UserID = &userID
	}
	// The SBOM is already stored; a failed audit write is logged by the service and must not fail the upload.
	_ = h.auditLog.LogEvent(c.Request.Context(), entry)
}

// GetSBOM returns the SBOM summary for an artifact.
func (h *EmbeddedHandler) GetSBOM(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	sum, err := h.svc.GetSBOM(c.Request.Context(), tenantID, id)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, sum)
}

// DownloadSBOM serves the stored SBOM exactly as it was provided.
func (h *EmbeddedHandler) DownloadSBOM(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	sum, doc, err := h.svc.GetSBOMDocument(c.Request.Context(), tenantID, id)
	if err != nil {
		h.writeError(c, err)
		return
	}
	ext := "cdx.json"
	if sum.Format == sbom.FormatSPDX {
		ext = "spdx.json"
	}
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="sbom-%s.%s"`, id, ext))
	c.Header("X-Content-Type-Options", "nosniff")
	c.Data(http.StatusOK, "application/json", doc)
}

// ListSBOMComponents pages through the components of an artifact's SBOM.
func (h *EmbeddedHandler) ListSBOMComponents(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	comps, total, err := h.svc.ListSBOMComponents(c.Request.Context(), tenantID, id, c.Query("q"), limit, offset)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"components": comps, "total": total})
}

// SearchComponents answers "which artifacts contain this component?" across the tenant.
func (h *EmbeddedHandler) SearchComponents(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	hidden, err := repoaccess.HiddenIDs(c)
	if err != nil {
		respondInternal(c, err, "Failed to check repository access")
		return
	}
	hits, err := h.svc.FindArtifactsByComponent(c.Request.Context(), tenantID, c.Query("name"), c.Query("version"), limit, hidden...)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"artifacts": hits, "total": len(hits)})
}

// GetSignature answers GET /embedded/artifacts/:id/signature: the artifact's
// signature status against its repository's trust policy.
func (h *EmbeddedHandler) GetSignature(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := pathUUID(c, "id")
	if !ok {
		return
	}
	artifact, err := h.artifactRepo.GetByIDAndTenant(id, tenantID)
	if err != nil || artifact == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Artifact not found"})
		return
	}
	st, err := h.svc.SignatureState(c.Request.Context(), artifact)
	if err != nil {
		respondInternal(c, err, "Failed to load the signature status")
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, st)
}

// SigningOverview answers GET /signing/overview[?limit=]: per repository, how
// its artifacts stand against the trust policy, and the newest artifacts that
// need attention. Repositories hidden from the caller are left out.
func (h *EmbeddedHandler) SigningOverview(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.Query("limit"))
	ov, err := h.svc.SigningOverview(c.Request.Context(), tenantID, limit)
	if err != nil {
		respondInternal(c, err, "Failed to load the signing overview")
		return
	}
	hidden, err := repoaccess.HiddenFor(c)
	if err != nil {
		respondInternal(c, err, "Failed to check repository access")
		return
	}
	if len(hidden) > 0 {
		filterSigningOverview(ov, hidden)
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, ov)
}

// filterSigningOverview drops repositories the caller may not see, with
// their artifacts, and recounts the totals.
func filterSigningOverview(ov *embedded.SigningOverview, hidden map[uuid.UUID]bool) {
	repos := ov.Repositories[:0]
	ov.Totals = embedded.RepositorySigning{}
	for _, r := range ov.Repositories {
		if hidden[r.RepositoryID] {
			continue
		}
		repos = append(repos, r)
		ov.Totals.Artifacts += r.Artifacts
		ov.Totals.Verified += r.Verified
		ov.Totals.Invalid += r.Invalid
		ov.Totals.Errors += r.Errors
		ov.Totals.Pending += r.Pending
		ov.Totals.Unsigned += r.Unsigned
	}
	ov.Repositories = repos
	attention := ov.Attention[:0]
	for _, a := range ov.Attention {
		if !hidden[a.RepositoryID] {
			attention = append(attention, a)
		}
	}
	ov.Attention = attention
}
