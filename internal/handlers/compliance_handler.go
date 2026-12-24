package handlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scheduler"
	"github.com/securestor/securestor/internal/service"
)

// ComplianceHandler handles compliance dashboard and reporting using Gin
type ComplianceHandler struct {
	complianceSvc *service.CompliancePolicyService
	erasures      *repository.ErasureRepository
	legalHolds    *repository.LegalHoldRepository
	notifier      *service.Notifier

	auditLog        *service.AuditLogService
	erasureSvc      *service.ErasureService
	retentionRules  *repository.RetentionRuleRepository
	retention       *service.RetentionEngine
	complianceAudit *repository.ComplianceAuditRepository
	chain           *auditchain.Service
	scheduler       *scheduler.ComplianceScheduler
}

// ComplianceDeps are the services behind retention rules, erasure requests
// and the compliance audit trail.
type ComplianceDeps struct {
	AuditLog *service.AuditLogService
	Erasure  *service.ErasureService
	Rules    *repository.RetentionRuleRepository
	Engine   *service.RetentionEngine
	Trail    *repository.ComplianceAuditRepository
	Chain    *auditchain.Service
	// Scheduler runs retention rules and scheduled erasures.
	Scheduler *scheduler.ComplianceScheduler
}

// SetComplianceDeps wires the services the compliance routes need.
func (h *ComplianceHandler) SetComplianceDeps(d ComplianceDeps) {
	h.auditLog, h.erasureSvc, h.retentionRules, h.retention, h.complianceAudit, h.chain, h.scheduler =
		d.AuditLog, d.Erasure, d.Rules, d.Engine, d.Trail, d.Chain, d.Scheduler
}

// NewComplianceHandler creates a new compliance handler for Gin
func NewComplianceHandler(complianceSvc *service.CompliancePolicyService, db *sql.DB) *ComplianceHandler {
	return &ComplianceHandler{
		complianceSvc: complianceSvc,
		erasures:      repository.NewErasureRepository(db),
		legalHolds:    repository.NewLegalHoldRepository(db),
	}
}

// SetNotifier sends legal hold notices to the people involved.
func (h *ComplianceHandler) SetNotifier(n *service.Notifier) { h.notifier = n }

// RegisterRoutes registers compliance routes
func (h *ComplianceHandler) RegisterRoutes(rg *gin.RouterGroup) {
	// Reading policies is free; changing them is a paid feature
	// (ee/internal/policies). The dashboard is ComplianceOverviewHandler.
	rg.GET("/compliance/policies", h.GetCompliancePolicies)
	rg.POST("/compliance/retention/apply", h.ApplyRetentionPolicies)

	// Retention rules and runs
	rg.GET("/compliance/retention/rules", h.ListRetentionRules)
	rg.POST("/compliance/retention/rules", h.CreateRetentionRule)
	rg.POST("/compliance/retention/rules/preview", h.PreviewRetentionRule)
	rg.GET("/compliance/retention/rules/:id", h.GetRetentionRule)
	rg.PUT("/compliance/retention/rules/:id", h.UpdateRetentionRule)
	rg.DELETE("/compliance/retention/rules/:id", h.DeleteRetentionRule)
	rg.POST("/compliance/retention/rules/:id/preview", h.PreviewSavedRetentionRule)
	rg.POST("/compliance/retention/rules/:id/run", h.RunRetentionRule)
	rg.GET("/compliance/retention/runs", h.ListRetentionRuns)
	rg.GET("/compliance/retention/runs/:id", h.GetRetentionRun)

	// Audit Logs
	rg.GET("/compliance/audit-logs", h.GetComplianceAuditLogs)
	rg.GET("/compliance/audit-logs/summary", h.GetComplianceAuditSummary)
	rg.GET("/compliance/audit-logs/export", h.ExportComplianceAuditLogs)
	rg.GET("/compliance/audit-logs/integrity", h.VerifyComplianceAuditTrail)

	// Data Erasure Requests
	rg.POST("/compliance/erase-request", h.CreateDataErasureRequest)
	rg.GET("/compliance/erasure-requests", h.GetDataErasureRequests)
	rg.GET("/compliance/erasure-requests/:id", h.GetDataErasureRequest)
	rg.POST("/compliance/erasure-requests/:id/approve", h.ApproveDataErasureRequest)
	rg.POST("/compliance/erasure-requests/:id/reject", h.RejectDataErasureRequest)
	rg.POST("/compliance/erasure-requests/:id/execute", h.ExecuteDataErasureRequest)
	rg.POST("/compliance/erasure-requests/:id/cancel", h.CancelDataErasureRequest)
	rg.POST("/compliance/erasure-requests/:id/extend", h.ExtendErasureDeadline)
	rg.GET("/compliance/erasure-certificates/:id", h.GetErasureCertificate)
	rg.GET("/compliance/erasure-certificates/:id/download", h.DownloadErasureCertificate)

	// Legal Holds
	rg.GET("/compliance/legal-holds", h.GetLegalHolds)
	rg.POST("/compliance/legal-holds", h.CreateLegalHold)
	rg.PUT("/compliance/legal-holds/:id", h.UpdateLegalHold)
	rg.DELETE("/compliance/legal-holds/:id", h.DeleteLegalHold)
	rg.GET("/compliance/legal-holds/:id", h.GetLegalHold)
	rg.POST("/compliance/legal-holds/:id/approve", h.ApproveLegalHold)
	rg.POST("/compliance/legal-holds/:id/release", h.ReleaseLegalHold)
	rg.POST("/compliance/legal-holds/:id/release/confirm", h.ConfirmLegalHoldRelease)
	rg.POST("/compliance/legal-holds/:id/release/cancel", h.CancelLegalHoldRelease)
	rg.GET("/compliance/legal-holds/check-artifact/:id", h.CheckArtifactLegalHold)

	// Scheduler Management
	rg.GET("/compliance/scheduler/status", h.GetSchedulerStatus)
	rg.POST("/compliance/scheduler/trigger", h.TriggerSchedulerJob)
}

// GetCompliancePolicies handles GET /compliance/policies
func (h *ComplianceHandler) GetCompliancePolicies(c *gin.Context) {
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	policies, err := h.complianceSvc.GetPolicies(c.Request.Context(), tenantID, c.Query("type"))
	if err != nil {
		respondInternal(c, err, "Failed to get policies")
		return
	}
	c.JSON(http.StatusOK, gin.H{"policies": policies, "total": len(policies)})
}

// ApplyRetentionPolicies handles POST /compliance/retention/apply
func (h *ComplianceHandler) ApplyRetentionPolicies(c *gin.Context) {
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	var body struct {
		Confirm bool `json:"confirm"`
	}
	if c.Request.ContentLength != 0 {
		_ = c.ShouldBindJSON(&body)
	}
	rules, err := h.retentionRules.ListRules(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "Failed to list retention rules")
		return
	}
	runs := []interface{}{}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if r.Mode == "delete" && !body.Confirm {
			c.JSON(http.StatusPreconditionRequired, gin.H{"error": "Some rules delete artifacts. Confirm the run.", "code": "confirm_required"})
			return
		}
	}
	deleted := 0
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		run, err := h.retention.Run(c.Request.Context(), tenantID, r.ID, "manual", &userID)
		if err != nil {
			respondInternal(c, err, "Failed to run the retention rules")
			return
		}
		deleted += run.Deleted
		runs = append(runs, run)
	}
	c.JSON(http.StatusOK, gin.H{"runs": runs, "processed": deleted})
}

// complianceActor reads the tenant and user the request acts as. It answers
// 401 and returns false when either is missing.
func complianceActor(c *gin.Context) (tenantID, userID uuid.UUID, ok bool) {
	tv, _ := c.Get("tenant_id")
	tenantID, ok = tv.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid tenant context"})
		return uuid.Nil, uuid.Nil, false
	}
	uv, _ := c.Get("user_id")
	userID, ok = uv.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid user context"})
		return uuid.Nil, uuid.Nil, false
	}
	return tenantID, userID, true
}

// complianceTenant reads the tenant the request acts as, answering 401 when
// it is missing.
func complianceTenant(c *gin.Context) (uuid.UUID, bool) {
	tv, _ := c.Get("tenant_id")
	tenantID, ok := tv.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid tenant context"})
	}
	return tenantID, ok
}

// compliancePathID parses a UUID path parameter, answering 400 with message when it
// is not one.
func compliancePathID(c *gin.Context, name, message string) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param(name))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": message})
		return uuid.Nil, false
	}
	return id, true
}

// Legal holds preserve content under legal investigation.
//
// A hold takes effect the moment it is placed: from then on nothing in its
// scope (the whole organization, a repository, or named artifacts) can be
// deleted or have its content replaced, by any path; the database enforces
// it too. A hold ends only through a two-person release: one administrator
// asks, giving a reason, and a different one confirms. Its review date is a
// reminder, never an end. Every step is in the hold's audit trail.

// legalHoldError answers the workflow errors with their own message.
func legalHoldError(c *gin.Context, err error, notFound string) bool {
	switch {
	case errors.Is(err, repository.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": notFound})
	case errors.Is(err, repository.ErrHoldCaseExists):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, repository.ErrHoldScopeNotFound):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, repository.ErrHoldReleasePending), errors.Is(err, repository.ErrHoldNoReleaseAsked),
		errors.Is(err, repository.ErrHoldNotActive):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, repository.ErrHoldSameReleaser):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	default:
		return false
	}
	return true
}

// CreateLegalHold handles POST /compliance/legal-holds: it places a hold,
// which protects its scope at once.
func (h *ComplianceHandler) CreateLegalHold(c *gin.Context) {
	var req struct {
		CaseNumber     string     `json:"case_number"`
		CaseName       string     `json:"case_name"`
		LegalAuthority string     `json:"legal_authority"`
		Reason         string     `json:"reason"`
		ScopeType      string     `json:"scope_type"`
		RepositoryID   string     `json:"repository_id"`
		ArtifactIDs    []string   `json:"artifact_ids"`
		ReviewDate     *time.Time `json:"review_date"`
		Comments       string     `json:"comments"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	req.CaseNumber, req.CaseName, req.Reason = strings.TrimSpace(req.CaseNumber), strings.TrimSpace(req.CaseName), strings.TrimSpace(req.Reason)
	switch {
	case req.CaseNumber == "" || len(req.CaseNumber) > 100:
		c.JSON(http.StatusBadRequest, gin.H{"error": "Give a case number of at most 100 characters"})
		return
	case req.CaseName == "" || len(req.CaseName) > 500:
		c.JSON(http.StatusBadRequest, gin.H{"error": "Give a case name of at most 500 characters"})
		return
	case req.Reason == "":
		c.JSON(http.StatusBadRequest, gin.H{"error": "Say why the content must be preserved"})
		return
	case req.ReviewDate != nil && !req.ReviewDate.After(time.Now()):
		c.JSON(http.StatusBadRequest, gin.H{"error": "The review date must be in the future"})
		return
	}

	in := repository.NewLegalHold{
		CaseNumber: req.CaseNumber, CaseName: req.CaseName, LegalAuthority: strings.TrimSpace(req.LegalAuthority),
		Reason: req.Reason, ScopeType: req.ScopeType, ReviewDate: req.ReviewDate, CreatorComments: strings.TrimSpace(req.Comments),
	}
	switch req.ScopeType {
	case "tenant":
	case "repository":
		id, err := uuid.Parse(req.RepositoryID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Choose the repository to hold"})
			return
		}
		in.RepositoryID = &id
	case "artifact":
		if len(req.ArtifactIDs) == 0 || len(req.ArtifactIDs) > 1000 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Choose between 1 and 1000 artifacts to hold"})
			return
		}
		for _, s := range req.ArtifactIDs {
			id, err := uuid.Parse(s)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "An artifact ID is not valid"})
				return
			}
			in.ArtifactIDs = append(in.ArtifactIDs, id)
		}
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "scope_type must be tenant, repository or artifact"})
		return
	}

	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	in.TenantID, in.CreatorID = tenantID, userID
	holdID, err := h.legalHolds.Create(c.Request.Context(), in)
	if legalHoldError(c, err, "") {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to place the legal hold")
		return
	}

	h.auditLegalHold(c, holdID, "created", userID, map[string]interface{}{
		"case_number": req.CaseNumber, "scope_type": req.ScopeType,
		"repository_id": req.RepositoryID, "artifact_ids": req.ArtifactIDs,
	})
	h.auditLegalHold(c, holdID, "activated", userID, nil)
	h.notifyLegalHold(c, userID, "Legal hold placed",
		fmt.Sprintf("Legal hold %s (%s) is in force. Nothing in its scope can be deleted or replaced until it is released.", req.CaseNumber, req.CaseName))
	h.respondHold(c, http.StatusCreated, tenantID, holdID)
}

// respondHold answers with the hold as GET /compliance/legal-holds/:id shows it.
func (h *ComplianceHandler) respondHold(c *gin.Context, status int, tenantID, holdID uuid.UUID) {
	hold, err := h.legalHolds.Get(c.Request.Context(), tenantID, holdID)
	if err != nil {
		respondInternal(c, err, "Failed to read the legal hold")
		return
	}
	c.JSON(status, gin.H{"legal_hold": hold})
}

// GetLegalHold handles GET /compliance/legal-holds/:id: the hold, the
// artifacts it names and its audit trail.
func (h *ComplianceHandler) GetLegalHold(c *gin.Context) {
	holdID, ok := compliancePathID(c, "id", "Invalid hold ID")
	if !ok {
		return
	}
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	hold, err := h.legalHolds.Get(c.Request.Context(), tenantID, holdID)
	if legalHoldError(c, err, "Legal hold not found") {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to read the legal hold")
		return
	}
	c.JSON(http.StatusOK, gin.H{"legal_hold": hold})
}

// ApproveLegalHold answers the approval endpoint of the old workflow: holds
// no longer wait for approvals.
func (h *ComplianceHandler) ApproveLegalHold(c *gin.Context) {
	c.JSON(http.StatusGone, gin.H{"error": "Legal holds take effect when they are placed and need no approval. A release needs two people: see /release and /release/confirm."})
}

// ReleaseLegalHold handles POST /compliance/legal-holds/:id/release: it asks
// for the hold to be released. The hold stays in force until someone else
// confirms.
func (h *ComplianceHandler) ReleaseLegalHold(c *gin.Context) {
	holdID, ok := compliancePathID(c, "id", "Invalid hold ID")
	if !ok {
		return
	}
	var req struct {
		ReleaseReason string `json:"release_reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.ReleaseReason) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Say why the hold can be released"})
		return
	}
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	reason := strings.TrimSpace(req.ReleaseReason)
	err := h.legalHolds.RequestRelease(c.Request.Context(), tenantID, holdID, userID, reason)
	if legalHoldError(c, err, "Legal hold not found") {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to ask for the release")
		return
	}
	h.auditLegalHold(c, holdID, "release_requested", userID, map[string]interface{}{"release_reason": reason})
	if hold, err := h.legalHolds.Get(c.Request.Context(), tenantID, holdID); err == nil && hold.CreatedBy != nil && hold.CreatedBy.ID != userID {
		h.notifyLegalHold(c, hold.CreatedBy.ID, "Release of a legal hold requested",
			fmt.Sprintf("%s asked to release legal hold %s: %s. Another administrator must confirm before the hold ends.", hold.ReleaseRequest.By.Name, hold.CaseNumber, reason))
	}
	h.respondHold(c, http.StatusAccepted, tenantID, holdID)
}

// ConfirmLegalHoldRelease handles POST /compliance/legal-holds/:id/release/confirm.
func (h *ComplianceHandler) ConfirmLegalHoldRelease(c *gin.Context) {
	holdID, ok := compliancePathID(c, "id", "Invalid hold ID")
	if !ok {
		return
	}
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	before, err := h.legalHolds.Get(c.Request.Context(), tenantID, holdID)
	if legalHoldError(c, err, "Legal hold not found") {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to read the legal hold")
		return
	}
	err = h.legalHolds.ConfirmRelease(c.Request.Context(), tenantID, holdID, userID)
	if legalHoldError(c, err, "Legal hold not found") {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to release the legal hold")
		return
	}
	details := map[string]interface{}{}
	if before.ReleaseRequest != nil {
		details["requested_by"] = before.ReleaseRequest.By.Name
		details["release_reason"] = before.ReleaseRequest.Reason
	}
	h.auditLegalHold(c, holdID, "released", userID, details)
	body := fmt.Sprintf("Legal hold %s (%s) was released. Its content can be deleted again under the usual rules.", before.CaseNumber, before.CaseName)
	if before.CreatedBy != nil {
		h.notifyLegalHold(c, before.CreatedBy.ID, "Legal hold released", body)
	}
	if before.ReleaseRequest != nil && (before.CreatedBy == nil || before.ReleaseRequest.By.ID != before.CreatedBy.ID) {
		h.notifyLegalHold(c, before.ReleaseRequest.By.ID, "Legal hold released", body)
	}
	h.respondHold(c, http.StatusOK, tenantID, holdID)
}

// CancelLegalHoldRelease handles POST /compliance/legal-holds/:id/release/cancel.
func (h *ComplianceHandler) CancelLegalHoldRelease(c *gin.Context) {
	holdID, ok := compliancePathID(c, "id", "Invalid hold ID")
	if !ok {
		return
	}
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	err := h.legalHolds.CancelRelease(c.Request.Context(), tenantID, holdID)
	if legalHoldError(c, err, "Legal hold not found") {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to withdraw the release request")
		return
	}
	h.auditLegalHold(c, holdID, "release_cancelled", userID, nil)
	h.respondHold(c, http.StatusOK, tenantID, holdID)
}

// UpdateLegalHold handles PUT /compliance/legal-holds/:id: the review date
// and the reason of an active hold. Its scope and status do not change here.
func (h *ComplianceHandler) UpdateLegalHold(c *gin.Context) {
	holdID, ok := compliancePathID(c, "id", "Invalid hold ID")
	if !ok {
		return
	}
	var req struct {
		ReviewDate      *time.Time `json:"review_date"`
		ClearReviewDate bool       `json:"clear_review_date"`
		Reason          string     `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	if req.ReviewDate != nil && !req.ReviewDate.After(time.Now()) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The review date must be in the future"})
		return
	}
	changes := repository.LegalHoldChanges{ReviewDate: req.ReviewDate, ClearReviewDate: req.ClearReviewDate, Reason: strings.TrimSpace(req.Reason)}
	if changes.Empty() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No fields to update"})
		return
	}
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	err := h.legalHolds.Update(c.Request.Context(), tenantID, holdID, changes)
	if legalHoldError(c, err, "No active legal hold with this ID") {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to update the legal hold")
		return
	}
	h.auditLegalHold(c, holdID, "modified", userID, map[string]interface{}{
		"review_date": req.ReviewDate, "clear_review_date": req.ClearReviewDate, "reason": changes.Reason,
	})
	h.respondHold(c, http.StatusOK, tenantID, holdID)
}

// DeleteLegalHold handles DELETE /compliance/legal-holds/:id. Holds are
// records: only one rejected under the old approval workflow can go.
func (h *ComplianceHandler) DeleteLegalHold(c *gin.Context) {
	holdID, ok := compliancePathID(c, "id", "Invalid hold ID")
	if !ok {
		return
	}
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	err := h.legalHolds.DeleteRejected(c.Request.Context(), tenantID, holdID)
	if errors.Is(err, repository.ErrNotFound) {
		c.JSON(http.StatusForbidden, gin.H{"error": "Legal holds are kept as records. Release a hold instead of deleting it."})
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to delete the legal hold")
		return
	}
	c.Status(http.StatusNoContent)
}

// GetLegalHolds handles GET /compliance/legal-holds, filtered by ?status=
// and ?scope_type=.
func (h *ComplianceHandler) GetLegalHolds(c *gin.Context) {
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	holds, err := h.legalHolds.List(c.Request.Context(), tenantID, c.Query("status"), c.Query("scope_type"))
	if err != nil {
		respondInternal(c, err, "Failed to retrieve legal holds")
		return
	}
	c.JSON(http.StatusOK, gin.H{"legal_holds": holds, "total": len(holds)})
}

// CheckArtifactLegalHold handles GET /compliance/legal-holds/check-artifact/:id.
func (h *ComplianceHandler) CheckArtifactLegalHold(c *gin.Context) {
	artifactUUID, ok := compliancePathID(c, "id", "Invalid artifact ID")
	if !ok {
		return
	}
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	holds, err := h.legalHolds.OpenForArtifact(c.Request.Context(), tenantID, artifactUUID)
	if legalHoldError(c, err, "Artifact not found") {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to check legal holds")
		return
	}
	if holds == nil {
		holds = []models.LegalHoldSummary{}
	}
	response := gin.H{"has_active_hold": len(holds) > 0, "active_holds": holds}
	if len(holds) > 0 {
		response["message"] = "The artifact is under a legal hold. It cannot be deleted or replaced."
	}
	c.JSON(http.StatusOK, response)
}

// auditLegalHold appends to a hold's audit trail. A failed write is logged;
// the action it records has already happened.
func (h *ComplianceHandler) auditLegalHold(c *gin.Context, holdID uuid.UUID, action string, actorID uuid.UUID, details map[string]interface{}) {
	detailsJSON, _ := json.Marshal(details)
	if err := h.legalHolds.Audit(c.Request.Context(), holdID, action, actorID, c.ClientIP(), c.Request.UserAgent(), detailsJSON); err != nil {
		slog.ErrorContext(c.Request.Context(), "legal hold audit failed", "action", action, "hold_id", holdID, "error", err)
	}
	// Also in the tenant's chained audit log, where the compliance trail
	// reads it (and where it outlives the hold's own record).
	if h.auditLog == nil {
		return
	}
	tenantID, ok := c.Get("tenant_id")
	tid, isUUID := tenantID.(uuid.UUID)
	if !ok || !isUUID {
		return
	}
	summary, ok := legalHoldSummaries[action]
	if !ok {
		summary = "Legal hold " + strings.ReplaceAll(action, "_", " ") + "."
	}
	if cn, ok := details["case_number"].(string); ok && cn != "" {
		summary = strings.TrimSuffix(summary, ".") + " (case " + cn + ")."
	}
	if r, ok := details["release_reason"].(string); ok && r != "" {
		summary = strings.TrimSuffix(summary, ".") + ": " + r
	}
	h.recordCompliance(c, tid, actorID, "legal_hold", "legal_hold."+action, "legal_hold", holdID.String(), summary, details)
}

var legalHoldSummaries = map[string]string{
	"created":           "Legal hold placed.",
	"activated":         "Legal hold in force.",
	"modified":          "Legal hold edited.",
	"release_requested": "Release of a legal hold requested.",
	"release_cancelled": "Release request withdrawn; the hold stays in force.",
	"released":          "Legal hold released.",
}

// notifyLegalHold sends a notice to one user (in-app and email), if the
// server has a notifier.
func (h *ComplianceHandler) notifyLegalHold(c *gin.Context, userID uuid.UUID, subject, body string) {
	if h.notifier != nil {
		h.notifier.LegalHold(c.Request.Context(), userID, subject, body)
	}
}
