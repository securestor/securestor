package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
)

// Data erasure requests (GDPR Art. 17, CCPA). A request is made by one
// person and approved by another; it then runs at once or at a scheduled
// time. See repository.ErasureRepository for what a run erases.

var erasureRequestTypes = map[string]bool{
	"gdpr_right_to_erasure": true, "ccpa_deletion": true, "manual": true, "legal_requirement": true,
}

// erasureError answers the workflow errors with their own message.
func erasureError(c *gin.Context, err error) bool {
	switch {
	case errors.Is(err, repository.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Erasure request not found"})
	case errors.Is(err, repository.ErrErasureSelfApproval), errors.Is(err, repository.ErrErasureSelf):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, repository.ErrErasureNotOpen), errors.Is(err, repository.ErrErasureNotExecutable),
		errors.Is(err, repository.ErrErasureExtended):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, repository.ErrUnderLegalHold):
		c.JSON(http.StatusConflict, gin.H{"error": "Part of the scope is under a legal hold. Nothing was erased.", "code": "legal_hold"})
	case errors.Is(err, repository.ErrErasureTarget), errors.Is(err, repository.ErrErasureScope),
		errors.Is(err, repository.ErrErasureDeadlineEarly), errors.Is(err, repository.ErrErasureDeadlineLate):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		return false
	}
	return true
}

func (h *ComplianceHandler) erasureActor(c *gin.Context, userID uuid.UUID) service.Actor {
	return service.Actor{UserID: userID, IP: c.ClientIP(), UserAgent: c.Request.UserAgent()}
}

// trailErasure appends to the request's own trail and to the compliance
// audit trail.
func (h *ComplianceHandler) trailErasure(c *gin.Context, tenantID, requestID uuid.UUID, action string, userID uuid.UUID, summary string, details map[string]interface{}) {
	raw, _ := json.Marshal(details)
	if err := h.erasures.Audit(c.Request.Context(), tenantID, requestID, action, userID, c.ClientIP(), c.Request.UserAgent(), raw); err != nil {
		slog.ErrorContext(c.Request.Context(), "erasure audit failed", "action", action, "request_id", requestID, "error", err)
	}
	h.recordCompliance(c, tenantID, userID, "erasure", "erasure."+action, "erasure_request", requestID.String(), summary, details)
}

// recordCompliance writes a compliance event for the request's caller.
func (h *ComplianceHandler) recordCompliance(c *gin.Context, tenantID, userID uuid.UUID, area, action, resourceType, resourceID, summary string, details map[string]interface{}) {
	actor := userID
	_ = h.auditLog.RecordCompliance(c.Request.Context(), service.ComplianceEvent{
		TenantID: tenantID, ActorID: &actor, Area: area, Action: action, ResourceType: resourceType, ResourceID: resourceID,
		Summary: summary, Details: details, IPAddress: c.ClientIP(), UserAgent: c.Request.UserAgent(),
	})
}

func (h *ComplianceHandler) respondErasure(c *gin.Context, status int, tenantID, requestID uuid.UUID) {
	req, err := h.erasures.Get(c.Request.Context(), tenantID, requestID)
	if err != nil {
		respondInternal(c, err, "Failed to read the erasure request")
		return
	}
	c.JSON(status, gin.H{"request": req})
}

// CreateDataErasureRequest handles POST /compliance/erase-request.
func (h *ComplianceHandler) CreateDataErasureRequest(c *gin.Context) {
	var req struct {
		RequestType      string   `json:"request_type"`
		DataSubjectID    string   `json:"data_subject_id"`
		DataSubjectEmail string   `json:"data_subject_email"`
		DataSubjectName  string   `json:"data_subject_name"`
		ScopeType        string   `json:"scope_type"`
		UserID           string   `json:"user_id"`
		IncludeUploads   bool     `json:"include_uploads"`
		ArtifactIDs      []string `json:"artifact_ids"`
		RepositoryID     string   `json:"repository_id"`
		Reason           string   `json:"reason"`
		RequestSource    string   `json:"request_source"`
		Priority         string   `json:"priority"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	in := repository.NewErasureRequest{
		RequestType: req.RequestType, DataSubjectID: strings.TrimSpace(req.DataSubjectID),
		DataSubjectEmail: strings.TrimSpace(req.DataSubjectEmail), DataSubjectName: strings.TrimSpace(req.DataSubjectName),
		ScopeType: req.ScopeType, IncludeUploads: req.IncludeUploads, Reason: strings.TrimSpace(req.Reason),
		RequestSource: req.RequestSource, Priority: req.Priority,
	}
	if in.RequestSource == "" {
		in.RequestSource = "admin"
	}
	if in.Priority == "" {
		in.Priority = "normal"
	}
	switch {
	case !erasureRequestTypes[in.RequestType]:
		c.JSON(http.StatusBadRequest, gin.H{"error": "request_type must be gdpr_right_to_erasure, ccpa_deletion, manual or legal_requirement"})
		return
	case in.Reason == "":
		c.JSON(http.StatusBadRequest, gin.H{"error": "Say why the data must be erased"})
		return
	case len(in.DataSubjectID) > 255 || len(in.DataSubjectName) > 255 || len(in.DataSubjectEmail) > 255:
		c.JSON(http.StatusBadRequest, gin.H{"error": "The data subject's details are too long"})
		return
	case in.RequestSource != "admin" && in.RequestSource != "api" && in.RequestSource != "user_portal":
		c.JSON(http.StatusBadRequest, gin.H{"error": "request_source must be admin, api or user_portal"})
		return
	case in.Priority != "low" && in.Priority != "normal" && in.Priority != "high" && in.Priority != "urgent":
		c.JSON(http.StatusBadRequest, gin.H{"error": "priority must be low, normal, high or urgent"})
		return
	}
	if in.DataSubjectEmail != "" {
		if _, err := mail.ParseAddress(in.DataSubjectEmail); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "The data subject's email address is not valid"})
			return
		}
	}
	switch in.ScopeType {
	case "user":
		id, err := uuid.Parse(req.UserID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Choose the user account to erase"})
			return
		}
		in.UserID = &id
	case "repository":
		id, err := uuid.Parse(req.RepositoryID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Choose the repository to erase"})
			return
		}
		in.RepositoryID = &id
	case "artifact":
		if len(req.ArtifactIDs) == 0 || len(req.ArtifactIDs) > 1000 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Choose between 1 and 1000 artifacts to erase"})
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
		c.JSON(http.StatusBadRequest, gin.H{"error": "scope_type must be user, repository or artifact"})
		return
	}
	if in.ScopeType != "user" && in.DataSubjectID == "" && in.DataSubjectEmail == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Identify the data subject: an identifier or an email address"})
		return
	}

	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	in.TenantID, in.CreatedBy = tenantID, userID
	ctx := c.Request.Context()

	// A hold makes the request pointless until it is released: say so now.
	held, err := h.erasures.HeldInScope(ctx, tenantID, in.ScopeType, in.ArtifactIDs, in.RepositoryID, in.UserID, in.IncludeUploads)
	if err != nil {
		respondInternal(c, err, "Failed to check legal holds")
		return
	}
	if held > 0 {
		c.JSON(http.StatusConflict, gin.H{
			"error": fmt.Sprintf("%d artifact(s) in this scope are under a legal hold. They cannot be erased until the hold is released.", held),
			"code":  "legal_hold", "held_artifacts": held,
		})
		return
	}

	requestID, err := h.erasures.Create(ctx, in)
	if erasureError(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to create the erasure request")
		return
	}
	h.trailErasure(c, tenantID, requestID, "request_created", userID,
		fmt.Sprintf("Erasure request created (%s, scope %s); it needs another person's approval.", in.RequestType, in.ScopeType),
		map[string]interface{}{"request_type": in.RequestType, "scope_type": in.ScopeType, "include_uploads": in.IncludeUploads})
	h.trailErasure(c, tenantID, requestID, "legal_hold_checked", userID, "No legal hold covers the request's scope.", nil)
	h.respondErasure(c, http.StatusCreated, tenantID, requestID)
}

// GetDataErasureRequests handles GET /compliance/erasure-requests with
// ?status= (a status, or "open"), ?request_type=, ?limit= and ?offset=.
func (h *ComplianceHandler) GetDataErasureRequests(c *gin.Context) {
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	requests, total, err := h.erasures.List(c.Request.Context(), tenantID, repository.ErasureFilter{
		Status: c.Query("status"), RequestType: c.Query("request_type"), Limit: limit, Offset: offset})
	if err != nil {
		respondInternal(c, err, "Failed to retrieve erasure requests")
		return
	}
	c.JSON(http.StatusOK, gin.H{"requests": requests, "total": total})
}

// GetDataErasureRequest handles GET /compliance/erasure-requests/:id.
func (h *ComplianceHandler) GetDataErasureRequest(c *gin.Context) {
	requestID, ok := compliancePathID(c, "id", "Invalid request ID")
	if !ok {
		return
	}
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	req, err := h.erasures.Get(c.Request.Context(), tenantID, requestID)
	if erasureError(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to read the erasure request")
		return
	}
	c.JSON(http.StatusOK, gin.H{"request": req})
}

// ApproveDataErasureRequest handles POST /compliance/erasure-requests/:id/approve
// with optional {comments, scheduled_for}.
func (h *ComplianceHandler) ApproveDataErasureRequest(c *gin.Context) {
	requestID, ok := compliancePathID(c, "id", "Invalid request ID")
	if !ok {
		return
	}
	var req struct {
		Comments     string     `json:"comments"`
		ScheduledFor *time.Time `json:"scheduled_for"`
	}
	if c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
			return
		}
	}
	if req.ScheduledFor != nil && !req.ScheduledFor.After(time.Now()) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The scheduled time must be in the future"})
		return
	}
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	err := h.erasures.Approve(c.Request.Context(), tenantID, requestID, userID, strings.TrimSpace(req.Comments), req.ScheduledFor)
	if erasureError(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to approve the erasure request")
		return
	}
	summary := "Erasure request approved; it can now be run."
	details := map[string]interface{}{"comments": req.Comments}
	if req.ScheduledFor != nil {
		summary = "Erasure request approved and scheduled for " + req.ScheduledFor.UTC().Format("2006-01-02 15:04 UTC") + "."
		details["scheduled_for"] = req.ScheduledFor
	}
	h.trailErasure(c, tenantID, requestID, "approved", userID, summary, details)
	h.notifyErasureAuthor(c, tenantID, requestID, "Erasure request approved", summary)
	h.respondErasure(c, http.StatusOK, tenantID, requestID)
}

// RejectDataErasureRequest handles POST /compliance/erasure-requests/:id/reject
// with {reason}.
func (h *ComplianceHandler) RejectDataErasureRequest(c *gin.Context) {
	h.closeErasure(c, "rejected", "Say why the request is rejected", h.erasures.Reject)
}

// CancelDataErasureRequest handles POST /compliance/erasure-requests/:id/cancel
// with {reason}.
func (h *ComplianceHandler) CancelDataErasureRequest(c *gin.Context) {
	h.closeErasure(c, "cancelled", "Say why the request is cancelled", h.erasures.Cancel)
}

// closeErasure rejects or cancels a request, with a reason.
func (h *ComplianceHandler) closeErasure(c *gin.Context, action, needReason string,
	close func(ctx context.Context, tenantID, requestID, userID uuid.UUID, reason string) error) {
	requestID, ok := compliancePathID(c, "id", "Invalid request ID")
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Reason) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": needReason})
		return
	}
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	reason := strings.TrimSpace(req.Reason)
	err := close(c.Request.Context(), tenantID, requestID, userID, reason)
	if erasureError(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to update the erasure request")
		return
	}
	summary := "Erasure request " + action + ": " + reason
	h.trailErasure(c, tenantID, requestID, action, userID, summary, map[string]interface{}{"reason": reason})
	h.notifyErasureAuthor(c, tenantID, requestID, "Erasure request "+action, summary)
	h.respondErasure(c, http.StatusOK, tenantID, requestID)
}

// ExecuteDataErasureRequest handles POST /compliance/erasure-requests/:id/execute:
// it runs an approved (or failed) request now.
func (h *ComplianceHandler) ExecuteDataErasureRequest(c *gin.Context) {
	requestID, ok := compliancePathID(c, "id", "Invalid request ID")
	if !ok {
		return
	}
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	req, err := h.erasureSvc.Execute(c.Request.Context(), tenantID, requestID, h.erasureActor(c, userID))
	if errors.Is(err, repository.ErrErasureNotExecutable) {
		c.JSON(http.StatusConflict, gin.H{"error": "The request is not approved (or its scheduled time has not come), or it is already running."})
		return
	}
	if err != nil {
		// The run was rolled back and the request marked failed with a reason.
		if !erasureError(c, err) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "The erasure could not complete and was rolled back. Nothing was erased."})
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{"request": req})
}

// ExtendErasureDeadline handles POST /compliance/erasure-requests/:id/extend
// with {due_at, reason}: once, to at most three months after the request.
func (h *ComplianceHandler) ExtendErasureDeadline(c *gin.Context) {
	requestID, ok := compliancePathID(c, "id", "Invalid request ID")
	if !ok {
		return
	}
	var req struct {
		DueAt  time.Time `json:"due_at"`
		Reason string    `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.DueAt.IsZero() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Give the new deadline (due_at)"})
		return
	}
	if strings.TrimSpace(req.Reason) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Say why more time is needed; the data subject must be told"})
		return
	}
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	err := h.erasures.ExtendDeadline(c.Request.Context(), tenantID, requestID, userID, req.DueAt, strings.TrimSpace(req.Reason))
	if erasureError(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to extend the deadline")
		return
	}
	h.trailErasure(c, tenantID, requestID, "deadline_extended", userID,
		"Erasure deadline extended to "+req.DueAt.UTC().Format("2006-01-02")+".",
		map[string]interface{}{"due_at": req.DueAt, "reason": req.Reason})
	h.respondErasure(c, http.StatusOK, tenantID, requestID)
}

// GetErasureCertificate handles GET /compliance/erasure-certificates/:id.
func (h *ComplianceHandler) GetErasureCertificate(c *gin.Context) {
	certID, ok := compliancePathID(c, "id", "Invalid certificate ID")
	if !ok {
		return
	}
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	cert, err := h.erasures.Certificate(c.Request.Context(), tenantID, certID)
	if errors.Is(err, repository.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Certificate not found"})
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to retrieve the certificate")
		return
	}
	c.JSON(http.StatusOK, gin.H{"certificate": cert})
}

// DownloadErasureCertificate handles GET /compliance/erasure-certificates/:id/download:
// the signed certificate as a JSON file.
func (h *ComplianceHandler) DownloadErasureCertificate(c *gin.Context) {
	certID, ok := compliancePathID(c, "id", "Invalid certificate ID")
	if !ok {
		return
	}
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	cert, err := h.erasures.Certificate(c.Request.Context(), tenantID, certID)
	if errors.Is(err, repository.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Certificate not found"})
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to retrieve the certificate")
		return
	}
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="erasure-certificate-%s.json"`, cert.CertificateNumber))
	c.Data(http.StatusOK, "application/json", []byte(cert.CertificateData))
}

func (h *ComplianceHandler) notifyErasureAuthor(c *gin.Context, tenantID, requestID uuid.UUID, subject, body string) {
	if h.notifier == nil {
		return
	}
	req, err := h.erasures.Get(c.Request.Context(), tenantID, requestID)
	if err != nil || req.CreatedBy == nil {
		return
	}
	h.notifier.Compliance(c.Request.Context(), req.CreatedBy.ID, subject, body)
}
