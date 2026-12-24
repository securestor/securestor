package handlers

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/securestor/securestor/internal/repoaccess"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/findings"
)

// SecurityFindingsHandler serves the tenant-wide findings view and risk waivers.
//
//	GET  /security/findings              findings grouped by vulnerability
//	GET  /security/waivers               list waivers
//	POST /security/waivers               accept a finding's risk (security admins)
//	GET  /security/waivers/:id           one waiver
//	POST /security/waivers/:id/revoke    end a waiver early (security admins)
//
// Who may write is decided by middleware.AccessGuard; every write is recorded
// by the audit trail middleware.
type SecurityFindingsHandler struct {
	store *findings.Store
}

// NewSecurityFindingsHandler creates the handler.
func NewSecurityFindingsHandler(store *findings.Store) *SecurityFindingsHandler {
	return &SecurityFindingsHandler{store: store}
}

// RegisterRoutes registers the routes under /security.
func (h *SecurityFindingsHandler) RegisterRoutes(rg *gin.RouterGroup) {
	g := rg.Group("/security")
	g.GET("/findings", h.ListFindings)
	g.GET("/waivers", h.ListWaivers)
	g.POST("/waivers", h.CreateWaiver)
	g.GET("/waivers/:id", h.GetWaiver)
	g.POST("/waivers/:id/revoke", h.RevokeWaiver)
}

func queryInt(c *gin.Context, key string, def int) int {
	if v, err := strconv.Atoi(c.Query(key)); err == nil {
		return v
	}
	return def
}

// ListFindings answers GET /security/findings?severity&status&search&limit&offset.
func (h *SecurityFindingsHandler) ListFindings(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	hidden, err := repoaccess.HiddenIDs(c)
	if err != nil {
		respondInternal(c, err, "Failed to check repository access")
		return
	}
	all, err := h.store.Findings(c.Request.Context(), tenantID, hidden...)
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "findings list failed", "tenant_id", tenantID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to load findings"})
		return
	}
	c.JSON(http.StatusOK, findings.Select(all, findings.Query{
		Severity: c.Query("severity"),
		Status:   c.Query("status"),
		Search:   c.Query("search"),
		Limit:    queryInt(c, "limit", 50),
		Offset:   queryInt(c, "offset", 0),
	}))
}

// ListWaivers answers GET /security/waivers?status&artifact_id&vulnerability_id&limit&offset.
func (h *SecurityFindingsHandler) ListWaivers(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	filter := findings.WaiverFilter{
		Status:          c.Query("status"),
		VulnerabilityID: c.Query("vulnerability_id"),
		Limit:           queryInt(c, "limit", 50),
		Offset:          queryInt(c, "offset", 0),
	}
	if filter.Limit < 0 {
		filter.Limit = 50
	}
	if v := c.Query("artifact_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "artifact_id must be a UUID"})
			return
		}
		filter.AppliesTo = &id
	}
	hidden, err := repoaccess.HiddenIDs(c)
	if err != nil {
		respondInternal(c, err, "Failed to check repository access")
		return
	}
	filter.Hidden = hidden
	list, total, err := h.store.ListWaivers(c.Request.Context(), tenantID, filter)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"waivers": list, "total": total, "limit": filter.Limit, "offset": filter.Offset})
}

// GetWaiver answers GET /security/waivers/:id.
func (h *SecurityFindingsHandler) GetWaiver(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Waiver not found"})
		return
	}
	w, err := h.store.GetWaiver(c.Request.Context(), tenantID, id)
	if err != nil {
		h.writeError(c, err)
		return
	}
	if w.RepositoryID != nil && !repoaccess.Require(c, *w.RepositoryID, repoaccess.Read) {
		return
	}
	if w.ArtifactID != nil && !repoaccess.RequireArtifact(c, *w.ArtifactID, repoaccess.Read) {
		return
	}
	c.JSON(http.StatusOK, w)
}

// CreateWaiver answers POST /security/waivers.
func (h *SecurityFindingsHandler) CreateWaiver(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	var req findings.CreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	w, err := h.store.CreateWaiver(c.Request.Context(), tenantID, req, callerActor(c))
	if err != nil {
		h.writeError(c, err)
		return
	}
	slog.InfoContext(c.Request.Context(), "finding waiver created",
		"waiver_id", w.ID, "created_by", w.CreatedBy, "vulnerability_id", w.VulnerabilityID,
		"scope", w.Scope, "tenant_id", tenantID, "expires_at", w.ExpiresAt.Format("2006-01-02"))
	c.JSON(http.StatusCreated, w)
}

// RevokeWaiver answers POST /security/waivers/:id/revoke with an optional {"reason": "..."}.
func (h *SecurityFindingsHandler) RevokeWaiver(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Waiver not found"})
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&body); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
			return
		}
	}
	w, err := h.store.RevokeWaiver(c.Request.Context(), tenantID, id, body.Reason, callerActor(c))
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, w)
}

func (h *SecurityFindingsHandler) writeError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, findings.ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, findings.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Not found"})
	case errors.Is(err, findings.ErrDuplicate):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		slog.ErrorContext(c.Request.Context(), "waiver request failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to process waiver"})
	}
}

// callerActor names the authenticated user for the waiver record.
func callerActor(c *gin.Context) findings.Actor {
	var a findings.Actor
	switch v, _ := c.Get("user_id"); id := v.(type) {
	case uuid.UUID:
		if id != uuid.Nil {
			a.UserID = &id
		}
	case string:
		if parsed, err := uuid.Parse(id); err == nil {
			a.UserID = &parsed
		}
	}
	if name, _ := c.Get("username"); name != nil {
		a.Name, _ = name.(string)
	}
	if a.Name == "" {
		if email, _ := c.Get("email"); email != nil {
			a.Name, _ = email.(string)
		}
	}
	return a
}
