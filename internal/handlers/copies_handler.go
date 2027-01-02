package handlers

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/service"
)

// CopiesHandler decides whether files are copied to the replication targets,
// and takes copies back.
//
//	GET  /copies                                {enabled, nodes, nodes_waiting, targets, never: [{id, name}]}; nodes: how many get copies
//	PUT  /copies                                {enabled}
//	GET  /copies/recalls                        ?repository_id=
//	POST /copies/recalls                        {repository_id} or {all: true}: removes the copies made so far
//	POST /copies/recalls/:recall_id/cancel
//	GET  /copies/recalls/:recall_id/receipt     the signed receipt
//	GET  /repositories/:id/copies               {policy, tenant_enabled, copied, zoned, nodes, targets}; targets: names of storage zones
//	PUT  /repositories/:id/copies               {policy: inherit|never}
type CopiesHandler struct {
	db      *sql.DB
	recalls *replicate.Recalls
	audit   *service.AuditLogService
	// Targets lists the storage zones to which the files of a repository, or with
	// uuid.Nil of the tenant, are copied. Not set: none.
	Targets func(ctx context.Context, tenantID, repositoryID uuid.UUID) ([]string, error)
}

// NewCopiesHandler creates the handler.
func NewCopiesHandler(db *sql.DB, recalls *replicate.Recalls, audit *service.AuditLogService) *CopiesHandler {
	return &CopiesHandler{db: db, recalls: recalls, audit: audit}
}

// RegisterRoutes registers the routes.
func (h *CopiesHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.GET("/copies", h.get)
	rg.PUT("/copies", h.set)
	rg.GET("/copies/recalls", h.listRecalls)
	rg.POST("/copies/recalls", h.recall)
	rg.POST("/copies/recalls/:recall_id/cancel", h.cancel)
	rg.GET("/copies/recalls/:recall_id/receipt", h.receipt)
	rg.GET("/repositories/:id/copies", h.getRepository)
	rg.PUT("/repositories/:id/copies", h.setRepository)
}

func (h *CopiesHandler) fail(c *gin.Context, err error) {
	switch {
	case errors.Is(err, replicate.ErrRecallOpen), errors.Is(err, replicate.ErrCopiesOn):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, replicate.ErrNoRepository), errors.Is(err, replicate.ErrNoRecall):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	default:
		slog.ErrorContext(c.Request.Context(), "copy settings request failed", "component", "replication", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
	}
}

// record puts what was changed, and from what, in the audit log. The request
// itself is recorded for every route, but without its content.
func (h *CopiesHandler) record(c *gin.Context, tenantID uuid.UUID, kind string, id uuid.UUID, action, was, is string) {
	if h.audit == nil {
		return
	}
	e := &service.AuditLogEntry{TenantID: tenantID.String(), EventType: "copies", ResourceType: kind, ResourceID: id.String(),
		Action: action, OldValue: was, NewValue: is, IPAddress: c.ClientIP(), UserAgent: c.GetHeader("User-Agent"), Success: true}
	if v, ok := c.Get("user_id"); ok {
		if uid, ok := v.(uuid.UUID); ok && uid != uuid.Nil {
			s := uid.String()
			e.UserID = &s
		}
	}
	ctx := context.WithoutCancel(c.Request.Context())
	if err := h.audit.LogEvent(ctx, e); err != nil {
		slog.ErrorContext(ctx, "audit event record failed", "component", "audit", "action", action, "error", err)
	}
}

func (h *CopiesHandler) targets(ctx context.Context, tenantID, repositoryID uuid.UUID) ([]string, error) {
	if h.Targets == nil {
		return []string{}, nil
	}
	return h.Targets(ctx, tenantID, repositoryID)
}

func (h *CopiesHandler) get(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	s, err := replicate.ReadState(ctx, h.db, tenantID, uuid.Nil)
	if err != nil {
		h.fail(c, err)
		return
	}
	never, err := replicate.NeverCopied(ctx, h.db, tenantID)
	if err != nil {
		h.fail(c, err)
		return
	}
	nodes, err := replicate.CountTargets(ctx, h.db, tenantID)
	if err != nil {
		h.fail(c, err)
		return
	}
	waiting, err := replicate.CountWaiting(ctx, h.db, tenantID)
	if err != nil {
		h.fail(c, err)
		return
	}
	targets, err := h.targets(ctx, tenantID, uuid.Nil)
	if err != nil {
		h.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"enabled": s.TenantOn, "nodes": nodes, "nodes_waiting": waiting, "targets": targets, "never": never})
}

func (h *CopiesHandler) set(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Enabled == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "enabled must be true or false"})
		return
	}
	was, err := replicate.SetTenant(c.Request.Context(), h.db, tenantID, *req.Enabled)
	if err != nil {
		h.fail(c, err)
		return
	}
	if was != *req.Enabled {
		h.record(c, tenantID, "tenant", tenantID, "copies_switched", strconv.FormatBool(was), strconv.FormatBool(*req.Enabled))
	}
	h.get(c)
}

func (h *CopiesHandler) getRepository(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	id, ok := pathID(c, "id", "repository not found")
	if !ok {
		return
	}
	s, err := replicate.ReadState(c.Request.Context(), h.db, tenantID, id)
	if err != nil {
		h.fail(c, err)
		return
	}
	nodes, err := replicate.CountTargets(c.Request.Context(), h.db, tenantID)
	if err != nil {
		h.fail(c, err)
		return
	}
	if s.Zoned {
		nodes = 0 // they serve the zone Default only
	}
	targets, err := h.targets(c.Request.Context(), tenantID, id)
	if err != nil {
		h.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": s.Policy, "tenant_enabled": s.TenantOn, "copied": s.On(), "zoned": s.Zoned && s.Targets == 0, "nodes": nodes, "targets": targets})
}

func (h *CopiesHandler) setRepository(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	id, ok := pathID(c, "id", "repository not found")
	if !ok {
		return
	}
	var req struct {
		Policy string `json:"policy"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Policy != replicate.PolicyInherit && req.Policy != replicate.PolicyNever {
		c.JSON(http.StatusBadRequest, gin.H{"error": "policy must be inherit or never"})
		return
	}
	was, err := replicate.SetRepository(c.Request.Context(), h.db, tenantID, id, req.Policy)
	if err != nil {
		h.fail(c, err)
		return
	}
	if was != req.Policy {
		h.record(c, tenantID, "repository", id, "copy_policy_changed", was, req.Policy)
	}
	h.getRepository(c)
}

func (h *CopiesHandler) listRecalls(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	repositoryID := uuid.Nil
	if v := c.Query("repository_id"); v != "" {
		var err error
		if repositoryID, err = uuid.Parse(v); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid repository_id"})
			return
		}
	}
	list, err := h.recalls.List(c.Request.Context(), tenantID, repositoryID, 20)
	if err != nil {
		h.fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"recalls": list})
}

func (h *CopiesHandler) recall(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	// Explicit, so that an empty or misspelt request does not recall everything
	var req struct {
		RepositoryID *uuid.UUID `json:"repository_id"`
		All          bool       `json:"all"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.All == (req.RepositoryID != nil) || req.RepositoryID != nil && *req.RepositoryID == uuid.Nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "give a repository_id, or all: true for the whole tenant"})
		return
	}
	repositoryID := uuid.Nil
	if req.RepositoryID != nil {
		repositoryID = *req.RepositoryID
	}
	r, err := h.recalls.Request(c.Request.Context(), tenantID, repositoryID)
	if err != nil {
		h.fail(c, err)
		return
	}
	h.record(c, tenantID, "copy_recall", r.ID, "copy_recall_requested", "", repositoryID.String())
	c.JSON(http.StatusAccepted, r)
}

func (h *CopiesHandler) cancel(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	id, ok := pathID(c, "recall_id", "recall not found")
	if !ok {
		return
	}
	if err := h.recalls.Cancel(c.Request.Context(), tenantID, id); err != nil {
		h.fail(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *CopiesHandler) receipt(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	id, ok := pathID(c, "recall_id", "recall not found")
	if !ok {
		return
	}
	doc, err := h.recalls.Receipt(c.Request.Context(), tenantID, id)
	if err != nil {
		h.fail(c, err)
		return
	}
	c.Header("Content-Disposition", `attachment; filename="copy-recall-`+id.String()+`.json"`)
	c.Data(http.StatusOK, "application/json", doc)
}
