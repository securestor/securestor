package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/tenantpolicy"
)

// tenantPolicyStore is what the handler needs from tenantpolicy.Service.
type tenantPolicyStore interface {
	Get(ctx context.Context, tenantID uuid.UUID) (*tenantpolicy.Document, error)
	Patch(ctx context.Context, tenantID uuid.UUID, expected int64, patch map[string]interface{}, ch tenantpolicy.Change) (*tenantpolicy.Document, error)
	Restore(ctx context.Context, tenantID uuid.UUID, historyID, expected int64, ch tenantpolicy.Change) (*tenantpolicy.Document, error)
	History(ctx context.Context, tenantID uuid.UUID, limit int, before int64) ([]tenantpolicy.HistoryEntry, error)
}

// TenantPolicyHandler serves the current tenant's settings (Administration →
// Tenant Settings). The tenant always comes from the token; writes need the
// version that was read (If-Match) and are recorded with who, what and why.
// The route guard limits /tenant/* to tenant admins and /admin/tenants/* to
// platform admins.
type TenantPolicyHandler struct {
	store tenantPolicyStore
}

func NewTenantPolicyHandler(store tenantPolicyStore) *TenantPolicyHandler {
	return &TenantPolicyHandler{store: store}
}

func (h *TenantPolicyHandler) RegisterRoutes(rg *gin.RouterGroup) {
	g := rg.Group("/tenant/settings")
	g.GET("", h.Get)
	g.PATCH("", h.Patch)
	g.POST("/validate", h.Validate)
	g.GET("/history", h.History)
	g.POST("/restore/:historyId", h.Restore)
	rg.GET("/admin/tenants/:tenantId/settings", h.PlatformGet)
}

// settingsResponse is the document plus what the UI needs to render it.
type settingsResponse struct {
	*tenantpolicy.Document
	Schema []tenantpolicy.Def `json:"schema"`
	// ClientIP is the caller's address as the server sees it, so an admin
	// can add it to the allowed ranges and not lock themselves out.
	ClientIP string `json:"client_ip,omitempty"`
}

func (h *TenantPolicyHandler) respond(c *gin.Context, doc *tenantpolicy.Document) {
	c.Header("ETag", etag(doc.Version))
	c.JSON(http.StatusOK, settingsResponse{Document: doc, Schema: tenantpolicy.Schema, ClientIP: c.ClientIP()})
}

func (h *TenantPolicyHandler) fail(c *gin.Context, err error) {
	var conflict *tenantpolicy.ConflictError
	var invalid *tenantpolicy.InvalidError
	switch {
	case errors.As(err, &conflict):
		c.Header("ETag", etag(conflict.Current))
		c.JSON(http.StatusConflict, gin.H{
			"error":           "version_conflict",
			"message":         "Settings were changed since you loaded them. Reload and reapply your changes.",
			"current_version": conflict.Current,
		})
	case errors.As(err, &invalid):
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "invalid_settings", "message": invalid.Error(), "details": invalid.Messages})
	case errors.Is(err, tenantpolicy.ErrHistoryNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "History entry not found"})
	case errors.Is(err, tenantpolicy.ErrTenantNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to process settings"})
	}
}

func tenantFromContext(c *gin.Context) (uuid.UUID, bool) {
	v, _ := c.Get("tenant_id")
	id, ok := v.(uuid.UUID)
	if !ok || id == uuid.Nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
		return uuid.Nil, false
	}
	return id, true
}

func etag(version int64) string { return `"` + strconv.FormatInt(version, 10) + `"` }

// parseIfMatch accepts 12, "12" and W/"12".
func parseIfMatch(c *gin.Context) (int64, bool) {
	raw := strings.TrimSpace(c.GetHeader("If-Match"))
	raw = strings.Trim(strings.TrimPrefix(raw, "W/"), `"`)
	if raw == "" {
		c.JSON(http.StatusPreconditionRequired, gin.H{
			"error":   "precondition_required",
			"message": "Send the settings version you last read in the If-Match header (the ETag of GET /tenant/settings).",
		})
		return 0, false
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid If-Match header"})
		return 0, false
	}
	return v, true
}

// change records who is changing settings. Unless the caller is a platform
// admin (who is never bound by a tenant's networks), the result must still
// admit the caller's own address.
func change(c *gin.Context, reason string) tenantpolicy.Change {
	ch := tenantpolicy.Change{IP: c.ClientIP(), UserAgent: c.Request.UserAgent(), Reason: reason}
	if v, ok := c.Get("user_id"); ok {
		if id, ok := v.(uuid.UUID); ok {
			ch.ActorID = &id
		}
	}
	if !middleware.IsSuperAdminRequest(c) {
		ip := c.ClientIP()
		ch.Check = func(p tenantpolicy.Policy) error {
			if !p.AllowsIP(ip) {
				return fmt.Errorf("the allowed IP ranges must include the address you are connecting from (%s), or you would lose access", ip)
			}
			return nil
		}
	}
	return ch
}

// PlatformGet returns any tenant's settings, for platform operators.
func (h *TenantPolicyHandler) PlatformGet(c *gin.Context) {
	id, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant id"})
		return
	}
	doc, err := h.store.Get(c.Request.Context(), id)
	if err != nil {
		h.fail(c, err)
		return
	}
	c.Header("ETag", etag(doc.Version))
	c.JSON(http.StatusOK, settingsResponse{Document: doc, Schema: tenantpolicy.Schema})
}

// Get returns the settings, with the version in the ETag.
func (h *TenantPolicyHandler) Get(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		return
	}
	doc, err := h.store.Get(c.Request.Context(), tenantID)
	if err != nil {
		h.fail(c, err)
		return
	}
	h.respond(c, doc)
}

// patchRequest sets settings by key; null resets a key to its default.
type patchRequest struct {
	Values map[string]interface{} `json:"values"`
	Reason string                 `json:"reason"`
}

func (h *TenantPolicyHandler) Patch(c *gin.Context)    { h.apply(c, false) }
func (h *TenantPolicyHandler) Validate(c *gin.Context) { h.apply(c, true) }

func (h *TenantPolicyHandler) apply(c *gin.Context, dryRun bool) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		return
	}
	expected, ok := parseIfMatch(c)
	if !ok {
		return
	}
	var req patchRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Values == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": `Body must be {"values": {"<setting>": <value or null>}, "reason": "..."}`})
		return
	}
	reason := req.Reason
	if reason == "" {
		reason = c.GetHeader("X-Change-Reason")
	}
	ch := change(c, reason)
	ch.DryRun = dryRun
	doc, err := h.store.Patch(c.Request.Context(), tenantID, expected, req.Values, ch)
	if err != nil {
		h.fail(c, err)
		return
	}
	h.respond(c, doc)
}

// History lists changes newest first; pass next_before as before for more.
func (h *TenantPolicyHandler) History(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	before, _ := strconv.ParseInt(c.DefaultQuery("before", "0"), 10, 64)
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	entries, err := h.store.History(c.Request.Context(), tenantID, limit, before)
	if err != nil {
		h.fail(c, err)
		return
	}
	resp := gin.H{"history": entries}
	if len(entries) == limit {
		resp["next_before"] = entries[len(entries)-1].ID
	}
	c.JSON(http.StatusOK, resp)
}

// Restore sets the settings back to a history entry, as a new version.
func (h *TenantPolicyHandler) Restore(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		return
	}
	expected, ok := parseIfMatch(c)
	if !ok {
		return
	}
	historyID, err := strconv.ParseInt(c.Param("historyId"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid history ID"})
		return
	}
	doc, err := h.store.Restore(c.Request.Context(), tenantID, historyID, expected, change(c, c.GetHeader("X-Change-Reason")))
	if err != nil {
		h.fail(c, err)
		return
	}
	h.respond(c, doc)
}

// checkTenantPassword applies the tenant's password policy on top of the
// platform's rules (PasswordService.ValidatePassword).
func checkTenantPassword(ctx context.Context, tenantID uuid.UUID, password string) error {
	p, err := tenantpolicy.For(ctx, tenantID)
	if err != nil {
		return errors.New("could not check the organization's password policy, try again")
	}
	return p.CheckPassword(password)
}
