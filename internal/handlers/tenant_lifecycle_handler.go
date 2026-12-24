package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/service"
)

// TenantLifecycleHandler exposes suspend, reactivate, deletion with a grace period, and data export.
// Platform routes are restricted to super admins by the tenant guard (they live under /admin/tenants).
type TenantLifecycleHandler struct {
	svc *service.TenantManagementService
}

func NewTenantLifecycleHandler(svc *service.TenantManagementService) *TenantLifecycleHandler {
	return &TenantLifecycleHandler{svc: svc}
}

func (h *TenantLifecycleHandler) RegisterRoutes(rg *gin.RouterGroup) {
	p := rg.Group("/admin/tenants")
	p.POST("/purge-due", h.PurgeDue)
	p.GET("/rls", h.RLSStatus)
	p.POST("/rls", h.SetRLS)
	p.GET("/:tenantId/lifecycle", h.PlatformGet)
	p.POST("/:tenantId/suspend", h.Suspend)
	p.POST("/:tenantId/reactivate", h.Reactivate)
	p.POST("/:tenantId/deletion", h.RequestDeletion)
	p.DELETE("/:tenantId/deletion", h.CancelDeletion)
	p.GET("/:tenantId/export", h.PlatformExport)

	t := rg.Group("/tenant")
	t.GET("/lifecycle", h.OwnLifecycle)
	t.GET("/export", h.OwnExport)
}

type lifecycleRequest struct {
	Reason    string `json:"reason"`
	GraceDays int    `json:"grace_days"`
}

func targetTenant(c *gin.Context) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid tenant ID"})
		return uuid.Nil, false
	}
	return id, true
}

func actorFrom(c *gin.Context) service.LifecycleActor {
	a := service.LifecycleActor{IP: c.ClientIP()}
	if v, ok := c.Get("user_id"); ok {
		switch t := v.(type) {
		case uuid.UUID:
			a.UserID = &t
		case string:
			if id, err := uuid.Parse(t); err == nil {
				a.UserID = &id
			}
		}
	}
	return a
}

func (h *TenantLifecycleHandler) failLifecycle(c *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrTenantNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
	case errors.Is(err, service.ErrInvalidTransition):
		c.JSON(http.StatusConflict, gin.H{"error": "invalid_transition", "message": err.Error()})
	case errors.Is(err, service.ErrTenantUnderLegalHold):
		c.JSON(http.StatusConflict, gin.H{"error": "legal_hold", "message": service.ErrTenantUnderLegalHold.Error()})
	case errors.Is(err, service.ErrReasonRequired):
		c.JSON(http.StatusBadRequest, gin.H{"error": "reason_required", "message": err.Error()})
	case strings.Contains(err.Error(), "grace_days"):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Lifecycle operation failed"})
	}
}

func (h *TenantLifecycleHandler) change(c *gin.Context, to string, needBody bool) {
	id, ok := targetTenant(c)
	if !ok {
		return
	}
	var req lifecycleRequest
	if needBody {
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Body must be JSON with a reason"})
			return
		}
	}
	// A platform operator must not lock their own tenant out of the platform.
	if own, _ := c.Get("tenant_id"); own == id && to != service.TenantStatusActive {
		c.JSON(http.StatusConflict, gin.H{"error": "cannot_target_own_tenant", "message": "You cannot suspend or delete your own tenant."})
		return
	}
	l, err := h.svc.ChangeTenantStatus(c.Request.Context(), id, to, req.Reason, req.GraceDays, actorFrom(c))
	if err != nil {
		h.failLifecycle(c, err)
		return
	}
	c.JSON(http.StatusOK, l)
}

func (h *TenantLifecycleHandler) Suspend(c *gin.Context) {
	h.change(c, service.TenantStatusSuspended, true)
}

func (h *TenantLifecycleHandler) Reactivate(c *gin.Context) {
	h.change(c, service.TenantStatusActive, false)
}

func (h *TenantLifecycleHandler) RequestDeletion(c *gin.Context) {
	h.change(c, service.TenantStatusPendingDeletion, true)
}

func (h *TenantLifecycleHandler) CancelDeletion(c *gin.Context) {
	id, ok := targetTenant(c)
	if !ok {
		return
	}
	l, err := h.svc.GetTenantLifecycle(c.Request.Context(), id)
	if err != nil {
		h.failLifecycle(c, err)
		return
	}
	if l.Status != service.TenantStatusPendingDeletion {
		h.failLifecycle(c, fmt.Errorf("%w: tenant is %s, not pending deletion", service.ErrInvalidTransition, l.Status))
		return
	}
	h.change(c, service.TenantStatusActive, false)
}

func (h *TenantLifecycleHandler) PlatformGet(c *gin.Context) {
	id, ok := targetTenant(c)
	if !ok {
		return
	}
	l, err := h.svc.GetTenantLifecycle(c.Request.Context(), id)
	if err != nil {
		h.failLifecycle(c, err)
		return
	}
	c.JSON(http.StatusOK, l)
}

func (h *TenantLifecycleHandler) export(c *gin.Context, id uuid.UUID) {
	exp, err := h.svc.ExportTenant(c.Request.Context(), id)
	if err != nil {
		h.failLifecycle(c, err)
		return
	}
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="tenant-%s-export.json"`, id))
	c.JSON(http.StatusOK, exp)
}

func (h *TenantLifecycleHandler) PlatformExport(c *gin.Context) {
	if id, ok := targetTenant(c); ok {
		h.export(c, id)
	}
}

// OwnExport lets a tenant admin download their own data, including while the tenant is read-only.
func (h *TenantLifecycleHandler) OwnExport(c *gin.Context) {
	if id, ok := tenantFromContext(c); ok {
		h.export(c, id)
	}
}

func (h *TenantLifecycleHandler) OwnLifecycle(c *gin.Context) {
	id, ok := tenantFromContext(c)
	if !ok {
		return
	}
	l, err := h.svc.GetTenantLifecycle(c.Request.Context(), id)
	if err != nil {
		h.failLifecycle(c, err)
		return
	}
	c.JSON(http.StatusOK, l)
}

// PurgeDue runs the purge job on demand; it also runs on a schedule.
func (h *TenantLifecycleHandler) PurgeDue(c *gin.Context) {
	purged, errs := h.svc.PurgeDueTenants(c.Request.Context())
	msgs := make([]string, len(errs))
	for i, e := range errs {
		msgs[i] = e.Error()
	}
	c.JSON(http.StatusOK, gin.H{"purged": purged, "errors": msgs})
}

// RLSStatus reports row-level security coverage of tenant-owned tables.
func (h *TenantLifecycleHandler) RLSStatus(c *gin.Context) {
	st, err := database.GetRLSStatus(c.Request.Context(), h.svc.DB())
	if err != nil {
		respondInternal(c, err, "rls_status_failed")
		return
	}
	c.JSON(http.StatusOK, st)
}

// SetRLS toggles strict mode at runtime. Startup resets it; use TENANT_RLS_STRICT to persist the choice.
func (h *TenantLifecycleHandler) SetRLS(c *gin.Context) {
	var req struct {
		Strict *bool `json:"strict"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Strict == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "message": "body must be {\"strict\": true|false}"})
		return
	}
	if err := database.SetRLSStrict(c.Request.Context(), h.svc.DB(), *req.Strict); err != nil {
		respondInternal(c, err, "rls_update_failed")
		return
	}
	c.JSON(http.StatusOK, gin.H{"strict": *req.Strict})
}
