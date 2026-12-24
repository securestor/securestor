package handlers

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/posture"
)

// overviewSource is what the handler needs from posture.Service.
type overviewSource interface {
	Overview(ctx context.Context, tenantID uuid.UUID, refresh bool) (*posture.Overview, error)
}

// ComplianceOverviewHandler serves the Compliance Dashboard: the tenant's
// controls with their status, and the daily history.
type ComplianceOverviewHandler struct {
	svc overviewSource
}

func NewComplianceOverviewHandler(svc overviewSource) *ComplianceOverviewHandler {
	return &ComplianceOverviewHandler{svc: svc}
}

func (h *ComplianceOverviewHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.GET("/compliance/overview", h.GetOverview)
	rg.GET("/compliance/stats", h.GetStats)
}

func (h *ComplianceOverviewHandler) overview(c *gin.Context) (*posture.Overview, bool) {
	tid, ok := requestTenantID(c)
	if !ok {
		return nil, false
	}
	refresh := c.Query("refresh") == "1" || c.Query("refresh") == "true"
	ov, err := h.svc.Overview(c.Request.Context(), uuid.MustParse(tid), refresh)
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "compliance overview failed", "component", "compliance", "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "compliance overview is unavailable, try again shortly", "code": "overview_unavailable"})
		return nil, false
	}
	return ov, true
}

// GetOverview handles GET /compliance/overview[?refresh=1].
func (h *ComplianceOverviewHandler) GetOverview(c *gin.Context) {
	ov, ok := h.overview(c)
	if !ok {
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, ov)
}

// GetStats handles GET /compliance/stats: the governance counts other pages
// show, taken from the same overview so the numbers always agree.
func (h *ComplianceOverviewHandler) GetStats(c *gin.Context) {
	ov, ok := h.overview(c)
	if !ok {
		return
	}
	byID := map[string]posture.Control{}
	for _, ctl := range ov.Controls {
		byID[ctl.ID] = ctl
	}
	detailInt := func(id, key string) interface{} {
		if v, ok := byID[id].Detail[key]; ok {
			return v
		}
		return 0
	}
	c.JSON(http.StatusOK, gin.H{
		"active_policies":          byID[posture.CtlActivePolicies].Value,
		"total_policies":           detailInt(posture.CtlActivePolicies, "total"),
		"active_legal_holds":       byID[posture.CtlLegalHolds].Value,
		"pending_erasure_requests": byID[posture.CtlErasure].Value,
		"overdue_erasure_requests": detailInt(posture.CtlErasure, "overdue"),
		"retention_overdue":        byID[posture.CtlRetention].Value,
		"overall":                  ov.Summary.Overall,
		"generated_at":             ov.GeneratedAt,
	})
}
