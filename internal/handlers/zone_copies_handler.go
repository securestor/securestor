package handlers

import (
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/license"
	"github.com/securestor/securestor/internal/zones"
)

// Copies between storage zones, for the platform administrator.

// copiesAllowed reports whether the plan includes new copies. Copies that are
// set up go on without it.
func (h *PlatformHandler) copiesAllowed() bool {
	return h.license == nil || h.license.CheckFeature(license.FeatureGeoReplication).Allowed
}

func (h *PlatformHandler) refuseCopies(c *gin.Context) {
	result := h.license.CheckFeature(license.FeatureGeoReplication)
	tier, _ := license.MinimumTier(license.FeatureGeoReplication)
	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
		"error":         "feature_not_licensed",
		"message":       "Copying to another storage zone is not included in your SecureStor plan.",
		"feature_code":  license.FeatureGeoReplication,
		"reason":        result.Reason,
		"license_tier":  result.LicenseTier,
		"required_tier": string(tier),
		"required_plan": license.PlanName(tier),
	})
}

// SetZoneTargets chooses where a zone copies to.
func (h *PlatformHandler) SetZoneTargets(c *gin.Context) {
	id, ok := zoneID(c)
	if !ok {
		return
	}
	var req struct {
		Targets *[]uuid.UUID `json:"targets" binding:"required,max=20"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "targets must be a list of up to 20 storage zone IDs"})
		return
	}
	m := h.sources.Zones
	if !h.copiesAllowed() {
		now, err := m.Progress(c.Request.Context(), id)
		if err != nil {
			zoneFailed(c, err)
			return
		}
		for _, t := range *req.Targets {
			if !slices.ContainsFunc(now, func(p zones.CopyProgress) bool { return p.ZoneID == t }) {
				h.refuseCopies(c)
				return
			}
		}
	}
	change, err := m.SetTargets(c.Request.Context(), id, *req.Targets, c.GetString("username"))
	if err != nil {
		zoneFailed(c, err)
		return
	}
	if !slices.Equal(change.Was, change.Is) {
		zoneAudit(c, h.audit, h.callerTenant(c), "storage_zone", id, "storage_zone_targets_changed",
			strings.Join(change.Was, ", "), strings.Join(change.Is, ", "), map[string]any{"zone": change.Zone})
	}
	c.Status(http.StatusNoContent)
}

// PlanZoneSwitch says what MakeZoneMain would do.
func (h *PlatformHandler) PlanZoneSwitch(c *gin.Context) {
	id, ok := zoneID(c)
	if !ok {
		return
	}
	from, err := uuid.Parse(c.Query("from"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "from must be the ID of a storage zone"})
		return
	}
	s, err := h.sources.Zones.PlanSwitch(c.Request.Context(), from, id)
	if err != nil {
		zoneFailed(c, err)
		return
	}
	c.JSON(http.StatusOK, s)
}

// MakeZoneMain moves the repositories of a zone to another one that has their
// copies.
func (h *PlatformHandler) MakeZoneMain(c *gin.Context) {
	id, ok := zoneID(c)
	if !ok {
		return
	}
	var req struct {
		From     uuid.UUID `json:"from" binding:"required"`
		CopyBack bool      `json:"copy_back"`
		Reason   string    `json:"reason" binding:"max=1000"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "from must be the ID of a storage zone, and the reason at most 1000 characters long"})
		return
	}
	m := h.sources.Zones
	if req.CopyBack && !h.copiesAllowed() {
		now, err := m.Progress(c.Request.Context(), id)
		if err != nil {
			zoneFailed(c, err)
			return
		}
		if !slices.ContainsFunc(now, func(p zones.CopyProgress) bool { return p.ZoneID == req.From }) {
			h.refuseCopies(c)
			return
		}
	}
	s, err := m.MakeMain(c.Request.Context(), req.From, id, req.CopyBack, zones.Actor{Name: c.GetString("username"), Platform: true, Reason: req.Reason})
	if s != nil && s.Repositories > 0 || err == nil {
		more := map[string]any{"repositories": s.Repositories, "files_without_copy": s.WithoutCopy, "skipped": len(s.Skipped), "copy_back": req.CopyBack, "complete": err == nil}
		if req.Reason != "" {
			more["reason"] = req.Reason
		}
		zoneAudit(c, h.audit, h.callerTenant(c), "storage_zone", id, "storage_zone_made_main", s.From, s.To, more)
	}
	if err != nil {
		zoneFailed(c, err)
		return
	}
	c.JSON(http.StatusOK, s)
}

// CheckZoneFiles has all files in a zone read, and repaired from copies.
func (h *PlatformHandler) CheckZoneFiles(c *gin.Context) {
	id, ok := zoneID(c)
	if !ok {
		return
	}
	if err := h.sources.Zones.StartCheck(c.Request.Context(), id, c.GetString("username")); err != nil {
		zoneFailed(c, err)
		return
	}
	zoneAudit(c, h.audit, h.callerTenant(c), "storage_zone", id, "storage_zone_check_started", "", "", nil)
	c.Status(http.StatusAccepted)
}

// StopZoneCheck ends that early.
func (h *PlatformHandler) StopZoneCheck(c *gin.Context) {
	id, ok := zoneID(c)
	if !ok {
		return
	}
	if err := h.sources.Zones.StopCheck(c.Request.Context(), id); err != nil {
		zoneFailed(c, err)
		return
	}
	zoneAudit(c, h.audit, h.callerTenant(c), "storage_zone", id, "storage_zone_check_stopped", "", "", nil)
	c.Status(http.StatusNoContent)
}

// ConvertNode replaces a storage node by a storage zone in the same place.
func (h *PlatformHandler) ConvertNode(c *gin.Context) {
	node, ok := pathID(c, "node_id", "storage node not found")
	if !ok {
		return
	}
	var req struct {
		Name string `json:"name" binding:"max=100"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The name can be up to 100 characters long."})
		return
	}
	id, res, err := h.sources.Zones.ConvertNode(c.Request.Context(), node.String(), req.Name, c.GetString("username"))
	if err != nil {
		zoneFailed(c, err)
		return
	}
	if id == uuid.Nil {
		c.JSON(http.StatusOK, gin.H{"result": res})
		return
	}
	slog.InfoContext(c.Request.Context(), "a storage node is being replaced by a zone", "component", "storage", "node_id", node, "zone_id", id)
	zoneAudit(c, h.audit, h.callerTenant(c), "storage_zone", id, "storage_node_converted", node.String(), id.String(), nil)
	c.JSON(http.StatusCreated, gin.H{"id": id, "result": res})
}
