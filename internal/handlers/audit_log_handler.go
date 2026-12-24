package handlers

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/service"
)

// AuditLogHandler handles audit log API requests
type AuditLogHandler struct {
	auditLogService *service.AuditLogService
}

// NewAuditLogHandler creates a new audit log handler
func NewAuditLogHandler(auditLogService *service.AuditLogService) *AuditLogHandler {
	return &AuditLogHandler{
		auditLogService: auditLogService,
	}
}

// RegisterRoutes registers audit log routes
func (h *AuditLogHandler) RegisterRoutes(rg *gin.RouterGroup) {
	audit := rg.Group("/audit")
	{
		audit.GET("/logs", h.GetAuditLogs)
		audit.GET("/stats", h.GetAuditStats)
	}
}

// GetAuditLogs handles GET /audit/logs - retrieve audit logs with filtering
func (h *AuditLogHandler) GetAuditLogs(c *gin.Context) {
	tenantIDVal, exists := c.Get("tenant_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	tenantID, ok := tenantIDVal.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid tenant context"})
		return
	}

	// Parse query parameters
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	eventType := c.Query("event_type")
	userID := c.Query("user_id")
	if userID != "" {
		if _, err := uuid.Parse(userID); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "user_id is not a valid ID"})
			return
		}
	}
	action := c.Query("action")
	resourceType := c.Query("resource_type")
	startDate, endDate, ok := auditPeriod(c)
	if !ok {
		return
	}
	var success *bool
	if v := c.Query("success"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "success must be true or false"})
			return
		}
		success = &b
	}

	// Validate pagination
	if page < 1 {
		page = 1
	}
	if limit < 1 || limit > 500 {
		limit = 50
	}

	// Calculate offset
	offset := (page - 1) * limit

	// Build filters
	filters := &service.AuditLogFilters{
		TenantID:     tenantID.String(),
		EventType:    eventType,
		UserID:       userID,
		Action:       action,
		ResourceType: resourceType,
		StartTime:    startDate,
		EndTime:      endDate,
		Success:      success,
		Limit:        limit,
		Offset:       offset,
	}

	// Get audit logs from service
	logs, total, err := h.auditLogService.GetAuditLogs(c.Request.Context(), filters)
	if err != nil {
		respondInternal(c, err, "Failed to retrieve audit logs")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"logs":  logs,
		"total": total,
		"page":  page,
		"limit": limit,
	})
}

// GetAuditStats handles GET /audit/stats - retrieve audit statistics
func (h *AuditLogHandler) GetAuditStats(c *gin.Context) {
	tenantIDVal, exists := c.Get("tenant_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	tenantID, ok := tenantIDVal.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid tenant context"})
		return
	}

	// Parse time range parameter (default: last 7 days)
	daysStr := c.DefaultQuery("days", "7")
	days, _ := strconv.Atoi(daysStr)
	if days < 1 || days > 90 {
		days = 7
	}

	// Calculate time range
	endTime := time.Now()
	startTime := endTime.AddDate(0, 0, -days)
	from, to, ok := auditPeriod(c)
	if !ok {
		return
	}
	if !to.IsZero() {
		endTime = to
		startTime = to.AddDate(0, 0, -days)
	}
	if !from.IsZero() {
		startTime = from
	}

	// Get audit stats from service with tenant filtering
	stats, err := h.auditLogService.GetAuditStats(c.Request.Context(), startTime, endTime, tenantID.String())
	if err != nil {
		respondInternal(c, err, "Failed to retrieve audit stats")
		return
	}

	c.JSON(http.StatusOK, stats)
}

// auditPeriod reads start_time and end_time (start_date and end_date also
// work). A time it cannot read is refused: ignoring it would show the wrong
// period as if it were the one asked for.
func auditPeriod(c *gin.Context) (from, to time.Time, ok bool) {
	for _, p := range []struct {
		names [2]string
		dst   *time.Time
	}{{[2]string{"start_time", "start_date"}, &from}, {[2]string{"end_time", "end_date"}, &to}} {
		v := c.Query(p.names[0])
		if v == "" {
			v = c.Query(p.names[1])
		}
		if v == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": p.names[0] + " must be a time such as 2026-01-31T00:00:00Z"})
			return from, to, false
		}
		*p.dst = t
	}
	return from, to, true
}
