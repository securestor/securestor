package handlers

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
)

// RetentionHandler handles data retention policy enforcement and management
type RetentionHandler struct {
	retentionSvc *service.RetentionService
	notifySvc    *service.NotificationService
	repo         *repository.RetentionRepository
}

// NewRetentionHandler creates a new retention handler
func NewRetentionHandler(retentionSvc *service.RetentionService, notifySvc *service.NotificationService, repo *repository.RetentionRepository) *RetentionHandler {
	return &RetentionHandler{
		retentionSvc: retentionSvc,
		notifySvc:    notifySvc,
		repo:         repo,
	}
}

// RegisterRoutes registers retention management routes
func (h *RetentionHandler) RegisterRoutes(rg *gin.RouterGroup) {
	// Retention Records
	rg.GET("/retention/records", h.GetRetentionRecords)
	rg.GET("/retention/records/:id", h.GetRetentionRecord)
	rg.POST("/retention/records", h.CreateRetentionRecord)
	rg.GET("/retention/artifact/:artifactId", h.GetArtifactRetentionRecords)

	// Retention Status and Actions
	rg.GET("/retention/expiring", h.GetExpiringArtifacts)
	rg.POST("/retention/:id/extend-grace", h.ExtendGracePeriod)
	rg.POST("/retention/:id/cancel", h.CancelRetention)
	rg.PATCH("/retention/:id/status", h.UpdateRetentionStatus)

	// Enforcement
	rg.POST("/retention/enforce", h.EnforceRetentionPolicies)
	rg.GET("/retention/enforcement-logs", h.GetEnforcementLogs)
	rg.GET("/retention/enforcement-logs/:id", h.GetEnforcementLog)

	// Metrics and Reporting
	rg.GET("/retention/metrics", h.GetRetentionMetrics)
	rg.GET("/retention/policy/:policyId/report", h.GetPolicyReport)
	rg.GET("/retention/dashboard", h.GetRetentionDashboard)

	// Notifications
	rg.GET("/retention/notifications", h.GetRetentionNotifications)
	rg.POST("/retention/notifications/:id/resend", h.ResendNotification)
	rg.POST("/retention/notifications/process-pending", h.ProcessPendingNotifications)

	// Alerts
	rg.GET("/retention/alerts", h.GetRetentionAlerts)
	rg.POST("/retention/alerts/:id/acknowledge", h.AcknowledgeAlert)
	rg.POST("/retention/alerts/:id/resolve", h.ResolveAlert)

	// Deletion Queue
	rg.GET("/retention/deletion-queue", h.GetDeletionQueue)
	rg.POST("/retention/deletion-queue/:id/cancel", h.CancelDeletion)
}

// GetRetentionRecords handles GET /retention/records
func (h *RetentionHandler) GetRetentionRecords(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	status := c.Query("status")
	limit := h.getQueryInt(c, "limit", 50)
	offset := h.getQueryInt(c, "offset", 0)

	items, total, err := h.repo.ListRecords(c.Request.Context(), tenantID, status, limit, offset)
	if err != nil {
		respondInternal(c, err, "Failed to query retention records")
		return
	}

	var records []map[string]interface{}
	for _, it := range items {
		record := it.Record
		records = append(records, map[string]interface{}{
			"id":                      record.ID,
			"artifact_id":             record.ArtifactID,
			"artifact_name":           it.ArtifactName,
			"artifact_type":           it.ArtifactType,
			"artifact_size":           it.ArtifactSize,
			"policy_id":               record.PolicyID,
			"policy_name":             it.PolicyName,
			"retention_days":          record.RetentionDays,
			"expires_at":              record.ExpiresAt,
			"grace_period_days":       record.GracePeriodDays,
			"grace_period_expires_at": record.GracePeriodExpiresAt,
			"status":                  record.Status,
			"notifications_sent":      record.NotificationsSent,
			"last_notified_at":        record.LastNotifiedAt,
			"deletion_scheduled_at":   record.DeletionScheduledAt,
			"deleted_at":              record.DeletedAt,
			"created_at":              record.CreatedAt,
			"updated_at":              record.UpdatedAt,
			"notes":                   record.Notes,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"records": records,
		"total":   total,
		"limit":   limit,
		"offset":  offset,
	})
}

// GetRetentionRecord handles GET /retention/records/:id
func (h *RetentionHandler) GetRetentionRecord(c *gin.Context) {
	recordID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid record ID"})
		return
	}

	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	record, err := h.retentionSvc.GetRetentionRecord(c.Request.Context(), tenantID, recordID)
	if err != nil {
		h.respondRetentionError(c, err, "Failed to get retention record")
		return
	}

	c.JSON(http.StatusOK, record)
}

// CreateRetentionRecord handles POST /retention/records
func (h *RetentionHandler) CreateRetentionRecord(c *gin.Context) {
	var req struct {
		ArtifactID      uuid.UUID `json:"artifact_id" binding:"required"`
		PolicyID        uuid.UUID `json:"policy_id" binding:"required"`
		RetentionDays   int       `json:"retention_days" binding:"required,min=1"`
		GracePeriodDays int       `json:"grace_period_days"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	if req.GracePeriodDays == 0 {
		req.GracePeriodDays = 30 // Default grace period
	}

	now := time.Now()
	expiresAt := now.AddDate(0, 0, req.RetentionDays)
	gracePeriodExpiresAt := expiresAt.AddDate(0, 0, req.GracePeriodDays)

	record := &models.RetentionRecord{
		TenantID:             tenantID,
		ArtifactID:           req.ArtifactID,
		PolicyID:             req.PolicyID,
		RetentionDays:        req.RetentionDays,
		ExpiresAt:            expiresAt,
		GracePeriodDays:      req.GracePeriodDays,
		GracePeriodExpiresAt: gracePeriodExpiresAt,
		Status:               "active",
	}

	if err := h.retentionSvc.CreateRetentionRecord(c.Request.Context(), record); err != nil {
		if errors.Is(err, service.ErrRetentionNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Artifact or retention policy not found"})
			return
		}
		respondInternal(c, err, "Failed to create retention record")
		return
	}

	c.JSON(http.StatusCreated, record)
}

// GetArtifactRetentionRecords handles GET /retention/artifact/:artifactId
func (h *RetentionHandler) GetArtifactRetentionRecords(c *gin.Context) {
	artifactID, err := uuid.Parse(c.Param("artifactId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid artifact ID"})
		return
	}

	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	records, err := h.retentionSvc.GetRetentionRecordsByArtifact(c.Request.Context(), tenantID, artifactID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get retention records"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"records": records})
}

// GetExpiringArtifacts handles GET /retention/expiring
func (h *RetentionHandler) GetExpiringArtifacts(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	daysAhead := h.getQueryInt(c, "days", 30)
	records, err := h.retentionSvc.GetExpiringRecords(c.Request.Context(), tenantID, daysAhead)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get expiring artifacts"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"records":    records,
		"days_ahead": daysAhead,
		"count":      len(records),
	})
}

// ExtendGracePeriod handles POST /retention/:id/extend-grace
func (h *RetentionHandler) ExtendGracePeriod(c *gin.Context) {
	recordID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid record ID"})
		return
	}

	var req struct {
		AdditionalDays int    `json:"additional_days" binding:"required,min=1,max=365"`
		Reason         string `json:"reason"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	if err := h.retentionSvc.ExtendGracePeriod(c.Request.Context(), tenantID, recordID, req.AdditionalDays); err != nil {
		h.respondRetentionError(c, err, "Failed to extend grace period")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":         "Grace period extended successfully",
		"additional_days": req.AdditionalDays,
	})
}

// CancelRetention handles POST /retention/:id/cancel
func (h *RetentionHandler) CancelRetention(c *gin.Context) {
	recordID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid record ID"})
		return
	}

	var req struct {
		Reason string `json:"reason" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	if err := h.retentionSvc.CancelRetentionRecord(c.Request.Context(), tenantID, recordID, req.Reason); err != nil {
		h.respondRetentionError(c, err, "Failed to cancel retention record")
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Retention record cancelled successfully"})
}

// UpdateRetentionStatus handles PATCH /retention/:id/status
func (h *RetentionHandler) UpdateRetentionStatus(c *gin.Context) {
	recordID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid record ID"})
		return
	}

	var req struct {
		Status string `json:"status" binding:"required,oneof=active expiring_soon grace_period expired deleted cancelled"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	if err := h.retentionSvc.UpdateRetentionStatus(c.Request.Context(), tenantID, recordID, req.Status); err != nil {
		h.respondRetentionError(c, err, "Failed to update retention status")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Status updated successfully",
		"status":  req.Status,
	})
}

// EnforceRetentionPolicies handles POST /retention/enforce
func (h *RetentionHandler) EnforceRetentionPolicies(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	log, err := h.retentionSvc.EnforceRetentionPolicies(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "Enforcement failed")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":             "Retention policies enforced successfully",
		"log":                 log,
		"artifacts_evaluated": log.ArtifactsEvaluated,
		"artifacts_expired":   log.ArtifactsExpired,
		"artifacts_deleted":   log.ArtifactsDeleted,
		"notifications_sent":  log.NotificationsSent,
		"space_reclaimed":     log.SpaceReclaimed,
		"duration_ms":         log.DurationMs,
	})
}

// GetEnforcementLogs handles GET /retention/enforcement-logs
func (h *RetentionHandler) GetEnforcementLogs(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	limit := h.getQueryInt(c, "limit", 20)
	offset := h.getQueryInt(c, "offset", 0)

	logs, total, err := h.repo.ListEnforcementLogs(c.Request.Context(), tenantID, limit, offset)
	if err != nil {
		respondInternal(c, err, "Failed to query enforcement logs")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"logs":   logs,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

// GetEnforcementLog handles GET /retention/enforcement-logs/:id
func (h *RetentionHandler) GetEnforcementLog(c *gin.Context) {
	logID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid log ID"})
		return
	}

	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	log, err := h.repo.GetEnforcementLog(c.Request.Context(), tenantID, logID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Enforcement log not found"})
		} else {
			respondInternal(c, err, "Failed to get enforcement log")
		}
		return
	}

	c.JSON(http.StatusOK, log)
}

// GetRetentionMetrics handles GET /retention/metrics
func (h *RetentionHandler) GetRetentionMetrics(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	metrics, err := h.retentionSvc.GetRetentionMetrics(c.Request.Context(), tenantID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get retention metrics"})
		return
	}

	c.JSON(http.StatusOK, metrics)
}

// GetPolicyReport handles GET /retention/policy/:policyId/report
func (h *RetentionHandler) GetPolicyReport(c *gin.Context) {
	policyID, err := uuid.Parse(c.Param("policyId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid policy ID"})
		return
	}

	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	report, err := h.retentionSvc.GetPolicyReport(c.Request.Context(), tenantID, policyID)
	if err != nil {
		if errors.Is(err, service.ErrRetentionNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Policy not found"})
			return
		}
		respondInternal(c, err, "Failed to get policy report")
		return
	}

	c.JSON(http.StatusOK, report)
}

// GetRetentionDashboard handles GET /retention/dashboard
func (h *RetentionHandler) GetRetentionDashboard(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	// Get metrics
	metrics, err := h.retentionSvc.GetRetentionMetrics(c.Request.Context(), tenantID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get metrics"})
		return
	}

	// Get active alerts
	alerts, err := h.retentionSvc.GetActiveAlerts(c.Request.Context(), tenantID)
	if err != nil {
		alerts = []*models.RetentionAlert{} // Continue with empty alerts
	}

	// Get recent enforcement logs (the dashboard still renders without them)
	recentLogs, err := h.repo.RecentEnforcementLogs(c.Request.Context(), tenantID, 5)
	if err != nil {
		slog.WarnContext(c.Request.Context(), "retention dashboard: recent enforcement logs unavailable", "error", err)
		recentLogs = []models.RetentionEnforcementLog{}
	}

	c.JSON(http.StatusOK, gin.H{
		"metrics":            metrics,
		"alerts":             alerts,
		"recent_enforcement": recentLogs,
		"alert_count":        len(alerts),
		"critical_alerts":    h.countAlertsBySeverity(alerts, models.RetentionWarningCritical),
		"high_alerts":        h.countAlertsBySeverity(alerts, models.RetentionWarningHigh),
	})
}

// GetRetentionNotifications handles GET /retention/notifications
func (h *RetentionHandler) GetRetentionNotifications(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	status := c.Query("status")
	limit := h.getQueryInt(c, "limit", 50)
	offset := h.getQueryInt(c, "offset", 0)

	items, total, err := h.repo.ListNotifications(c.Request.Context(), tenantID, status, limit, offset)
	if err != nil {
		respondInternal(c, err, "Failed to query notifications")
		return
	}

	var notifications []map[string]interface{}
	for _, n := range items {
		notifications = append(notifications, map[string]interface{}{
			"id":                  n.ID,
			"retention_record_id": n.RetentionRecordID,
			"artifact_id":         n.ArtifactID,
			"type":                n.Type,
			"subject":             n.Subject,
			"days_until_expiry":   n.DaysUntilExpiry,
			"sent_at":             n.SentAt,
			"status":              n.Status,
			"error":               n.Error,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"notifications": notifications,
		"total":         total,
		"limit":         limit,
		"offset":        offset,
	})
}

// ResendNotification handles POST /retention/notifications/:id/resend
// Resending one notification is not supported: failed ones are retried by
// process-pending and the scheduler. It answers so rather than claim success.
func (h *RetentionHandler) ResendNotification(c *gin.Context) {
	c.JSON(http.StatusNotImplemented, gin.H{"error": "Resending a single retention notification is not supported; failed notifications are retried automatically"})
}

// ProcessPendingNotifications handles POST /retention/notifications/process-pending
func (h *RetentionHandler) ProcessPendingNotifications(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant context required"})
		return
	}
	if err := h.notifySvc.ProcessPendingNotificationsForTenant(c.Request.Context(), tenantID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to process pending notifications"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Pending notifications processed successfully"})
}

// GetRetentionAlerts handles GET /retention/alerts
func (h *RetentionHandler) GetRetentionAlerts(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	alerts, err := h.retentionSvc.GetActiveAlerts(c.Request.Context(), tenantID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get alerts"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"alerts": alerts, "count": len(alerts)})
}

// AcknowledgeAlert handles POST /retention/alerts/:id/acknowledge
func (h *RetentionHandler) AcknowledgeAlert(c *gin.Context) {
	alertID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid alert ID"})
		return
	}

	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	if err := h.repo.AcknowledgeAlert(c.Request.Context(), tenantID, alertID); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Alert not found"})
			return
		}
		respondInternal(c, err, "Failed to acknowledge alert")
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Alert acknowledged"})
}

// ResolveAlert handles POST /retention/alerts/:id/resolve
func (h *RetentionHandler) ResolveAlert(c *gin.Context) {
	alertID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid alert ID"})
		return
	}

	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	if err := h.repo.ResolveAlert(c.Request.Context(), tenantID, alertID); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Alert not found"})
			return
		}
		respondInternal(c, err, "Failed to resolve alert")
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Alert resolved"})
}

// GetDeletionQueue handles GET /retention/deletion-queue
func (h *RetentionHandler) GetDeletionQueue(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	status := c.Query("status")
	limit := h.getQueryInt(c, "limit", 50)
	offset := h.getQueryInt(c, "offset", 0)

	items, total, err := h.repo.ListDeletionQueue(c.Request.Context(), tenantID, status, limit, offset)
	if err != nil {
		respondInternal(c, err, "Failed to query deletion queue")
		return
	}

	var queue []map[string]interface{}
	for _, q := range items {
		queue = append(queue, map[string]interface{}{
			"id":                  q.ID,
			"artifact_id":         q.ArtifactID,
			"artifact_name":       q.ArtifactName,
			"artifact_type":       q.ArtifactType,
			"artifact_size":       q.ArtifactSize,
			"retention_record_id": q.RetentionRecordID,
			"scheduled_by":        q.ScheduledBy,
			"reason":              q.Reason,
			"scheduled_at":        q.ScheduledAt,
			"executed_at":         q.ExecutedAt,
			"status":              q.Status,
			"error":               q.Error,
			"priority":            q.Priority,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"queue":  queue,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

// CancelDeletion handles POST /retention/deletion-queue/:id/cancel
func (h *RetentionHandler) CancelDeletion(c *gin.Context) {
	queueID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid queue ID"})
		return
	}

	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Tenant not found"})
		return
	}

	if err := h.repo.CancelDeletion(c.Request.Context(), tenantID, queueID); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Deletion not found or already processed"})
			return
		}
		respondInternal(c, err, "Failed to cancel deletion")
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Deletion cancelled successfully"})
}

// Helper methods

// respondRetentionError answers 404 for a record outside the caller's tenant
// (the same as an unknown one), 409 when its status rules the change out, and
// a logged 500 otherwise.
func (h *RetentionHandler) respondRetentionError(c *gin.Context, err error, msg string) {
	switch {
	case errors.Is(err, service.ErrRetentionNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Retention record not found"})
	case errors.Is(err, service.ErrRetentionState):
		c.JSON(http.StatusConflict, gin.H{"error": "Retention record status does not allow this change"})
	default:
		respondInternal(c, err, msg)
	}
}

func (h *RetentionHandler) getTenantID(c *gin.Context) (uuid.UUID, error) {
	tenantIDVal, exists := c.Get("tenant_id")
	if !exists {
		return uuid.Nil, fmt.Errorf("tenant_id not found in context")
	}

	if tenantID, ok := tenantIDVal.(uuid.UUID); ok {
		return tenantID, nil
	}

	if tenantIDStr, ok := tenantIDVal.(string); ok {
		return uuid.Parse(tenantIDStr)
	}

	return uuid.Nil, fmt.Errorf("invalid tenant_id type")
}

func (h *RetentionHandler) getQueryInt(c *gin.Context, key string, defaultVal int) int {
	if val := c.Query(key); val != "" {
		if parsed, err := strconv.Atoi(val); err == nil {
			return parsed
		}
	}
	return defaultVal
}

func (h *RetentionHandler) countAlertsBySeverity(alerts []*models.RetentionAlert, severity models.RetentionWarningLevel) int {
	count := 0
	for _, alert := range alerts {
		if alert.Severity == severity {
			count++
		}
	}
	return count
}
