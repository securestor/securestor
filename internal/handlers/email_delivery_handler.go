package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/service"
)

// EmailDeliveryHandler lets tenant administrators see whether notification
// emails were delivered, and retry ones that failed. Message bodies are
// never returned.
type EmailDeliveryHandler struct {
	outbox *service.EmailOutbox
	email  *service.EmailService
}

// NewEmailDeliveryHandler creates the handler.
func NewEmailDeliveryHandler(outbox *service.EmailOutbox, email *service.EmailService) *EmailDeliveryHandler {
	return &EmailDeliveryHandler{outbox: outbox, email: email}
}

// RegisterRoutes mounts:
//
//	GET  /email/status                  is a mail server configured
//	GET  /email/deliveries?status=&limit=
//	POST /email/deliveries/:id/retry    requeue a message that gave up
func (h *EmailDeliveryHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.GET("/email/status", h.Status)
	rg.GET("/email/deliveries", h.List)
	rg.POST("/email/deliveries/:id/retry", h.Retry)
}

// Status reports whether the global SMTP server is configured.
func (h *EmailDeliveryHandler) Status(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"global_smtp_configured": h.email.Configured()})
}

// List returns the caller's tenant's recent notification emails.
func (h *EmailDeliveryHandler) List(c *gin.Context) {
	tenantID, _, ok := callerTenant(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	status := c.Query("status")
	switch status {
	case "", service.OutboxPending, service.OutboxSent, service.OutboxDead:
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be pending, sent or dead"})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	list, err := h.outbox.ListDeliveries(c.Request.Context(), tenantID, status, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list email deliveries"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"deliveries": list, "count": len(list)})
}

// Retry requeues a message that gave up.
func (h *EmailDeliveryHandler) Retry(c *gin.Context) {
	tenantID, _, ok := callerTenant(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid delivery ID"})
		return
	}
	if err := h.outbox.Retry(c.Request.Context(), tenantID, id); errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "No failed delivery with that ID"})
		return
	} else if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to requeue"})
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"message": "Queued for delivery"})
}
