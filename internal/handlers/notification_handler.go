package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/notify"
)

// notificationStore is what the handler needs from notify.Store.
type notificationStore interface {
	List(ctx context.Context, tenantID, userID uuid.UUID, q notify.ListQuery) (*notify.Page, error)
	UnreadCount(ctx context.Context, tenantID, userID uuid.UUID) (int, error)
	MarkRead(ctx context.Context, tenantID, userID uuid.UUID, ids []uuid.UUID) (int64, error)
	Delete(ctx context.Context, tenantID, userID, id uuid.UUID) error
	GetPreferences(ctx context.Context, tenantID, userID uuid.UUID) (notify.Preferences, error)
	SavePreferences(ctx context.Context, tenantID, userID uuid.UUID, p notify.Preferences) (notify.Preferences, error)
}

// NotificationHandler serves the signed-in user's own inbox:
//
//	GET    /notifications?limit=&cursor=&category=&unread=true
//	GET    /notifications/unread-count
//	POST   /notifications/read          {"ids": [...]}; no ids: all
//	DELETE /notifications/:id
//	GET    /notifications/preferences
//	PUT    /notifications/preferences   {"preferences": {category: {in_app, email, min_severity}}}
//
// Every call acts on the caller's notifications only.
type NotificationHandler struct{ store notificationStore }

// NewNotificationHandler creates the handler.
func NewNotificationHandler(store notificationStore) *NotificationHandler {
	return &NotificationHandler{store: store}
}

// RegisterRoutes registers the routes on /api/v1.
func (h *NotificationHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.GET("/notifications", h.List)
	rg.GET("/notifications/unread-count", h.UnreadCount)
	rg.POST("/notifications/read", h.MarkRead)
	rg.DELETE("/notifications/:id", h.Delete)
	rg.GET("/notifications/preferences", h.GetPreferences)
	rg.PUT("/notifications/preferences", h.PutPreferences)
}

// List answers GET /notifications.
func (h *NotificationHandler) List(c *gin.Context) {
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.Query("limit"))
	unread, _ := strconv.ParseBool(c.Query("unread"))
	page, err := h.store.List(c.Request.Context(), tenantID, userID, notify.ListQuery{
		Limit: limit, Cursor: c.Query("cursor"), Category: c.Query("category"), UnreadOnly: unread,
	})
	if errors.Is(err, notify.ErrInvalidQuery) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to load notifications")
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, page)
}

// UnreadCount answers GET /notifications/unread-count.
func (h *NotificationHandler) UnreadCount(c *gin.Context) {
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	n, err := h.store.UnreadCount(c.Request.Context(), tenantID, userID)
	if err != nil {
		respondInternal(c, err, "Failed to count notifications")
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, gin.H{"count": n, "capped": n >= notify.UnreadCap})
}

// MarkRead answers POST /notifications/read.
func (h *NotificationHandler) MarkRead(c *gin.Context) {
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	var body struct {
		IDs []uuid.UUID `json:"ids"`
		All bool        `json:"all"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	// An empty list means "all" only when asked for in so many words, so a
	// client bug cannot clear a whole inbox.
	if len(body.IDs) == 0 && !body.All {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Give ids, or all: true"})
		return
	}
	if len(body.IDs) > 500 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "At most 500 ids at a time"})
		return
	}
	n, err := h.store.MarkRead(c.Request.Context(), tenantID, userID, body.IDs)
	if err != nil {
		respondInternal(c, err, "Failed to update notifications")
		return
	}
	c.JSON(http.StatusOK, gin.H{"updated": n})
}

// Delete answers DELETE /notifications/:id.
func (h *NotificationHandler) Delete(c *gin.Context) {
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Notification not found"})
		return
	}
	switch err := h.store.Delete(c.Request.Context(), tenantID, userID, id); {
	case errors.Is(err, notify.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Notification not found"})
	case err != nil:
		respondInternal(c, err, "Failed to delete the notification")
	default:
		c.Status(http.StatusNoContent)
	}
}

func preferencesResponse(p notify.Preferences) gin.H {
	return gin.H{
		"preferences": p,
		"categories":  notify.Categories,
		"severities":  []string{notify.SeverityInfo, notify.SeverityLow, notify.SeverityMedium, notify.SeverityHigh, notify.SeverityCritical},
	}
}

// GetPreferences answers GET /notifications/preferences.
func (h *NotificationHandler) GetPreferences(c *gin.Context) {
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	p, err := h.store.GetPreferences(c.Request.Context(), tenantID, userID)
	if err != nil {
		respondInternal(c, err, "Failed to load notification settings")
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, preferencesResponse(p))
}

// PutPreferences answers PUT /notifications/preferences.
func (h *NotificationHandler) PutPreferences(c *gin.Context) {
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	var body struct {
		Preferences notify.Preferences `json:"preferences"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	p, err := h.store.SavePreferences(c.Request.Context(), tenantID, userID, body.Preferences)
	if errors.Is(err, notify.ErrInvalidQuery) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "save notification preferences failed", "user_id", userID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to save notification settings"})
		return
	}
	c.JSON(http.StatusOK, preferencesResponse(p))
}
