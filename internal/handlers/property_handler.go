package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repoaccess"
	"github.com/securestor/securestor/internal/service"
)

// PropertyHandler handles property-related HTTP requests using Gin framework
type PropertyHandler struct {
	propertyService *service.PropertyService
	auditLog        *service.AuditLogService // records who saw secret values; may be nil
}

// NewPropertyHandler creates a new Gin-based property handler
func NewPropertyHandler(propertyService *service.PropertyService, auditLog *service.AuditLogService) *PropertyHandler {
	return &PropertyHandler{propertyService: propertyService, auditLog: auditLog}
}

// RegisterRoutes registers property routes on Gin router
func (h *PropertyHandler) RegisterRoutes(router *gin.RouterGroup) {
	slog.Info("Registering Gin property routes...")

	// All property routes require authentication (handled by middleware)

	// Property-centric routes under /properties
	properties := router.Group("/properties")
	{
		// Artifact property routes
		properties.POST("/artifacts/:artifact_id", h.CreateArtifactProperty)
		properties.GET("/artifacts/:artifact_id", h.GetArtifactProperties)

		// Property CRUD routes
		properties.GET("/:id", h.GetProperty)
		properties.PUT("/:id", h.UpdateProperty)
		properties.DELETE("/:id", h.DeleteProperty)

		// Property query routes
		properties.POST("/search", h.SearchProperties)
		properties.GET("/statistics", h.GetStatistics)
	}

	// Artifact-centric routes under /artifacts/:id/properties (for frontend compatibility)
	artifacts := router.Group("/artifacts")
	{
		artifacts.POST("/:id/properties", h.CreateArtifactProperty)
		artifacts.GET("/:id/properties", h.GetArtifactProperties)
	}

	slog.Info("Gin property routes registered successfully")
}

// maySeeSecrets reports whether to show the artifact's sensitive values: only
// when asked for (mask_sensitive=false) by someone who may change them, by
// role and in the artifact's repository. Everyone else gets them masked.
func maySeeSecrets(c *gin.Context, artifactID uuid.UUID) (bool, error) {
	mask, err := strconv.ParseBool(c.DefaultQuery("mask_sensitive", "true"))
	if err != nil || mask || !middleware.MayContribute(c) {
		return false, nil
	}
	return repoaccess.AllowsArtifact(c, artifactID, repoaccess.Write)
}

// auditReveal records who was shown the secret values among properties. Reads
// are not in the audit trail otherwise. The values are never recorded.
func (h *PropertyHandler) auditReveal(c *gin.Context, tenantID, artifactID uuid.UUID, properties ...*models.PropertyResponse) {
	var ids, keys []string
	for _, p := range properties {
		if p.IsSensitive && !p.Masked {
			ids, keys = append(ids, p.ID.String()), append(keys, p.Key)
		}
	}
	if h.auditLog == nil || len(ids) == 0 {
		return
	}
	entry := &service.AuditLogEntry{
		TenantID: tenantID.String(), EventType: "property_reveal", Action: "property_reveal",
		ResourceType: "artifact", ResourceID: artifactID.String(), Success: true,
		IPAddress: c.ClientIP(), UserAgent: c.GetHeader("User-Agent"),
		Metadata: map[string]interface{}{"property_ids": ids, "keys": keys},
	}
	switch uid := c.Value("user_id").(type) {
	case uuid.UUID:
		text := uid.String()
		entry.UserID = &text
	case string:
		entry.UserID = &uid
	}
	if name := c.GetString("username"); name != "" {
		entry.Metadata["username"] = name
	}
	// A client that hangs up must not prevent the record
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 5*time.Second)
	defer cancel()
	if err := h.auditLog.LogEvent(ctx, entry); err != nil {
		slog.ErrorContext(ctx, "audit event record failed", "component", "audit", "action", entry.Action,
			"tenant_id", entry.TenantID, "artifact_id", entry.ResourceID, "error", err)
	}
}

// hiddenRepositories lists the repositories the caller may not see.
func hiddenRepositories(c *gin.Context) ([]string, bool) {
	ids, err := repoaccess.HiddenIDs(c)
	if err != nil {
		respondInternal(c, err, "Failed to check repository access")
		return nil, false
	}
	hidden := make([]string, len(ids))
	for i, id := range ids {
		hidden[i] = id.String()
	}
	return hidden, true
}

// propertyCaller reads the tenant and user the request acts as, answering 401
// when either is missing.
func propertyCaller(c *gin.Context) (tenantID, userID uuid.UUID, ok bool) {
	tv, _ := c.Get("tenant_id")
	tenantID, ok = tv.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	uv, _ := c.Get("user_id")
	if userID, ok = uv.(uuid.UUID); ok {
		return
	}
	text, _ := uv.(string)
	userID, err := uuid.Parse(text)
	if ok = err == nil; !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid user context"})
	}
	return
}

// propertyArtifact reads the artifact from the path (:id or :artifact_id).
func propertyArtifact(c *gin.Context) (uuid.UUID, bool) {
	name := "artifact_id"
	if c.Param(name) == "" {
		name = "id"
	}
	return compliancePathID(c, name, "Invalid artifact ID")
}

// propertyError answers a failed property request: what the caller can fix
// with its reason, anything else as an internal error.
func propertyError(c *gin.Context, err error, message string) {
	switch {
	case errors.Is(err, service.ErrPropertyInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, service.ErrPropertyReserved):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, service.ErrPropertyNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Property not found"})
	case errors.Is(err, service.ErrArtifactNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Artifact not found"})
	case errors.Is(err, service.ErrPropertyExists), errors.Is(err, service.ErrPropertyConflict), errors.Is(err, service.ErrPropertyUnreadable):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		respondInternal(c, err, message)
	}
}

// requireProperty checks the caller's access to the repository of the
// property's artifact: the path names only the property, so the repository
// permission check has not seen it.
func (h *PropertyHandler) requireProperty(c *gin.Context, tenantID, propertyID uuid.UUID, need repoaccess.Level) bool {
	if !repoaccess.Enforced(c) {
		return true
	}
	p, err := h.propertyService.GetProperty(c.Request.Context(), tenantID, propertyID, false)
	if err != nil {
		propertyError(c, err, "Failed to read the property")
		return false
	}
	repo, err := uuid.Parse(p.RepositoryID)
	return err != nil || repoaccess.Require(c, repo, need)
}

// CreateArtifactProperty creates a new property for an artifact
// @Summary Create artifact property
// @Tags Properties
// @Accept json
// @Produce json
// @Param artifact_id path string true "Artifact ID"
// @Param property body models.CreatePropertyRequest true "Property details"
// @Success 201 {object} map[string]interface{}
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 409 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /properties/artifacts/{artifact_id} [post]
func (h *PropertyHandler) CreateArtifactProperty(c *gin.Context) {
	artifactID, ok := propertyArtifact(c)
	if !ok {
		return
	}
	tenantID, userID, ok := propertyCaller(c)
	if !ok {
		return
	}
	var req models.CreatePropertyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	created, err := h.propertyService.CreateProperty(c.Request.Context(), tenantID, artifactID, &req, userID)
	if err != nil {
		propertyError(c, err, "Failed to create the property")
		return
	}
	c.JSON(http.StatusCreated, gin.H{"property": created})
}

// GetArtifactProperties lists all properties for an artifact
// @Summary List artifact properties
// @Tags Properties
// @Produce json
// @Param artifact_id path string true "Artifact ID"
// @Param limit query int false "Limit"
// @Param offset query int false "Offset"
// @Param mask_sensitive query bool false "Mask sensitive values (always masked for those who cannot edit the artifact's properties)"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /properties/artifacts/{artifact_id} [get]
func (h *PropertyHandler) GetArtifactProperties(c *gin.Context) {
	artifactID, ok := propertyArtifact(c)
	if !ok {
		return
	}
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	reveal, err := maySeeSecrets(c, artifactID)
	if err != nil {
		respondInternal(c, err, "Failed to check repository access")
		return
	}
	properties, total, err := h.propertyService.GetPropertiesByArtifact(c.Request.Context(), tenantID, artifactID, limit, offset, !reveal)
	if err != nil {
		propertyError(c, err, "Failed to get properties")
		return
	}
	h.auditReveal(c, tenantID, artifactID, properties...)
	c.JSON(http.StatusOK, gin.H{"properties": properties, "total": total, "count": len(properties)})
}

// GetProperty retrieves a single property by ID
// @Summary Get property
// @Tags Properties
// @Produce json
// @Param id path string true "Property ID"
// @Param mask_sensitive query bool false "Mask sensitive values (always masked for those who cannot edit the artifact's properties)"
// @Success 200 {object} models.PropertyResponse
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /properties/{id} [get]
func (h *PropertyHandler) GetProperty(c *gin.Context) {
	propertyID, ok := compliancePathID(c, "id", "Invalid property ID")
	if !ok {
		return
	}
	tenantID, ok := complianceTenant(c)
	if !ok || !h.requireProperty(c, tenantID, propertyID, repoaccess.Read) {
		return
	}
	property, err := h.propertyService.GetProperty(c.Request.Context(), tenantID, propertyID, false)
	if err != nil {
		propertyError(c, err, "Failed to get the property")
		return
	}
	if artifactID, perr := uuid.Parse(property.ArtifactID); perr == nil && property.IsSensitive {
		reveal, err := maySeeSecrets(c, artifactID)
		if err != nil {
			respondInternal(c, err, "Failed to check repository access")
			return
		}
		if reveal {
			if property, err = h.propertyService.GetProperty(c.Request.Context(), tenantID, propertyID, true); err != nil {
				propertyError(c, err, "Failed to get the property")
				return
			}
			h.auditReveal(c, tenantID, artifactID, property)
		}
	}
	c.JSON(http.StatusOK, property)
}

// UpdateProperty updates an existing property
// @Summary Update property
// @Tags Properties
// @Accept json
// @Produce json
// @Param id path string true "Property ID"
// @Param updates body models.UpdatePropertyRequest true "Property updates"
// @Success 200 {object} models.PropertyResponse
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 409 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /properties/{id} [put]
func (h *PropertyHandler) UpdateProperty(c *gin.Context) {
	propertyID, ok := compliancePathID(c, "id", "Invalid property ID")
	if !ok {
		return
	}
	tenantID, userID, ok := propertyCaller(c)
	if !ok {
		return
	}
	var updates models.UpdatePropertyRequest
	if err := c.ShouldBindJSON(&updates); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	if !h.requireProperty(c, tenantID, propertyID, repoaccess.Write) {
		return
	}
	updated, err := h.propertyService.UpdateProperty(c.Request.Context(), tenantID, propertyID, &updates, userID)
	if err != nil {
		propertyError(c, err, "Failed to update the property")
		return
	}
	c.JSON(http.StatusOK, updated)
}

// DeleteProperty deletes a property
// @Summary Delete property
// @Tags Properties
// @Param id path string true "Property ID"
// @Success 204
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /properties/{id} [delete]
func (h *PropertyHandler) DeleteProperty(c *gin.Context) {
	propertyID, ok := compliancePathID(c, "id", "Invalid property ID")
	if !ok {
		return
	}
	tenantID, userID, ok := propertyCaller(c)
	if !ok || !h.requireProperty(c, tenantID, propertyID, repoaccess.Write) {
		return
	}
	if err := h.propertyService.DeleteProperty(c.Request.Context(), tenantID, propertyID, userID); err != nil {
		propertyError(c, err, "Failed to delete the property")
		return
	}
	c.Status(http.StatusNoContent)
}

// SearchProperties searches properties with advanced filters
// @Summary Search properties
// @Tags Properties
// @Accept json
// @Produce json
// @Param search body models.SearchPropertiesRequest true "Search criteria"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /properties/search [post]
func (h *PropertyHandler) SearchProperties(c *gin.Context) {
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	var req models.SearchPropertiesRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	hidden, ok := hiddenRepositories(c)
	if !ok {
		return
	}
	properties, total, err := h.propertyService.SearchProperties(c.Request.Context(), tenantID, &req, hidden)
	if err != nil {
		propertyError(c, err, "Failed to search properties")
		return
	}
	c.JSON(http.StatusOK, gin.H{"properties": properties, "total": total, "count": len(properties)})
}

// GetStatistics retrieves property statistics
// @Summary Get property statistics
// @Tags Properties
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /properties/statistics [get]
func (h *PropertyHandler) GetStatistics(c *gin.Context) {
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	hidden, ok := hiddenRepositories(c)
	if !ok {
		return
	}
	stats, err := h.propertyService.GetStatistics(c.Request.Context(), tenantID, hidden)
	if err != nil {
		respondInternal(c, err, "Failed to get statistics")
		return
	}

	c.JSON(http.StatusOK, stats)
}
