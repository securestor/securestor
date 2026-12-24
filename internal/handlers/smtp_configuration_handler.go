package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/service"
)

// SMTPConfigurationHandler handles SMTP configuration endpoints
type SMTPConfigurationHandler struct {
	smtpService *service.SMTPConfigurationService
}

// NewSMTPConfigurationHandler creates a new SMTP configuration handler
func NewSMTPConfigurationHandler(smtpService *service.SMTPConfigurationService) *SMTPConfigurationHandler {
	return &SMTPConfigurationHandler{
		smtpService: smtpService,
	}
}

// RegisterRoutes registers SMTP configuration routes
func (h *SMTPConfigurationHandler) RegisterRoutes(rg *gin.RouterGroup) {
	smtp := rg.Group("/smtp")
	{
		// Provider presets
		smtp.GET("/providers", h.GetProviderPresets)

		// Configuration management (tenant-scoped)
		smtp.GET("/configuration", h.GetConfiguration)
		smtp.POST("/configuration", h.CreateConfiguration)
		smtp.PUT("/configuration", h.UpdateConfiguration)
		smtp.DELETE("/configuration", h.DeleteConfiguration)

		// Testing
		smtp.POST("/test-connection", h.TestConnection)
		smtp.POST("/test-email", h.SendTestEmail)

		// Statistics
		smtp.GET("/statistics", h.GetStatistics)
	}
}

// ===============================================================
// PROVIDER PRESETS
// ===============================================================

// GetProviderPresets returns list of common email provider presets
// GET /api/v1/smtp/providers
func (h *SMTPConfigurationHandler) GetProviderPresets(c *gin.Context) {
	presets := service.GetProviderPresets()
	c.JSON(http.StatusOK, gin.H{
		"providers": presets,
		"count":     len(presets),
	})
}

// ===============================================================
// CONFIGURATION MANAGEMENT
// ===============================================================

// GetConfiguration retrieves SMTP configuration for the authenticated tenant
// GET /api/v1/smtp/configuration
func (h *SMTPConfigurationHandler) GetConfiguration(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "tenant context required"})
		return
	}

	config, err := h.smtpService.GetConfiguration(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "failed to fetch SMTP configuration")
		return
	}

	if config == nil {
		// The normal state of an organization that uses the server's settings
		c.JSON(http.StatusOK, gin.H{
			"configured":   false,
			"using_global": true,
		})
		return
	}

	// Don't send password in response
	config.SMTPPassword = ""

	c.JSON(http.StatusOK, config)
}

// CreateConfiguration creates or updates SMTP configuration
// POST /api/v1/smtp/configuration
func (h *SMTPConfigurationHandler) CreateConfiguration(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "tenant context required"})
		return
	}

	userID, _ := h.getUserID(c)

	var req service.SMTPConfiguration
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request", "details": err.Error()})
		return
	}

	// Validate required fields
	if req.SMTPHost == "" || req.SMTPPort == 0 || req.FromEmail == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "smtp_host, smtp_port, and from_email are required"})
		return
	}

	// Set tenant context
	req.TenantID = tenantID
	req.CreatedBy = userID
	req.UpdatedBy = userID

	// Create configuration
	err = h.smtpService.CreateConfiguration(c.Request.Context(), &req)
	if err != nil {
		respondInternal(c, err, "failed to create SMTP configuration")
		return
	}

	// Don't return password
	req.SMTPPassword = ""

	c.JSON(http.StatusCreated, gin.H{
		"message": "SMTP configuration created successfully",
		"config":  req,
	})
}

// UpdateConfiguration updates existing SMTP configuration
// PUT /api/v1/smtp/configuration
func (h *SMTPConfigurationHandler) UpdateConfiguration(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "tenant context required"})
		return
	}

	userID, _ := h.getUserID(c)

	var req service.SMTPConfiguration
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request", "details": err.Error()})
		return
	}

	// Set tenant context
	req.TenantID = tenantID
	req.UpdatedBy = userID

	// Update configuration (CreateConfiguration handles upsert)
	err = h.smtpService.CreateConfiguration(c.Request.Context(), &req)
	if err != nil {
		respondInternal(c, err, "failed to update SMTP configuration")
		return
	}

	// Don't return password
	req.SMTPPassword = ""

	c.JSON(http.StatusOK, gin.H{
		"message": "SMTP configuration updated successfully",
		"config":  req,
	})
}

// DeleteConfiguration deletes SMTP configuration for tenant
// DELETE /api/v1/smtp/configuration
func (h *SMTPConfigurationHandler) DeleteConfiguration(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "tenant context required"})
		return
	}

	err = h.smtpService.DeleteConfiguration(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "failed to delete SMTP configuration")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "SMTP configuration deleted successfully. Fallback to global SMTP.",
	})
}

// ===============================================================
// TESTING
// ===============================================================

// TestConnection tests SMTP connection without sending email
// POST /api/v1/smtp/test-connection
func (h *SMTPConfigurationHandler) TestConnection(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "tenant context required"})
		return
	}

	userID, _ := h.getUserID(c)

	var req service.SMTPConfiguration
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request", "details": err.Error()})
		return
	}

	// Set tenant context
	req.TenantID = tenantID

	// Test connection
	result, err := h.smtpService.TestConnection(c.Request.Context(), &req, userID)
	if err != nil {
		respondInternal(c, err, "test failed")
		return
	}

	statusCode := http.StatusOK
	if !result.Success {
		statusCode = http.StatusBadRequest
	}

	c.JSON(statusCode, gin.H{
		"test_type": "connection",
		"result":    result,
	})
}

// SendTestEmail sends a test email using SMTP configuration
// POST /api/v1/smtp/test-email
func (h *SMTPConfigurationHandler) SendTestEmail(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "tenant context required"})
		return
	}

	userID, _ := h.getUserID(c)

	var req struct {
		service.SMTPConfiguration
		TestEmail string `json:"test_email" binding:"required,email"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request", "details": err.Error()})
		return
	}

	// Set tenant context
	req.SMTPConfiguration.TenantID = tenantID

	// Send test email
	result, err := h.smtpService.SendTestEmail(c.Request.Context(), &req.SMTPConfiguration, req.TestEmail, userID)
	if err != nil {
		respondInternal(c, err, "test failed")
		return
	}

	statusCode := http.StatusOK
	if !result.Success {
		statusCode = http.StatusBadRequest
	}

	c.JSON(statusCode, gin.H{
		"test_type":  "send_test_email",
		"test_email": req.TestEmail,
		"result":     result,
	})
}

// ===============================================================
// STATISTICS
// ===============================================================

// GetStatistics retrieves SMTP usage statistics for tenant
// GET /api/v1/smtp/statistics
func (h *SMTPConfigurationHandler) GetStatistics(c *gin.Context) {
	tenantID, err := h.getTenantID(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "tenant context required"})
		return
	}

	stats, err := h.smtpService.GetStatistics(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "failed to fetch statistics")
		return
	}

	c.JSON(http.StatusOK, stats)
}

// ===============================================================
// HELPER METHODS
// ===============================================================

// getTenantID extracts tenant ID from Gin context
func (h *SMTPConfigurationHandler) getTenantID(c *gin.Context) (uuid.UUID, error) {
	tenantIDVal, exists := c.Get("tenant_id")
	if !exists {
		return uuid.Nil, http.ErrNoCookie
	}

	tenantID, ok := tenantIDVal.(uuid.UUID)
	if !ok {
		return uuid.Nil, http.ErrNoCookie
	}

	return tenantID, nil
}

// getUserID extracts user ID from Gin context
func (h *SMTPConfigurationHandler) getUserID(c *gin.Context) (*uuid.UUID, error) {
	userIDVal, exists := c.Get("user_id")
	if !exists {
		return nil, http.ErrNoCookie
	}

	userID, ok := userIDVal.(uuid.UUID)
	if !ok {
		return nil, http.ErrNoCookie
	}

	return &userID, nil
}
