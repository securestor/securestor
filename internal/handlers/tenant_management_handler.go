package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/bootstrap"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/service"
)

// TenantManagementHandler handles tenant management endpoints using Gin
type TenantManagementHandler struct {
	tenantService *service.TenantManagementService
	provisioner   TenantProvisioner
}

// TenantProvisioner seeds roles and creates the first admin of a new tenant.
type TenantProvisioner func(ctx context.Context, tenantID string, admin bootstrap.TenantAdminSpec) (string, error)

// WithProvisioner enables role seeding and admin creation on tenant creation.
func (h *TenantManagementHandler) WithProvisioner(p TenantProvisioner) *TenantManagementHandler {
	h.provisioner = p
	return h
}

// NewTenantManagementHandler creates a new Gin-based tenant management handler
func NewTenantManagementHandler(tenantService *service.TenantManagementService) *TenantManagementHandler {
	return &TenantManagementHandler{
		tenantService: tenantService,
	}
}

// RegisterRoutes registers all tenant management routes (protected, requires JWT)
// Note: Public routes (validate, resolve) should be registered separately without JWT middleware
func (h *TenantManagementHandler) RegisterRoutes(rg *gin.RouterGroup) {
	tenants := rg.Group("/tenants")
	{
		// General tenant routes (all require JWT)
		tenants.GET("", h.GetTenants)
		tenants.POST("", h.CreateTenant)

		// Parameterized routes
		tenants.GET("/:tenantId", h.GetTenant)
		tenants.PUT("/:tenantId", h.UpdateTenant)
		tenants.GET("/:tenantId/usage", h.GetTenantUsage)
	}

	// Admin routes
	admin := rg.Group("/admin/tenants")
	{
		admin.GET("/stats", h.GetTenantStats)
	}
}

// GetTenants handles GET /tenants - List tenants with filtering
func (h *TenantManagementHandler) GetTenants(c *gin.Context) {
	filter := &service.TenantFilter{
		Search:    c.Query("search"),
		Plan:      c.Query("plan"),
		SortBy:    c.Query("sort_by"),
		SortOrder: c.Query("sort_order"),
	}

	// Parse boolean parameters
	if activeStr := c.Query("is_active"); activeStr != "" {
		if active, err := strconv.ParseBool(activeStr); err == nil {
			filter.IsActive = &active
		}
	}

	// Parse pagination
	filter.Limit = 50 // Default
	if limitStr := c.Query("limit"); limitStr != "" {
		if limit, err := strconv.Atoi(limitStr); err == nil && limit > 0 {
			filter.Limit = limit
		}
	}

	filter.Offset = 0 // Default
	if offsetStr := c.Query("offset"); offsetStr != "" {
		if offset, err := strconv.Atoi(offsetStr); err == nil && offset >= 0 {
			filter.Offset = offset
		}
	}

	if !middleware.IsSuperAdminRequest(c) {
		own, ok := c.Get("tenant_id")
		ownID, isUUID := own.(uuid.UUID)
		if !ok || !isUUID {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
			return
		}
		tenant, err := h.tenantService.GetTenantByID(c.Request.Context(), ownID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get tenant"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"tenants": []*service.Tenant{tenant}, "total_count": 1, "limit": filter.Limit, "offset": 0})
		return
	}

	tenants, totalCount, err := h.tenantService.GetTenants(c.Request.Context(), filter)
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "list tenants failed", "error", err) // detail stays in the log, not the response
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get tenants"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"tenants":     tenants,
		"total_count": totalCount,
		"limit":       filter.Limit,
		"offset":      filter.Offset,
	})
}

// GetTenant handles GET /tenants/:tenantId - Get specific tenant
func (h *TenantManagementHandler) GetTenant(c *gin.Context) {
	tenantID, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid tenant ID"})
		return
	}

	tenant, err := h.tenantService.GetTenantByID(c.Request.Context(), tenantID)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
			return
		}
		respondInternal(c, err, "Failed to get tenant")
		return
	}

	c.JSON(http.StatusOK, tenant)
}

// GetTenantBySlug handles GET /tenants/resolve/:slug - Resolve tenant by slug
func (h *TenantManagementHandler) GetTenantBySlug(c *gin.Context) {
	slug := c.Param("slug")
	if slug == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Tenant slug is required"})
		return
	}

	tenant, err := h.tenantService.GetTenantBySlug(c.Request.Context(), slug)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
			return
		}
		slog.ErrorContext(c.Request.Context(), "resolve tenant failed", "tenant_slug", slug, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to resolve tenant"})
		return
	}
	if tenant == nil || !tenant.IsActive {
		c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
		return
	}

	// Public endpoint: only what the sign-in page needs, never contacts or settings
	c.JSON(http.StatusOK, gin.H{
		"id":        tenant.ID,
		"tenant_id": tenant.ID,
		"slug":      tenant.Slug,
		"name":      tenant.Name,
		"is_active": tenant.IsActive,
	})
}

// ValidateTenant handles GET /tenants/validate/:slug - PUBLIC endpoint for frontend tenant validation
func (h *TenantManagementHandler) ValidateTenant(c *gin.Context) {
	slug := c.Param("slug")
	if slug == "" {
		c.JSON(http.StatusOK, gin.H{
			"exists":  false,
			"message": "Tenant slug is required",
		})
		return
	}

	tenant, err := h.tenantService.GetTenantBySlug(c.Request.Context(), slug)

	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			c.JSON(http.StatusOK, gin.H{
				"exists":  false,
				"message": "Tenant not found",
			})
		} else {
			slog.WarnContext(c.Request.Context(), "validate tenant failed", "tenant_slug", slug, "error", err)
			c.JSON(http.StatusOK, gin.H{
				"exists":  false,
				"message": "Tenant could not be validated",
			})
		}
		return
	}

	if tenant != nil {
		if !tenant.IsActive {
			c.JSON(http.StatusOK, gin.H{
				"exists":  false,
				"message": "Tenant exists but is not active",
			})
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"exists":      true,
			"slug":        tenant.Slug,
			"tenant_id":   tenant.ID,
			"tenant_name": tenant.Name,
			"message":     "Tenant validated successfully",
		})
	} else {
		c.JSON(http.StatusOK, gin.H{
			"exists":  false,
			"message": "Tenant not found",
		})
	}
}

// CreateTenant handles POST /tenants - Create new tenant
func (h *TenantManagementHandler) CreateTenant(c *gin.Context) {
	var req struct {
		service.Tenant
		AdminEmail     string `json:"admin_email"`
		AdminUsername  string `json:"admin_username"`
		AdminFirstName string `json:"admin_first_name"`
		AdminLastName  string `json:"admin_last_name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	tenant := req.Tenant

	// Validate required fields
	if tenant.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Tenant name is required"})
		return
	}

	// Set defaults
	if tenant.Plan == "" {
		tenant.Plan = "basic"
	}
	if tenant.MaxUsers == 0 {
		tenant.MaxUsers = 100
	}
	if tenant.Settings == nil {
		tenant.Settings = make(map[string]interface{})
	}
	if tenant.Features == nil {
		tenant.Features = []string{}
	}
	tenant.IsActive = true

	createdTenant, err := h.tenantService.CreateTenant(c.Request.Context(), &tenant)
	if isUniqueViolation(err) {
		c.JSON(http.StatusConflict, gin.H{"error": "Another tenant already uses this name or slug"})
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to create tenant")
		return
	}

	// user_id comes from the request context; the client IP is not logged (PII).
	slog.InfoContext(c.Request.Context(), "tenant created",
		"tenant_id", createdTenant.ID,
		"tenant_name", createdTenant.Name,
		"plan", createdTenant.Plan,
	)

	resp := struct {
		*service.Tenant
		Admin gin.H `json:"admin,omitempty"`
	}{Tenant: createdTenant}
	if h.provisioner != nil {
		pw, err := h.provisioner(c.Request.Context(), createdTenant.ID.String(), bootstrap.TenantAdminSpec{
			Username: req.AdminUsername, Email: req.AdminEmail,
			FirstName: req.AdminFirstName, LastName: req.AdminLastName,
		})
		if err != nil {
			slog.ErrorContext(c.Request.Context(), "tenant provisioning failed", "tenant_id", createdTenant.ID, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{
				"error":     fmt.Sprintf("Tenant %s was created but provisioning its roles/admin failed; see the server log", createdTenant.ID),
				"tenant_id": createdTenant.ID,
			})
			return
		}
		if pw != "" {
			resp.Admin = gin.H{"username": firstNonEmpty(req.AdminUsername, req.AdminEmail), "temporary_password": pw, "must_change_password": true}
		}
	}

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusCreated, resp)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// UpdateTenant handles PUT /tenants/:tenantId - Update tenant
func (h *TenantManagementHandler) UpdateTenant(c *gin.Context) {
	tenantID, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid tenant ID"})
		return
	}

	var updates map[string]interface{}
	if err := c.ShouldBindJSON(&updates); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	// The UI edits the subdomain, which is stored as the slug
	if sub, ok := updates["subdomain"]; ok {
		delete(updates, "subdomain")
		if s, _ := sub.(string); s != "" {
			updates["slug"] = s
		}
	}

	// Remove read-only fields
	delete(updates, "id")
	delete(updates, "created_at")
	delete(updates, "updated_at")
	delete(updates, "current_users")
	delete(updates, "usage_percent")

	// Suspending has rules of its own (a reason, sessions, not your own
	// tenant): only the lifecycle endpoints change it.
	if active, present := updates["is_active"].(bool); present {
		current, err := h.tenantService.GetTenantByID(c.Request.Context(), tenantID)
		if err == nil && current.IsActive != active && middleware.IsSuperAdminRequest(c) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Use suspend or reactivate to change whether a tenant is active"})
			return
		}
	}
	delete(updates, "is_active")
	delete(updates, "status")

	// Plan, quotas and feature entitlements are platform-controlled
	if !middleware.IsSuperAdminRequest(c) {
		for _, f := range []string{"plan", "max_users", "max_repositories", "features", "slug"} {
			delete(updates, f)
		}
	}

	updatedTenant, err := h.tenantService.UpdateTenant(c.Request.Context(), tenantID, updates)
	if err != nil {
		if errors.Is(err, service.ErrInvalidTenantField) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if isUniqueViolation(err) {
			c.JSON(http.StatusConflict, gin.H{"error": "Another tenant already uses this name or slug"})
			return
		}
		if strings.Contains(err.Error(), "not found") {
			c.JSON(http.StatusNotFound, gin.H{"error": "Tenant not found"})
			return
		}
		respondInternal(c, err, "Failed to update tenant")
		return
	}

	c.JSON(http.StatusOK, updatedTenant)
}

// GetTenantUsage handles GET /tenants/:tenantId/usage - Get tenant usage statistics
func (h *TenantManagementHandler) GetTenantUsage(c *gin.Context) {
	tenantID, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid tenant ID"})
		return
	}

	usage, err := h.tenantService.GetTenantUsage(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "Failed to get tenant usage")
		return
	}

	c.JSON(http.StatusOK, usage)
}

// GetTenantStats handles GET /admin/tenants/stats - Get overall tenant statistics
func (h *TenantManagementHandler) GetTenantStats(c *gin.Context) {
	stats, err := h.tenantService.GetTenantStats(c.Request.Context())
	if err != nil {
		respondInternal(c, err, "Failed to get tenant stats")
		return
	}

	c.JSON(http.StatusOK, stats)
}

// isUniqueViolation reports that a name or slug is already in use.
func isUniqueViolation(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505"
}
