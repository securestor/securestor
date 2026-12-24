package handlers

import (
	"encoding/csv"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/license"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/repository"
)

// LicenseHandler handles license management API requests
type LicenseHandler struct {
	repo           *repository.LicenseRepository
	licenseManager *license.Manager
}

// NewLicenseHandler creates a new license handler
func NewLicenseHandler(repo *repository.LicenseRepository, licenseManager *license.Manager) *LicenseHandler {
	return &LicenseHandler{
		repo:           repo,
		licenseManager: licenseManager,
	}
}

// RegisterRoutes registers license routes
func (h *LicenseHandler) RegisterRoutes(router *gin.RouterGroup) {
	// License management
	router.GET("/license", h.GetCurrentLicense)
	router.POST("/license/preview", h.PreviewLicense)
	router.POST("/license/activate", h.ActivateLicense)
	router.DELETE("/license", h.RemoveLicense)
	router.GET("/license/history", h.GetHistory)
	router.GET("/license/capabilities", h.GetCapabilities)
	router.GET("/license/entitlements", h.GetEntitlements)
	router.GET("/license/usage", h.GetUsageMetrics)
	router.GET("/license/usage/history", h.GetUsageHistory)
	router.GET("/license/usage/report", h.GetUsageReport)
	router.GET("/license/health", h.GetHealthStatus)

	// Offline support
	router.POST("/license/export", h.ExportLicenseForOffline)

	// Feature catalog
	router.GET("/license/features", h.GetFeatureCatalog)
	router.GET("/license/features/:code", h.GetFeature)
	router.POST("/license/features/:code/check", h.CheckFeature)

	// Notifications
	router.GET("/license/notifications", h.GetNotifications)
	router.PUT("/license/notifications/:id/dismiss", h.DismissNotification)

	// Audit logs
	router.GET("/license/audit", h.GetAuditLogs)
}

// GetCurrentLicense returns the active license information
func (h *LicenseHandler) GetCurrentLicense(c *gin.Context) {
	currentLicense := h.licenseManager.GetCurrentLicense()

	if currentLicense == nil {
		c.JSON(http.StatusNotFound, gin.H{
			"error": "No active license found",
		})
		return
	}

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, h.describe(c, currentLicense))
}

// describe is the license as platform administrators see it. It never
// carries the key or its signature.
func (h *LicenseHandler) describe(c *gin.Context, l *license.License) gin.H {
	capabilities := h.licenseManager.GetCapabilities()
	out := licenseFields(l)
	out["community"] = l.IsCommunity()
	out["activated_at"] = l.ActivatedAt
	out["activated_by"] = h.repo.Username(c.Request.Context(), l.ActivatedBy)
	out["status"] = l.Status
	out["verified"] = l.Status != license.StatusRevoked
	out["in_grace_period"] = capabilities.IsInGracePeriod
	out["read_only"] = capabilities.IsExpired && !capabilities.IsInGracePeriod
	out["days_until_expiry"] = capabilities.DaysUntilExpiry
	out["can_verify"] = h.licenseManager.CanVerify()
	return out
}

// licenseFields is what a signed license says.
func licenseFields(l *license.License) gin.H {
	return gin.H{
		"license_id":        l.LicenseID,
		"customer_name":     l.CustomerName,
		"customer_email":    l.CustomerEmail,
		"deployment_scope":  l.DeploymentScope,
		"feature_tier":      l.FeatureTier,
		"plan":              license.PlanName(l.FeatureTier),
		"enabled_features":  append([]string{}, l.EnabledFeatures...),
		"disabled_features": append([]string{}, l.DisabledFeatures...),
		"max_tenants":       l.MaxTenants,
		"max_nodes":         l.MaxNodes,
		"max_storage_gb":    l.MaxStorageGB,
		"max_artifacts":     l.MaxArtifacts,
		"max_users":         l.MaxUsers,
		"max_repositories":  l.MaxRepositories,
		"issued_at":         l.IssuedAt,
		"expires_at":        l.ExpiresAt,
		"grace_period_days": l.GracePeriodDays,
		"grace_ends_at":     l.ExpiresAt.AddDate(0, 0, l.GracePeriodDays),
		"issuer":            l.Issuer,
		"license_type":      l.LicenseType,
	}
}

func licenseActor(c *gin.Context) license.Actor {
	a := license.Actor{IP: c.ClientIP(), UserAgent: c.Request.UserAgent()}
	if v, _ := c.Get("user_id"); v != nil {
		if id, err := uuid.Parse(fmt.Sprint(v)); err == nil {
			a.UserID = &id
		}
	}
	if v, _ := c.Get("tenant_id"); v != nil {
		if id, ok := v.(uuid.UUID); ok {
			a.TenantID = &id
		}
	}
	return a
}

func bindLicenseKey(c *gin.Context) (string, bool) {
	var req struct {
		LicenseKey string `json:"license_key" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Enter a license key"})
		return "", false
	}
	return req.LicenseKey, true
}

// licenseError answers a refused license with its reason and anything else
// with a plain 500.
func licenseError(c *gin.Context, err error, message string) {
	switch {
	case errors.Is(err, license.ErrInvalidLicense), errors.Is(err, license.ErrRemovalReason):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, license.ErrNoLicenseToRemove):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		respondInternal(c, err, message)
	}
}

// PreviewLicense says what a key contains and what would change, without
// activating it.
func (h *LicenseHandler) PreviewLicense(c *gin.Context) {
	key, ok := bindLicenseKey(c)
	if !ok {
		return
	}
	p, err := h.licenseManager.Preview(c.Request.Context(), key)
	if err != nil {
		licenseError(c, err, "Failed to check the license")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"license": licenseFields(p.License), "current_tier": p.CurrentTier, "current_plan": license.PlanName(p.CurrentTier),
		"already_active": p.AlreadyActive, "features_gained": p.FeaturesGained, "features_lost": p.FeaturesLost,
		"limits": p.Limits, "warnings": p.Warnings,
	})
}

// ActivateLicense puts a license key into use.
func (h *LicenseHandler) ActivateLicense(c *gin.Context) {
	key, ok := bindLicenseKey(c)
	if !ok {
		return
	}
	activated, err := h.licenseManager.ActivateLicense(c.Request.Context(), key, licenseActor(c))
	if err != nil {
		slog.WarnContext(c.Request.Context(), "license activation refused", "component", "license", "error", err)
		licenseError(c, err, "Failed to activate the license")
		return
	}
	slog.InfoContext(c.Request.Context(), "license activated", "component", "license", "tier", activated.FeatureTier)
	c.JSON(http.StatusOK, gin.H{
		"message":       "License activated successfully",
		"license_id":    activated.LicenseID,
		"feature_tier":  activated.FeatureTier,
		"plan":          license.PlanName(activated.FeatureTier),
		"expires_at":    activated.ExpiresAt,
		"customer_name": activated.CustomerName,
	})
}

// RemoveLicense goes back to the community edition.
func (h *LicenseHandler) RemoveLicense(c *gin.Context) {
	var req struct {
		Reason string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&req) // no body is a missing reason
	if err := h.licenseManager.RemoveLicense(c.Request.Context(), req.Reason, licenseActor(c)); err != nil {
		licenseError(c, err, "Failed to remove the license")
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "License removed. This installation runs the community edition."})
}

// GetHistory lists the licenses used on this installation.
func (h *LicenseHandler) GetHistory(c *gin.Context) {
	records, err := h.repo.History(c.Request.Context())
	if err != nil {
		respondInternal(c, err, "Failed to retrieve the license history")
		return
	}
	c.JSON(http.StatusOK, gin.H{"licenses": records})
}

// GetCapabilities returns current license capabilities. Every signed-in user
// gets the tier, status and features (the UI needs them); only platform admins
// get the installation-wide limits and usage, which in a multi-tenant
// installation would otherwise reveal other tenants' activity.
func (h *LicenseHandler) GetCapabilities(c *gin.Context) {
	capabilities := h.licenseManager.GetCapabilities()
	if !middleware.IsSuperAdminRequest(c) {
		capabilities = redactCapabilities(capabilities)
	}
	c.JSON(http.StatusOK, capabilities)
}

// GetEntitlements returns the plan, its state and which paid features can be
// used. The UI drives every license-dependent screen from this.
func (h *LicenseHandler) GetEntitlements(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, h.licenseManager.Entitlements())
}

func redactCapabilities(in *license.LicenseCapabilities) *license.LicenseCapabilities {
	out := *in
	out.Limits = license.LicenseLimits{}
	out.Usage = license.UsageSummary{}
	out.Warnings = nil
	for _, warning := range in.Warnings {
		if !strings.Contains(strings.ToLower(warning), "limit") {
			out.Warnings = append(out.Warnings, warning)
		}
	}
	return &out
}

// GetUsageMetrics returns the last usage count against the license's limits.
func (h *LicenseHandler) GetUsageMetrics(c *gin.Context) {
	metrics, items, err := h.licenseManager.Usage()
	if err != nil {
		respondInternal(c, err, "Failed to retrieve usage metrics")
		return
	}
	c.JSON(http.StatusOK, struct {
		*license.UsageMetrics
		Items []license.UsageItem `json:"items"`
	}{metrics, items})
}

func usageDays(c *gin.Context) int {
	days, err := strconv.Atoi(c.DefaultQuery("days", "90"))
	if err != nil || days < 1 || days > 760 {
		return 90
	}
	return days
}

// GetUsageHistory returns the highest usage of each day, oldest first.
func (h *LicenseHandler) GetUsageHistory(c *gin.Context) {
	days := usageDays(c)
	history, err := h.licenseManager.UsageHistory(c.Request.Context(), days)
	if err != nil {
		respondInternal(c, err, "Failed to retrieve the usage history")
		return
	}
	c.JSON(http.StatusOK, gin.H{"days": days, "history": history})
}

// GetUsageReport downloads usage for renewals and true-ups: the daily figures
// as CSV, or the license, limits and daily figures as JSON. It has counts
// only: no names of tenants, users or artifacts.
func (h *LicenseHandler) GetUsageReport(c *gin.Context) {
	history, err := h.licenseManager.UsageHistory(c.Request.Context(), usageDays(c))
	if err != nil {
		respondInternal(c, err, "Failed to build the usage report")
		return
	}
	name := "securestor-usage-" + time.Now().UTC().Format("2006-01-02")
	c.Header("Cache-Control", "no-store")
	if c.Query("format") == "json" {
		current := h.licenseManager.GetCurrentLicense()
		metrics, items, err := h.licenseManager.Usage()
		if err != nil {
			respondInternal(c, err, "Failed to build the usage report")
			return
		}
		c.Header("Content-Disposition", `attachment; filename="`+name+`.json"`)
		c.JSON(http.StatusOK, gin.H{
			"generated_at": time.Now().UTC(), "license_id": current.LicenseID, "customer_name": current.CustomerName,
			"plan": license.PlanName(current.FeatureTier), "expires_at": current.ExpiresAt,
			"counted_at": metrics.LastCalculatedAt, "usage": items, "daily": history,
		})
		return
	}
	c.Header("Content-Disposition", `attachment; filename="`+name+`.csv"`)
	c.Header("Content-Type", "text/csv; charset=utf-8")
	w := csv.NewWriter(c.Writer)
	_ = w.Write([]string{"day", "license_id", "tenants", "users", "repositories", "artifacts", "storage_bytes", "nodes"})
	for _, d := range history {
		id := ""
		if d.LicenseID != nil {
			id = d.LicenseID.String()
		}
		row := []string{d.Day, id}
		for _, n := range []int64{d.Tenants, d.Users, d.Repositories, d.Artifacts, d.StorageBytes, d.Nodes} {
			row = append(row, strconv.FormatInt(n, 10))
		}
		_ = w.Write(row)
	}
	w.Flush()
}

// GetFeatureCatalog returns all available features
func (h *LicenseHandler) GetFeatureCatalog(c *gin.Context) {
	category := c.Query("category")
	tier := c.Query("tier")

	all, err := h.repo.ListFeatures(c.Request.Context(), category)
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "Failed to query features", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to retrieve features",
		})
		return
	}

	features := []license.LicenseFeature{}
	for _, feature := range all {
		// Filter by tier if specified
		if tier != "" {
			included := false
			switch tier {
			case "community":
				included = feature.AvailableInCommunity
			case "professional":
				included = feature.AvailableInProfessional
			case "enterprise":
				included = feature.AvailableInEnterprise
			case "ultimate":
				included = feature.AvailableInUltimate
			}
			if !included {
				continue
			}
		}

		features = append(features, feature)
	}

	c.JSON(http.StatusOK, gin.H{
		"count":    len(features),
		"features": features,
	})
}

// GetFeature returns a specific feature
func (h *LicenseHandler) GetFeature(c *gin.Context) {
	featureCode := c.Param("code")

	feature, err := h.repo.GetFeature(c.Request.Context(), featureCode)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{
				"error": "Feature not found",
			})
			return
		}
		slog.Error("Failed to get feature", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to retrieve feature",
		})
		return
	}

	c.JSON(http.StatusOK, feature)
}

// CheckFeature checks if a feature is available
func (h *LicenseHandler) CheckFeature(c *gin.Context) {
	featureCode := c.Param("code")

	result := h.licenseManager.CheckFeature(featureCode)

	c.JSON(http.StatusOK, result)
}

// GetNotifications returns license notifications
func (h *LicenseHandler) GetNotifications(c *gin.Context) {
	currentLicense := h.licenseManager.GetCurrentLicense()
	if currentLicense == nil {
		c.JSON(http.StatusOK, gin.H{
			"count":         0,
			"notifications": []interface{}{},
		})
		return
	}

	status := c.Query("status") // pending, sent, dismissed
	limit := 50
	if limitStr := c.Query("limit"); limitStr != "" {
		fmt.Sscanf(limitStr, "%d", &limit)
		if limit > 100 {
			limit = 100
		}
	}

	notifications, err := h.repo.ListNotifications(c.Request.Context(), currentLicense.LicenseID, status, limit)
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "Failed to query notifications", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to retrieve notifications",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"count":         len(notifications),
		"notifications": notifications,
	})
}

// DismissNotification dismisses a notification
func (h *LicenseHandler) DismissNotification(c *gin.Context) {
	notificationID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid notification ID",
		})
		return
	}

	currentLicense := h.licenseManager.GetCurrentLicense()
	if currentLicense == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Notification not found"})
		return
	}

	err = h.repo.DismissNotification(c.Request.Context(), currentLicense.LicenseID, notificationID, licenseActor(c).UserID)
	if errors.Is(err, repository.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Notification not found"})
		return
	}
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "Failed to dismiss notification", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to dismiss notification",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Notification dismissed",
	})
}

// GetAuditLogs returns license audit logs
func (h *LicenseHandler) GetAuditLogs(c *gin.Context) {
	limit, err := strconv.Atoi(c.DefaultQuery("limit", "100"))
	if err != nil || limit < 1 || limit > 500 {
		limit = 100
	}
	logs, err := h.repo.ListAuditEvents(c.Request.Context(), c.Query("event_type"), limit)
	if err != nil {
		respondInternal(c, err, "Failed to retrieve audit logs")
		return
	}
	c.JSON(http.StatusOK, gin.H{"count": len(logs), "logs": logs})
}

// GetHealthStatus returns the health status of the license manager
// GET /api/v1/license/health
func (h *LicenseHandler) GetHealthStatus(c *gin.Context) {
	health := h.licenseManager.HealthCheck()

	statusCode := http.StatusOK
	if !health["healthy"].(bool) {
		statusCode = http.StatusServiceUnavailable
	}

	c.JSON(statusCode, health)
}

// ExportLicenseForOffline downloads the current license as an offline license
// file. Placed at /etc/securestor/license.json it lets a server start with
// its license while the database is unavailable. It contains the key.
func (h *LicenseHandler) ExportLicenseForOffline(c *gin.Context) {
	data, err := h.licenseManager.OfflineFile()
	if err != nil {
		licenseError(c, err, "Failed to export the license")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Disposition", `attachment; filename="license.json"`)
	c.Data(http.StatusOK, "application/json", data)
}
