package middleware

import (
	"database/sql"
	"log/slog"
	"net"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/tenant"
)

// GinTenantMiddleware is a Gin middleware adapter for tenant resolution
type GinTenantMiddleware struct {
	tenantMiddleware *tenant.Middleware
	db               *sql.DB
	baseDomains      []string // domains whose direct subdomains name a tenant
}

// NewGinTenantMiddleware creates a new Gin tenant middleware
func NewGinTenantMiddleware(tenantMiddleware *tenant.Middleware, db *sql.DB, baseDomains []string) *GinTenantMiddleware {
	return &GinTenantMiddleware{
		tenantMiddleware: tenantMiddleware,
		db:               db,
		baseDomains:      append([]string{"localhost"}, baseDomains...),
	}
}

// Handler is Gin middleware that resolves and injects tenant context
func (m *GinTenantMiddleware) Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		// SECURITY: Extract requested tenant from subdomain/header
		requestedSlug := c.GetHeader("X-Tenant-Slug")
		if requestedSlug == "" {
			host := c.Request.Host
			requestedSlug = extractTenantSlug(host, m.baseDomains)
		}

		// Store requested tenant for later validation
		if requestedSlug != "" {
			c.Set("requested_tenant_slug", requestedSlug)
		}

		c.Next()
	}
}

// ValidateTenantAccess is a middleware that validates tenant access AFTER JWT auth
// This MUST be called after JWT middleware in the handler chain
func (m *GinTenantMiddleware) ValidateTenantAccess() gin.HandlerFunc {
	return func(c *gin.Context) {
		requestedSlug, _ := c.Get("requested_tenant_slug")
		jwtTenantID, jwtExists := c.Get("tenant_id")

		// If no JWT or no requested tenant, allow (handled by auth middleware)
		if !jwtExists || requestedSlug == nil || requestedSlug == "" {
			c.Next()
			return
		}

		// Get JWT tenant slug from database
		jwtTenantSlug := m.resolveTenantSlugFromID(jwtTenantID.(uuid.UUID))
		c.Set("tenant_slug", jwtTenantSlug)

		// SECURITY: Verify JWT tenant matches requested tenant
		if jwtTenantSlug != requestedSlug.(string) {
			// Cross-tenant access attempt - SECURITY VIOLATION
			slog.WarnContext(c.Request.Context(), "blocked cross-tenant access",
				"jwt_tenant", jwtTenantSlug, "jwt_tenant_id", jwtTenantID, "requested_tenant", requestedSlug)
			c.AbortWithStatusJSON(403, gin.H{
				"error":            "Access denied: JWT token is for different tenant",
				"jwt_tenant":       jwtTenantSlug,
				"requested_tenant": requestedSlug,
			})
			return
		}

		// Tenant validation passed
		c.Next()
	}
}

// extractTenantSlug returns the tenant a host name asks for: alpha.example.com is tenant
// alpha when example.com is a base domain. Every other host (an IP address, a server's own
// name, the base domain itself) names no tenant, and the signed-in account decides.
func extractTenantSlug(host string, baseDomains []string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, base := range baseDomains {
		base = strings.ToLower(strings.Trim(strings.TrimSpace(base), "."))
		if base == "" {
			continue
		}
		if label, ok := strings.CutSuffix(host, "."+base); ok && label != "" && !strings.Contains(label, ".") {
			return label
		}
	}
	return ""
}

// resolveTenantIDFromSlug resolves tenant ID from slug by querying database
func (m *GinTenantMiddleware) resolveTenantIDFromSlug(slug string) uuid.UUID {
	if m.db == nil {
		slog.Warn("database not configured for tenant resolution", "tenant_slug", slug)
		return uuid.Nil
	}

	var tenantID uuid.UUID
	err := m.db.QueryRow(
		"SELECT tenant_id FROM tenants WHERE slug = $1 AND is_active = true",
		slug,
	).Scan(&tenantID)

	if err != nil {
		if err == sql.ErrNoRows {
			slog.Warn("tenant not found for slug", "tenant_slug", slug)
		} else {
			slog.Error("failed to query tenant by slug", "tenant_slug", slug, "error", err)
		}
		return uuid.Nil
	}

	slog.Debug("resolved tenant slug", "tenant_slug", slug, "tenant_id", tenantID)
	return tenantID
}

// resolveTenantSlugFromID resolves tenant slug from ID by querying database
func (m *GinTenantMiddleware) resolveTenantSlugFromID(tenantID uuid.UUID) string {
	if m.db == nil {
		slog.Warn("database not configured for tenant resolution", "tenant_id", tenantID)
		return ""
	}

	var slug string
	err := m.db.QueryRow(
		"SELECT slug FROM tenants WHERE tenant_id = $1 AND is_active = true",
		tenantID,
	).Scan(&slug)

	if err != nil {
		if err == sql.ErrNoRows {
			slog.Warn("tenant not found for ID", "tenant_id", tenantID)
		} else {
			slog.Error("failed to query tenant by ID", "tenant_id", tenantID, "error", err)
		}
		return ""
	}

	slog.Debug("resolved tenant ID", "tenant_id", tenantID, "tenant_slug", slug)
	return slug
}
