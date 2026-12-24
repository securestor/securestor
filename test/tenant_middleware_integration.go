package main

// Example: Integrating Multi-Tenant Middleware into SecureStor Server
//
// This example shows how to add subdomain-based multi-tenancy to your server.
// Place this code in your server initialization (e.g., cmd/api/main.go)

import (
	"database/sql"
	"log"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/tenant"
)

// setupTenantMiddleware initializes and returns the tenant middleware
func setupTenantMiddleware(db *sql.DB) *tenant.Middleware {
	// Get configuration from environment
	baseDomain := os.Getenv("TENANT_BASE_DOMAIN")
	if baseDomain == "" {
		baseDomain = "localhost" // Default for development
		log.Printf("[TENANT] Using default base domain: %s", baseDomain)
	}

	defaultSlug := os.Getenv("TENANT_DEFAULT_SLUG")
	if defaultSlug == "" {
		defaultSlug = "admin" // Default tenant slug
	}

	defaultIDStr := os.Getenv("TENANT_DEFAULT_ID")
	defaultID := uuid.Nil
	if defaultIDStr != "" {
		var err error
		defaultID, err = uuid.Parse(defaultIDStr)
		if err != nil {
			log.Printf("[TENANT] Warning: Invalid default tenant ID, using nil: %v", err)
		}
	}

	// If no default ID provided, use Admin Organization
	if defaultID == uuid.Nil {
		defaultID = uuid.MustParse("de0ccb3e-5698-4a9b-97f5-208c106f8fea")
	}

	cacheTTL := 5 * time.Minute
	if ttlStr := os.Getenv("TENANT_CACHE_TTL"); ttlStr != "" {
		if duration, err := time.ParseDuration(ttlStr); err == nil {
			cacheTTL = duration
		}
	}

	enableCache := true
	if os.Getenv("TENANT_CACHE_ENABLED") == "false" {
		enableCache = false
	}

	allowNoTenant := true
	if os.Getenv("TENANT_ALLOW_NO_TENANT") == "false" {
		allowNoTenant = false
	}

	// Create tenant resolver
	resolver, err := tenant.NewTenantResolver(tenant.TenantResolverConfig{
		DB:                db,
		DefaultTenantSlug: defaultSlug,
		DefaultTenantID:   defaultID,
		CacheTTL:          cacheTTL,
		EnableCache:       enableCache,
	})
	if err != nil {
		log.Fatalf("[TENANT] Failed to create tenant resolver: %v", err)
	}

	log.Printf("[TENANT] Tenant resolver initialized:")
	log.Printf("  - Base Domain: %s", baseDomain)
	log.Printf("  - Default Tenant: %s (ID: %s)", defaultSlug, defaultID)
	log.Printf("  - Cache: %v (TTL: %v)", enableCache, cacheTTL)
	log.Printf("  - Allow No Tenant: %v", allowNoTenant)

	// Create tenant middleware
	middleware := tenant.NewMiddleware(tenant.MiddlewareConfig{
		Resolver:      resolver,
		BaseDomain:    baseDomain,
		HeaderName:    "X-Tenant-Slug",
		AllowNoTenant: allowNoTenant,
	})

	return middleware
}

// Example server setup with tenant middleware
func setupServer(db *sql.DB) *gin.Engine {
	router := gin.Default()

	// Initialize tenant middleware
	tenantMW := setupTenantMiddleware(db)

	// Apply tenant middleware to all routes (or specific route groups)
	router.Use(tenantMW.GinMiddleware())

	// ==================== ROUTES ====================

	// All routes now have tenant context available
	router.GET("/api/cache/stats", handleCacheStats)
	router.POST("/api/proxy/:type/*path", handleProxyRequest)
	router.GET("/api/repos", handleListRepos)

	return router
}

// Example handler using tenant context
func handleCacheStats(c *gin.Context) {
	// Extract tenant from context
	tenantID := tenant.MustGetTenantID(c.Request.Context())

	// Query database with tenant scope
	var stats struct {
		TotalItems int   `json:"total_items"`
		TotalSize  int64 `json:"total_size"`
	}

	// All queries are now tenant-scoped!
	db.QueryRow(`
		SELECT COUNT(*), COALESCE(SUM(size_bytes), 0)
		FROM cached_artifacts
		WHERE tenant_id = $1
	`, tenantID).Scan(&stats.TotalItems, &stats.TotalSize)

	c.JSON(200, stats)
}

func handleProxyRequest(c *gin.Context) {
	tenantID := tenant.MustGetTenantID(c.Request.Context())

	// Use tenant ID in all operations
	log.Printf("[PROXY] Request from tenant: %s", tenantID)

	// ... proxy logic
}

func handleListRepos(c *gin.Context) {
	tenantID := tenant.MustGetTenantID(c.Request.Context())

	// Query only this tenant's repositories
	rows, _ := db.Query(`
		SELECT id, name, type
		FROM repositories
		WHERE tenant_id = $1
	`, tenantID)

	// ... return results
}

// ==================== INTEGRATION STEPS ====================
//
// 1. In your main.go or server.go:
//
//    func main() {
//        // ... initialize db ...
//
//        router := gin.Default()
//
//        // Add tenant middleware BEFORE routes
//        tenantMW := setupTenantMiddleware(db)
//        router.Use(tenantMW.GinMiddleware())
//
//        // Register routes
//        routes.RegisterRoutes(router, db)
//
//        router.Run(":8080")
//    }
//
// 2. Update all handlers to use tenant context:
//
//    Before:
//        tenantID := uuid.MustParse("de0ccb3e-5698-4a9b-97f5-208c106f8fea")
//
//    After:
//        tenantID := tenant.MustGetTenantID(ctx)
//
// 3. Test with subdomain or header:
//
//    curl -H "X-Tenant-Slug: admin" http://localhost:8080/api/cache/stats
//    curl http://alpha.localhost:8080/api/cache/stats
//
// ==================== CONFIGURATION ====================
//
// Environment variables (.env):
//
//    TENANT_BASE_DOMAIN=securestor.io
//    TENANT_DEFAULT_SLUG=admin
//    TENANT_DEFAULT_ID=de0ccb3e-5698-4a9b-97f5-208c106f8fea
//    TENANT_CACHE_ENABLED=true
//    TENANT_CACHE_TTL=5m
//    TENANT_ALLOW_NO_TENANT=true
//
// ==================== TESTING ====================
//
// Local development:
//    curl -H "X-Tenant-Slug: admin" http://localhost:8080/api/repos
//
// With subdomain (add to /etc/hosts: 127.0.0.1 alpha.localhost):
//    curl http://alpha.localhost:8080/api/repos
//
// Production:
//    curl https://alpha.securestor.io/api/repos
//
