package middleware

import (
	"testing"

	"github.com/gin-gonic/gin"
)

// Gin panics at registration when static and parameter routes collide; mirror the real layout.
func TestAdminTenantRoutesDoNotConflict(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	h := func(c *gin.Context) {}
	p := r.Group("/api/v1/admin/tenants")
	p.GET("/stats", h)
	p.POST("/backfill-example", h)
	p.POST("/purge-due", h)
	p.GET("/rls", h)
	p.POST("/rls", h)
	p.GET("/:tenantId/lifecycle", h)
	p.POST("/:tenantId/suspend", h)
	p.POST("/:tenantId/reactivate", h)
	p.POST("/:tenantId/deletion", h)
	p.DELETE("/:tenantId/deletion", h)
	p.GET("/:tenantId/export", h)
	p.GET("/:tenantId/settings", h)
}
