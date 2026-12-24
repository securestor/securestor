package middleware

import (
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

// TenantDBScope scopes the database work of an authenticated request to the
// caller's tenant, so row-level security filters rows even where a query
// omits its tenant condition. Run it after authentication. TenantGuard does
// the same for /api/v1 with the route's policy in mind.
func TenantDBScope() gin.HandlerFunc {
	return func(c *gin.Context) {
		if v, ok := c.Get("tenant_id"); ok {
			if id, ok := v.(uuid.UUID); ok {
				scopeRequestTo(c, id)
			}
		}
		c.Next()
	}
}

func scopeRequestTo(c *gin.Context, tenantID uuid.UUID) {
	c.Request = c.Request.WithContext(database.WithTenantScope(c.Request.Context(), tenantID))
}

func scopeRequestToPlatform(c *gin.Context) {
	c.Request = c.Request.WithContext(database.WithSystemScope(c.Request.Context()))
}
