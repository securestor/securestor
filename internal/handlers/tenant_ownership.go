package handlers

import (
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// callerMayAccessTenant reports whether the authenticated caller belongs to
// tenantID, or is a platform super admin (flag set by the tenant guard).
func callerMayAccessTenant(c *gin.Context, tenantID uuid.UUID) bool {
	if super, _ := c.Get("is_super_admin"); super == true {
		return true
	}
	caller, _ := c.Get("tenant_id")
	id, ok := caller.(uuid.UUID)
	return ok && id != uuid.Nil && id == tenantID
}
