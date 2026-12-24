package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// requestTenantID returns the authenticated tenant from the request context.
// A tenant_id query parameter is accepted only if it matches; it never selects another tenant.
func requestTenantID(c *gin.Context) (string, bool) {
	v, exists := c.Get("tenant_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return "", false
	}
	tid, ok := v.(uuid.UUID)
	if !ok || tid == uuid.Nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid tenant ID format"})
		return "", false
	}
	if q := c.Query("tenant_id"); q != "" && q != tid.String() {
		c.JSON(http.StatusForbidden, gin.H{"error": "tenant_id does not match the authenticated tenant"})
		return "", false
	}
	return tid.String(), true
}
