package middleware

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// TenantStatusLookup returns a tenant's lifecycle status.
type TenantStatusLookup func(ctx context.Context, tenantID uuid.UUID) (string, error)

// TenantStatusGuard blocks API access for tenants that are not active:
//   - suspended: everything is blocked
//   - pending_deletion: read-only, so the tenant can export its data
//
// Platform super admins are never blocked.
type TenantStatusGuard struct {
	lookup TenantStatusLookup
}

func NewTenantStatusGuard(lookup TenantStatusLookup) *TenantStatusGuard {
	return &TenantStatusGuard{lookup: lookup}
}

// blockedStatus decides the response for a status and method; an empty code means allowed.
func blockedStatus(status, method string) (code string, msg string) {
	switch status {
	case "suspended":
		return "tenant_suspended", "This tenant is suspended. Contact your platform administrator."
	case "pending_deletion":
		if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
			return "", ""
		}
		return "tenant_pending_deletion", "This tenant is scheduled for deletion and is read-only. Export your data or ask your platform administrator to cancel the deletion."
	}
	return "", ""
}

func (g *TenantStatusGuard) Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		v, _ := c.Get("tenant_id")
		tenantID, ok := v.(uuid.UUID)
		if !ok || g.lookup == nil || strings.HasPrefix(c.Request.URL.Path, "/api/v1/admin/tenants") {
			c.Next()
			return
		}
		status, err := g.lookup(c.Request.Context(), tenantID)
		if err != nil {
			slog.WarnContext(c.Request.Context(), "tenant status lookup failed, allowing request", "component", "tenant", "tenant_id", tenantID, "error", err)
			c.Next() // fail open on infrastructure errors; auth still applies
			return
		}
		code, msg := blockedStatus(status, c.Request.Method)
		if code == "" {
			c.Next()
			return
		}
		if sa, _ := c.Get("is_super_admin"); sa == true {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusLocked, gin.H{"error": code, "message": msg, "status": status})
	}
}
