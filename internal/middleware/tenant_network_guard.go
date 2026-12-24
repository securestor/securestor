package middleware

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/tenantpolicy"
)

// TenantPolicyLookup returns the policy in force for a tenant.
type TenantPolicyLookup func(ctx context.Context, tenantID uuid.UUID) (tenantpolicy.Policy, error)

// TenantNetworkGuard refuses requests from addresses outside the tenant's
// allowed IP ranges (Tenant Settings → Network access). It runs after
// authentication and the access guard, which marks platform super admins:
// they are never blocked, so a tenant that locks itself out can be helped.
type TenantNetworkGuard struct {
	lookup TenantPolicyLookup
}

func NewTenantNetworkGuard(lookup TenantPolicyLookup) *TenantNetworkGuard {
	if lookup == nil {
		lookup = func(ctx context.Context, id uuid.UUID) (tenantpolicy.Policy, error) { return tenantPolicyFor(ctx, id) }
	}
	return &TenantNetworkGuard{lookup: lookup}
}

// ErrNetworkNotAllowed is the error code returned to refused callers.
const ErrNetworkNotAllowed = "network_not_allowed"

func (g *TenantNetworkGuard) Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		v, _ := c.Get("tenant_id")
		tenantID, ok := v.(uuid.UUID)
		if !ok || tenantID == uuid.Nil {
			c.Next()
			return
		}
		if sa, _ := c.Get("is_super_admin"); sa == true {
			c.Next()
			return
		}
		p, err := g.lookup(c.Request.Context(), tenantID)
		if err != nil {
			// Fail closed: the allowlist is a security control. The lookup
			// serves its last known value when the database is briefly away.
			slog.ErrorContext(c.Request.Context(), "tenant policy lookup failed", "component", "tenant", "tenant_id", tenantID, "error", err)
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "Unable to verify access, try again"})
			return
		}
		if p.AllowsIP(c.ClientIP()) {
			c.Next()
			return
		}
		slog.WarnContext(c.Request.Context(), "request refused by the tenant's network policy", "component", "tenant",
			"tenant_id", tenantID, "client_ip", c.ClientIP(), "route", c.FullPath())
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error":   ErrNetworkNotAllowed,
			"message": "Your organization only allows access from approved networks. Connect from an approved network or ask your administrator.",
		})
	}
}
