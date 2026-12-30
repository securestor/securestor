package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/registry"
	"github.com/securestor/securestor/internal/repoaccess"
	"github.com/securestor/securestor/internal/storage"
)

// helmNativeAuth authenticates the Helm CLI and chart tooling on /helm/...
// The Helm CLI sends HTTP Basic credentials (helm repo add --username
// --password) and the push plugin sends Basic or a bearer token, so this
// accepts every credential the native registries accept: a session token, an
// API key (as the password, or key ID and secret as username and password),
// or a username and password with brute-force lockout.
//
// The same rules as the API apply: the account must be active, reads need
// artifacts:read, writes need a role that may publish and, for API keys,
// artifacts:write; suspended tenants are blocked, tenants pending deletion
// and expired licenses are read-only.
func helmNativeAuth(auth registry.Authenticator, tenantStatus func(context.Context, uuid.UUID) (string, error),
	writeGate func(context.Context, uuid.UUID) error) gin.HandlerFunc {
	return func(c *gin.Context) {
		if auth == nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "authentication is not configured"})
			return
		}
		p, err := auth.Authenticate(c.Request)
		if err != nil || p == nil {
			c.Header("WWW-Authenticate", `Basic realm="SecureStor Helm"`)
			msg := "authentication required"
			if !errors.Is(err, registry.ErrNoCredentials) {
				msg = "invalid credentials"
			}
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": msg})
			return
		}
		c.Request = c.Request.WithContext(database.WithTenantScope(c.Request.Context(), p.TenantID))
		write := c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead
		if write && !p.CanWrite() {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "credentials do not allow publishing (needs artifacts:write and a publishing role)"})
			return
		}
		if !write && !p.CanRead() {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "credentials do not allow reading (needs artifacts:read)"})
			return
		}
		if tenantStatus != nil {
			status, err := tenantStatus(c.Request.Context(), p.TenantID)
			if err != nil {
				c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "could not check the tenant"})
				return
			}
			if status == "suspended" || (write && status == "pending_deletion") {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "tenant is " + status})
				return
			}
		}
		if write && writeGate != nil {
			if err := writeGate(c.Request.Context(), p.TenantID); err != nil {
				status := http.StatusForbidden
				if errors.Is(err, storage.ErrWritesPaused) {
					status = http.StatusServiceUnavailable
				}
				c.AbortWithStatusJSON(status, gin.H{"error": err.Error()})
				return
			}
		}
		c.Set("user_id", p.UserID)
		c.Set("tenant_id", p.TenantID)
		c.Set("username", p.Username)
		c.Set("is_admin", p.IsAdmin)
		// Per-repository permissions cap the caller at their role
		roleLevel := repoaccess.Read
		if p.RoleMayWrite {
			roleLevel = repoaccess.Write
		}
		c.Set(repoaccess.ContextRoleLevel, roleLevel)
		c.Next()
	}
}
