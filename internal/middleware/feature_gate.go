package middleware

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/license"
)

// FeatureGateMiddleware makes the API read-only once a license has run out.
// Paid features and limits are enforced by EntitlementGuard.
type FeatureGateMiddleware struct {
	licenseManager *license.Manager
}

// NewFeatureGateMiddleware creates a new feature gate middleware
func NewFeatureGateMiddleware(licenseManager *license.Manager) *FeatureGateMiddleware {
	return &FeatureGateMiddleware{
		licenseManager: licenseManager,
	}
}

// EnforceExpiredReadOnly applies the post-grace read-only policy to all API writes.
func (m *FeatureGateMiddleware) EnforceExpiredReadOnly() gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.Request.URL.Path
		if isLicenseLifecycleException(path) {
			c.Next()
			return
		}
		capabilities := m.licenseManager.GetCapabilities()
		if !capabilities.IsExpired || capabilities.IsInGracePeriod {
			if capabilities.IsInGracePeriod {
				c.Header("X-License-Status", "grace-period") // everything still works
			}
			c.Next()
			return
		}
		if isReadOnlyRequest(c) {
			setReadOnlyHeaders(c, capabilities)
			c.Next()
			return
		}
		slog.Info("License state blocked write operation", "method", c.Request.Method, "path", c.Request.URL.Path, "unverified", capabilities.Unverified)
		refuseReadOnly(c, capabilities.Unverified)
	}
}

// refuseReadOnly answers a write while the license makes the installation
// read-only, saying whether it has expired or cannot be verified.
func refuseReadOnly(c *gin.Context, unverified bool) {
	message, status := "License expired; write operations are disabled", "expired_read_only"
	if unverified {
		message, status = "The license cannot be verified; write operations are disabled until a valid license is activated or this one is removed", "unverified_read_only"
	}
	c.AbortWithStatusJSON(http.StatusPaymentRequired, gin.H{"error": message, "status": status})
}

func isLicenseLifecycleException(path string) bool {
	return path == "/api/v1/license" || // DELETE: remove a license that expired or was revoked
		path == "/api/v1/advisories/publication" || // DELETE: take public pages offline; PUT needs the plan
		path == "/api/v1/license/activate" ||
		path == "/api/v1/license/preview" ||
		path == "/api/v1/license/export" ||
		(strings.HasPrefix(path, "/api/v1/license/features/") && strings.HasSuffix(path, "/check"))
}

func isReadOnlyRequest(c *gin.Context) bool {
	switch c.Request.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func setReadOnlyHeaders(c *gin.Context, capabilities *license.LicenseCapabilities) {
	switch {
	case capabilities.Unverified:
		c.Header("X-License-Status", "unverified-read-only")
	case capabilities.IsInGracePeriod:
		c.Header("X-License-Status", "grace-period")
	default:
		c.Header("X-License-Status", "expired-read-only")
	}
	c.Header("X-License-Mode", "read-only")
	c.Header("X-License-Days-Remaining", "0")
}
