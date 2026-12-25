package middleware

import (
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const apiPrefix = "/api/v1"

// TenantGuard enforces tenant isolation and role requirements on tenant management and
// tenant settings routes. The tenant always comes from the authenticated token; a tenant ID
// in the URL is only honoured when it matches, or the caller is a platform super admin.
type TenantGuard struct {
	db *sql.DB
}

func NewTenantGuard(db *sql.DB) *TenantGuard {
	return &TenantGuard{db: db}
}

// Policy describes what a request to a tenant route requires.
type guardPolicy int

const (
	policyNone guardPolicy = iota
	policyOwnTenant
	policyTenantAdmin
	policySuperAdmin
)

// classify maps a matched route to the access it requires. fullPath is the gin route pattern.
func classify(method, fullPath string) guardPolicy {
	p := strings.TrimPrefix(fullPath, apiPrefix)

	switch {
	case p == "/license" || strings.HasPrefix(p, "/license/"):
		return licensePolicy(method, p)
	case strings.HasPrefix(p, "/tenant/"):
		return policyTenantAdmin
	case strings.HasPrefix(p, "/admin/tenants"), strings.HasPrefix(p, "/platform/"):
		return policySuperAdmin
	case (strings.HasPrefix(p, "/cache/") || strings.HasPrefix(p, "/proxy/cache/")) &&
		method != http.MethodGet && !strings.HasSuffix(p, "/scan"):
		// The proxy cache is shared by every tenant: flushing, evicting or
		// deleting entries is for platform admins.
		return policySuperAdmin
	case strings.HasPrefix(p, "/encryption/"):
		// Key rotation, export, re-wrap jobs and key backups act on whole
		// tenants and on job IDs that span tenants: platform admins only.
		return policySuperAdmin
	case strings.HasPrefix(p, "/settings/replication/nodes") && method != http.MethodGet:
		// A node is a folder on the server or a bucket the server signs in to
		return policySuperAdmin
	case p == "/tenants":
		if method == http.MethodPost {
			return policySuperAdmin
		}
		return policyOwnTenant
	case strings.HasPrefix(p, "/tenants/:tenantId"):
		rest := strings.TrimPrefix(p, "/tenants/:tenantId")
		switch {
		case rest == "" || rest == "/usage":
			if method == http.MethodGet {
				return policyOwnTenant
			}
			return policyTenantAdmin
		default:
			// settings, unified-settings and everything else under the tenant
			return policyTenantAdmin
		}
	}
	return policyNone
}

// licensePolicy protects the installation-wide license. Any signed-in user may
// read the capabilities and feature catalog (the UI uses them to show or hide
// screens); everything else, including activation, export, usage, the license
// details, notifications and the license audit log, is for platform admins.
func licensePolicy(method, p string) guardPolicy {
	switch {
	case method == http.MethodGet && p == "/license/capabilities":
		// Open to every signed-in user, but resolve the platform-admin flag so
		// the handler can withhold installation-wide usage from everyone else.
		return policyOwnTenant
	case method == http.MethodGet && (p == "/license/entitlements" || p == "/license/features" || p == "/license/features/:code"):
		return policyNone
	case method == http.MethodPost && p == "/license/features/:code/check":
		return policyNone
	default:
		return policySuperAdmin
	}
}

// Handler is a gin middleware that must run after authentication.
func (g *TenantGuard) Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		policy := classify(c.Request.Method, c.FullPath())
		if policy == policyNone {
			if id, ok := c.Get("tenant_id"); ok {
				if tid, ok := id.(uuid.UUID); ok {
					scopeRequestTo(c, tid)
				}
			}
			c.Next()
			return
		}

		jwtTenant, ok := c.Get("tenant_id")
		jwtTenantID, isUUID := jwtTenant.(uuid.UUID)
		if !ok || !isUUID {
			deny(c, http.StatusUnauthorized, "Authentication required")
			return
		}

		superAdmin := mayAdminister(c) && g.isSuperAdmin(c)
		c.Set("is_super_admin", superAdmin)

		if policy == policySuperAdmin {
			if !superAdmin {
				g.logDenied(c, "super admin required")
				deny(c, http.StatusForbidden, "Platform administrator access required")
				return
			}
			// Platform operations span tenants by design
			scopeRequestToPlatform(c)
			c.Next()
			g.audit(c, jwtTenantID, true)
			return
		}

		if param := c.Param("tenantId"); param != "" {
			target, err := uuid.Parse(param)
			if err != nil {
				deny(c, http.StatusBadRequest, "Invalid tenant ID")
				return
			}
			if target != jwtTenantID && !superAdmin {
				g.logDenied(c, "cross-tenant access to "+target.String())
				// Same response as a missing tenant so IDs cannot be probed.
				deny(c, http.StatusNotFound, "Tenant not found")
				return
			}
			if target != jwtTenantID {
				slog.WarnContext(c.Request.Context(), "super admin break-glass tenant access",
					"component", "tenant", "user_id", sprint(c.Get("user_id")), "target_tenant_id", target,
					"method", c.Request.Method, "route", c.FullPath())
			}
		}

		// The database sees only the tenant this request acts on
		scopeTenant := jwtTenantID
		if t, err := uuid.Parse(c.Param("tenantId")); err == nil {
			scopeTenant = t
		}
		scopeRequestTo(c, scopeTenant)

		if policy == policyTenantAdmin && !superAdmin && !isTenantAdmin(c) {
			g.logDenied(c, "tenant admin required")
			deny(c, http.StatusForbidden, "Administrator access required")
			return
		}

		c.Next()
		g.audit(c, jwtTenantID, superAdmin)
	}
}

// audit records every state-changing tenant request. Successful and failed attempts are both kept.
func (g *TenantGuard) audit(c *gin.Context, actorTenant uuid.UUID, superAdmin bool) {
	if g.db == nil {
		return
	}
	readOnly := c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead
	var actor interface{}
	if id, err := uuid.Parse(sprint(c.Get("user_id"))); err == nil {
		actor = id
	}
	target := actorTenant
	if t, err := uuid.Parse(c.Param("tenantId")); err == nil {
		target = t
	}
	// A platform operator touching another tenant is break-glass access. It is
	// always recorded, reads included, so the tenant can see it.
	breakGlass := superAdmin && target != actorTenant
	if readOnly && !breakGlass {
		return
	}
	details := "{}"
	if breakGlass {
		reason, _ := json.Marshal(strings.TrimSpace(c.GetHeader("X-Break-Glass-Reason")))
		details = `{"break_glass":true,"reason":` + string(reason) + `}`
	}
	_, err := g.db.ExecContext(c.Request.Context(),
		`INSERT INTO tenant_audit_log
			(tenant_id, actor_user_id, actor_tenant_id, actor_is_super_admin, action, route, status_code, ip_address, user_agent, request_id, details)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb)`,
		target, actor, actorTenant, superAdmin,
		c.Request.Method+" "+c.FullPath(), c.Request.URL.Path, c.Writer.Status(),
		c.ClientIP(), c.Request.UserAgent(), c.GetHeader("X-Request-ID"), details)
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "tenant audit log write failed", "component", "audit", "error", err)
	}
}

func (g *TenantGuard) logDenied(c *gin.Context, reason string) {
	userID, _ := c.Get("user_id")
	tenantID, _ := c.Get("tenant_id")
	slog.WarnContext(c.Request.Context(), "tenant guard denied request",
		"reason", reason, "user_id", userID, "tenant_id", tenantID, "method", c.Request.Method, "route", routeOf(c))
}

func (g *TenantGuard) isSuperAdmin(c *gin.Context) bool {
	if g.db == nil {
		return false
	}
	userID, err := uuid.Parse(strings.TrimSpace(sprint(c.Get("user_id"))))
	if err != nil {
		return false
	}
	var is bool
	err = g.db.QueryRowContext(c.Request.Context(),
		`SELECT is_super_admin FROM users WHERE user_id = $1 AND is_active = true`, userID).Scan(&is)
	if err != nil {
		return false
	}
	return is
}

func isTenantAdmin(c *gin.Context) bool {
	if v, ok := c.Get("is_admin"); ok {
		if b, ok := v.(bool); ok && b {
			return true
		}
	}
	if v, ok := c.Get("role"); ok {
		if s, ok := v.(string); ok {
			return s == "admin" || s == "super_admin"
		}
	}
	return false
}

func sprint(v interface{}, _ bool) string {
	switch t := v.(type) {
	case string:
		return t
	case uuid.UUID:
		return t.String()
	}
	return ""
}

func deny(c *gin.Context, status int, msg string) {
	c.AbortWithStatusJSON(status, gin.H{"error": msg})
}

// IsSuperAdminRequest reports the flag set by TenantGuard for the current request.
func IsSuperAdminRequest(c *gin.Context) bool {
	v, _ := c.Get("is_super_admin")
	b, _ := v.(bool)
	return b
}
