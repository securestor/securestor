package middleware

import (
	"database/sql"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// QuotaGuard enforces per-tenant plan limits (tenants.max_users, tenants.max_repositories)
// on the routes that create those resources. A limit of 0 or less means unlimited.
type QuotaGuard struct {
	db *sql.DB
}

func NewQuotaGuard(db *sql.DB) *QuotaGuard {
	return &QuotaGuard{db: db}
}

type quotaRule struct {
	resource   string
	limitCol   string
	countQuery string
}

// quotaRuleFor returns the rule for a creating route, or nil if the route is not quota-controlled.
func quotaRuleFor(method, fullPath string) *quotaRule {
	if method != http.MethodPost {
		return nil
	}
	switch strings.TrimPrefix(fullPath, apiPrefix) {
	case "/users":
		return &quotaRule{"users", "max_users",
			`SELECT COUNT(*) FROM users WHERE tenant_id = $1 AND is_active = true AND NOT is_service_account`}
	case "/repositories":
		return &quotaRule{"repositories", "max_repositories",
			`SELECT COUNT(*) FROM repositories WHERE tenant_id = $1`}
	}
	return nil
}

func (q *QuotaGuard) Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		rule := quotaRuleFor(c.Request.Method, c.FullPath())
		if rule == nil || q.db == nil {
			c.Next()
			return
		}
		tenantID, ok := c.Get("tenant_id")
		id, isUUID := tenantID.(uuid.UUID)
		if !ok || !isUUID {
			c.Next()
			return
		}

		var limit sql.NullInt64
		if err := q.db.QueryRowContext(c.Request.Context(),
			`SELECT `+rule.limitCol+` FROM tenants WHERE tenant_id = $1`, id).Scan(&limit); err != nil {
			slog.WarnContext(c.Request.Context(), "quota limit lookup failed, allowing request", "component", "quota", "tenant_id", id, "error", err)
			c.Next() // fail open: a lookup error must not take the API down
			return
		}
		if !limit.Valid || limit.Int64 <= 0 {
			c.Next()
			return
		}

		var used int64
		if err := q.db.QueryRowContext(c.Request.Context(), rule.countQuery, id).Scan(&used); err != nil {
			slog.WarnContext(c.Request.Context(), "quota usage lookup failed, allowing request", "component", "quota", "tenant_id", id, "error", err)
			c.Next()
			return
		}
		if used >= limit.Int64 {
			slog.InfoContext(c.Request.Context(), "tenant quota exceeded", "component", "quota",
				"tenant_id", id, "resource", rule.resource, "used", used, "limit", limit.Int64)
			c.AbortWithStatusJSON(http.StatusPaymentRequired, gin.H{
				"error":    "quota_exceeded",
				"message":  "Your plan's " + rule.resource + " limit has been reached. Contact your administrator to upgrade.",
				"resource": rule.resource,
				"limit":    limit.Int64,
				"used":     used,
			})
			return
		}
		c.Next()
	}
}
