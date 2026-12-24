package middleware

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/service"
)

// AuditTrail records every state-changing API request in the tamper-evident
// audit log: who (user, tenant, roles), what (method and route, the IDs in
// the path), from where (client IP via the trusted proxies, user agent) and
// the outcome (status code), including refused attempts. Request bodies are
// never recorded: they may hold passwords, keys or personal data.
//
// It runs after the handler and writes synchronously with its own timeout, so
// a request that returned has its audit record, and a client disconnecting
// cannot cancel the write. A write that fails is logged as AUDIT-FAILURE.
type AuditTrail struct {
	audit *service.AuditLogService
}

// NewAuditTrail builds the middleware.
func NewAuditTrail(audit *service.AuditLogService) *AuditTrail {
	return &AuditTrail{audit: audit}
}

// Handler must run after authentication and AccessGuard (it reads the caller
// and roles they set) and before the route handlers.
func (a *AuditTrail) Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		if a.audit == nil || !auditable(c.Request.Method, c.FullPath()) {
			return
		}
		a.record(c)
	}
}

// auditable reports whether a request changes state. Read-only POSTs
// (searches, checks) are left out; they are reads.
func auditable(method, fullPath string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return false
	}
	if fullPath == "" {
		return false
	}
	return requiredLevel(method, fullPath) != levelRead
}

func (a *AuditTrail) record(c *gin.Context) {
	route := strings.TrimPrefix(c.FullPath(), apiPrefix)
	status := c.Writer.Status()
	entry := &service.AuditLogEntry{
		TenantID:     contextUUID(c, "tenant_id"),
		EventType:    "api." + resourceOf(route),
		ResourceType: resourceOf(route),
		ResourceID:   firstParam(c),
		Action:       c.Request.Method + " " + route,
		IPAddress:    c.ClientIP(),
		UserAgent:    truncate(c.GetHeader("User-Agent"), 255),
		Success:      status < 400,
		Metadata: map[string]interface{}{
			"status": status,
			"route":  route,
			"path":   truncate(c.Request.URL.Path, 512),
		},
	}
	if uid := contextUUID(c, "user_id"); uid != "" {
		entry.UserID = &uid
	}
	if name := c.GetString("username"); name != "" {
		entry.Metadata["username"] = name
	}
	if roles, ok := c.Get(ContextRoles); ok {
		entry.Metadata["roles"] = roles
	}
	if params := pathParams(c); len(params) > 0 {
		entry.Metadata["params"] = params
	}
	if rid := c.GetHeader("X-Request-ID"); rid != "" {
		entry.Metadata["request_id"] = truncate(rid, 100)
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		entry.Metadata["denied"] = true
	}
	if !entry.Success {
		entry.ErrorMessage = fmt.Sprintf("HTTP %d %s", status, http.StatusText(status))
	}
	if entry.TenantID == "" {
		return // unauthenticated requests never reach a route handler here
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.audit.LogEvent(ctx, entry); err != nil {
		slog.ErrorContext(c.Request.Context(), "audit event record failed", "component", "audit",
			"action", entry.Action, "user_id", contextUUID(c, "user_id"), "tenant_id", entry.TenantID, "error", err)
	}
}

func contextUUID(c *gin.Context, key string) string {
	v, ok := c.Get(key)
	if !ok {
		return ""
	}
	switch id := v.(type) {
	case uuid.UUID:
		if id == uuid.Nil {
			return ""
		}
		return id.String()
	case string:
		return id
	}
	return ""
}

// resourceOf names the resource of a route: its first path segment
// ("/repositories/:id" is "repositories").
func resourceOf(route string) string {
	route = strings.TrimPrefix(route, "/")
	if i := strings.IndexByte(route, '/'); i >= 0 {
		route = route[:i]
	}
	if route == "" {
		return "api"
	}
	return route
}

func firstParam(c *gin.Context) string {
	for _, p := range c.Params {
		return truncate(p.Value, 255)
	}
	return ""
}

func pathParams(c *gin.Context) map[string]string {
	out := map[string]string{}
	for _, p := range c.Params {
		out[p.Key] = truncate(p.Value, 255)
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
