package handlers

import (
	"context"
	"math"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanner"
)

// SettingGroup is a titled list of server settings, for the Scanners page.
type SettingGroup struct {
	Title string    `json:"title"`
	Items []Setting `json:"items"`
}

// Setting is a value the server uses now. Key is the environment variable
// that changes it, empty for information that is not a setting.
type Setting struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Key   string `json:"key,omitempty"`
	Help  string `json:"help,omitempty"`
}

type scannerUsageReader interface {
	ScannerUsageSince(ctx context.Context, tenantID uuid.UUID, since, now time.Time) (map[string]repository.ScannerUsage, error)
	ScanTotalsSince(ctx context.Context, tenantID uuid.UUID, since, now time.Time) (repository.ScanTotals, error)
}

type toolSource interface {
	Tools() []scanner.ToolInfo
	Tool(id string) (scanner.ToolInfo, bool)
	CheckTool(ctx context.Context, t scanner.ToolInfo) (string, []scanner.ToolCheck)
}

// SecurityToolsHandler reports the scanners installed on this server, how the
// tenant's scans used them, and the scan settings in use. All of it is
// read-only: tools come with the server image, settings from its environment,
// and scan workflows choose which tools run.
type SecurityToolsHandler struct {
	usage    scannerUsageReader
	tools    toolSource // nil without a scanner manager
	settings func() []SettingGroup
	vulnDB   vulnerabilityDatabase // nil when VULNDB_ENABLED is false
	checking sync.Mutex            // health checks start programs: one at a time
}

// NewSecurityToolsHandler creates the handler. settings is called per request.
func NewSecurityToolsHandler(repo *repository.SecurityToolsRepository, sm *scanner.ScannerManager, settings func() []SettingGroup) *SecurityToolsHandler {
	h := &SecurityToolsHandler{usage: repo, settings: settings}
	if sm != nil {
		h.tools = sm
	}
	return h
}

// RegisterRoutes adds the /security-tools routes.
func (h *SecurityToolsHandler) RegisterRoutes(rg *gin.RouterGroup) {
	g := rg.Group("/security-tools")
	g.GET("", h.GetAllTools)
	g.GET("/settings", h.GetSettings)
	g.GET("/vulnerability-database", h.GetVulnerabilityDatabase)
	g.GET("/:id", h.GetToolById)
	g.POST("/:id/health-check", h.RunHealthCheck)
}

const toolUsageDays = 30

// securityTool is a scanner with the tenant's usage of it.
type securityTool struct {
	scanner.ToolInfo
	Usage toolUsage `json:"usage"`
}

type toolUsage struct {
	Scans30d int64      `json:"scans_30d"`
	Scans24h int64      `json:"scans_24h"`
	LastUsed *time.Time `json:"last_used,omitempty"` // within the 30 days
}

func withUsage(t scanner.ToolInfo, usage map[string]repository.ScannerUsage) securityTool {
	out := securityTool{ToolInfo: t}
	if u, ok := usage[t.Name]; ok {
		last := u.LastUsage
		out.Usage = toolUsage{Scans30d: u.Scans, Scans24h: u.ScansDay, LastUsed: &last}
	}
	return out
}

// GetAllTools handles GET /security-tools.
func (h *SecurityToolsHandler) GetAllTools(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	ctx, now := c.Request.Context(), time.Now()
	since := now.AddDate(0, 0, -toolUsageDays)
	usage, err := h.usage.ScannerUsageSince(ctx, tenantID, since, now)
	if err != nil {
		respondInternal(c, err, "Failed to read scanner usage")
		return
	}
	totals, err := h.usage.ScanTotalsSince(ctx, tenantID, since, now)
	if err != nil {
		respondInternal(c, err, "Failed to read scan totals")
		return
	}
	tools := []securityTool{}
	if h.tools != nil {
		for _, t := range h.tools.Tools() {
			tools = append(tools, withUsage(t, usage))
		}
	}
	summary := gin.H{"scans_30d": totals.Scans, "scans_24h": totals.ScansDay}
	if totals.AvgDurationSeconds.Valid {
		summary["avg_scan_seconds"] = math.Round(totals.AvgDurationSeconds.Float64*10) / 10
	}
	c.JSON(http.StatusOK, gin.H{"tools": tools, "total": len(tools), "summary": summary})
}

// findTool looks up the :id parameter, answering 404 itself.
func (h *SecurityToolsHandler) findTool(c *gin.Context) (scanner.ToolInfo, bool) {
	if h.tools != nil {
		if t, ok := h.tools.Tool(c.Param("id")); ok {
			return t, true
		}
	}
	c.JSON(http.StatusNotFound, gin.H{"error": "Tool not found"})
	return scanner.ToolInfo{}, false
}

// GetToolById handles GET /security-tools/:id.
func (h *SecurityToolsHandler) GetToolById(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	t, ok := h.findTool(c)
	if !ok {
		return
	}
	now := time.Now()
	usage, err := h.usage.ScannerUsageSince(c.Request.Context(), tenantID, now.AddDate(0, 0, -toolUsageDays), now)
	if err != nil {
		respondInternal(c, err, "Failed to read scanner usage")
		return
	}
	c.JSON(http.StatusOK, gin.H{"tool": withUsage(t, usage)})
}

// RunHealthCheck handles POST /security-tools/:id/health-check: starts the
// tool's programs and looks at its vulnerability data. Nothing is stored.
func (h *SecurityToolsHandler) RunHealthCheck(c *gin.Context) {
	t, ok := h.findTool(c)
	if !ok {
		return
	}
	if !h.checking.TryLock() {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "Another health check is running. Try again in a moment."})
		return
	}
	defer h.checking.Unlock()
	status, checks := h.tools.CheckTool(c.Request.Context(), t)
	c.JSON(http.StatusOK, gin.H{"id": t.ID, "name": t.Name, "status": status, "checks": checks, "checked_at": time.Now().UTC()})
}

// GetSettings handles GET /security-tools/settings.
func (h *SecurityToolsHandler) GetSettings(c *gin.Context) {
	groups := []SettingGroup{}
	if h.settings != nil {
		groups = h.settings()
	}
	if h.vulnDB != nil {
		tenantID, ok := scanCallerTenant(c)
		if !ok {
			return
		}
		group, err := h.vulnerabilityDatabaseSettings(c.Request.Context(), tenantID)
		if err != nil {
			respondInternal(c, err, "Failed to read the vulnerability database's state")
			return
		}
		groups = append(groups, group)
	}
	c.JSON(http.StatusOK, gin.H{"groups": groups})
}
