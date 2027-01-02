package handlers

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/health"
	"github.com/securestor/securestor/internal/license"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/zones"
)

// PlatformHandler serves the platform administration screens under
// /platform. The tenant guard admits only platform administrators to these
// routes and records their writes.
type PlatformHandler struct {
	repo    *repository.PlatformRepository
	license *license.Manager
	audit   *service.AuditLogService
	chain   *auditchain.Service
	health  *health.HealthChecker
	sources PlatformSources
}

// PlatformSources are the parts of the running server the infrastructure
// page reports on. Each is optional.
type PlatformSources struct {
	NodeID uuid.UUID
	// Cache checks Redis; nil: not configured.
	Cache func(ctx context.Context) (version string, err error)
	// Storage describes where artifacts are stored.
	Storage func(ctx context.Context) PlatformStorage
	// Zones manages the storage zones.
	Zones *zones.Manager
	// MasterKey says where the key is that protects the zones: local, aws, mock.
	MasterKey string
	// BlobBackups: backups are on and hold files.
	BlobBackups bool
	// Jobs lists the background jobs that run on one server at a time.
	Jobs func(ctx context.Context) ([]PlatformJob, error)
	// Backups reports whether backups succeed (healthy, degraded, not_configured).
	Backups func(ctx context.Context) (status, message string, err error)
	// ScanWorkers lists the scan workers; nil: scans run in the API servers.
	ScanWorkers func() []PlatformScanWorker
	// RLS reports the database's tenant isolation.
	RLS func(ctx context.Context) (*database.RLSStatus, error)
	// MFAMinimum is the platform's minimum MFA policy (off, admins, all).
	MFAMinimum string
}

// PlatformStorage is where artifacts are stored.
type PlatformStorage struct {
	Kind                  string           `json:"kind"` // disk | object_store
	ObjectStore           string           `json:"object_store,omitempty"`
	DataShards            int              `json:"data_shards,omitempty"`
	ParityShards          int              `json:"parity_shards,omitempty"`
	DiskFailuresTolerated int              `json:"disk_failures_tolerated"`
	SharedDevice          bool             `json:"shared_device"` // volumes that fail together
	Volumes               []PlatformVolume `json:"volumes,omitempty"`
	Error                 string           `json:"error,omitempty"`
}

// PlatformVolume is one storage path and its filesystem's space.
type PlatformVolume struct {
	Path       string `json:"path"`
	TotalBytes uint64 `json:"total_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
	Error      string `json:"error,omitempty"`
}

// PlatformJob is a background job that runs on one server at a time.
type PlatformJob struct {
	Name    string `json:"name"`
	Running bool   `json:"running"` // on some server
	Here    bool   `json:"here"`    // on the server that answered
}

// PlatformScanWorker is a scan worker as this server sees it.
type PlatformScanWorker struct {
	ID        string    `json:"id"`
	Connected bool      `json:"connected"`
	Ready     bool      `json:"ready"`
	Slots     int       `json:"slots"`
	Busy      int       `json:"busy"`
	Isolation string    `json:"isolation"`
	Seen      time.Time `json:"seen"`
}

// NewPlatformHandler creates the handler.
func NewPlatformHandler(repo *repository.PlatformRepository, lic *license.Manager, audit *service.AuditLogService,
	chain *auditchain.Service, checker *health.HealthChecker, sources PlatformSources) *PlatformHandler {
	return &PlatformHandler{repo: repo, license: lic, audit: audit, chain: chain, health: checker, sources: sources}
}

// RegisterRoutes adds the /platform routes.
func (h *PlatformHandler) RegisterRoutes(rg *gin.RouterGroup) {
	g := rg.Group("/platform")
	g.GET("/overview", h.Overview)
	g.GET("/tenants", h.Tenants)
	g.GET("/tenants/export", h.ExportTenants)
	g.GET("/infrastructure", h.Infrastructure)
	g.GET("/storage", h.Storage)
	g.POST("/storage/test", h.TestStorage)
	if h.sources.Zones != nil {
		g.GET("/storage/zones", h.ListZones)
		g.POST("/storage/zones", h.CreateZone)
		g.POST("/storage/zones/check", h.CheckZone)
		g.PUT("/storage/backup-place", h.StateBackupPlace)
		g.PATCH("/storage/zones/:zone_id", h.UpdateZone)
		g.DELETE("/storage/zones/:zone_id", h.DeleteZone)
		g.PUT("/storage/zones/:zone_id/targets", h.SetZoneTargets)
		g.GET("/storage/zones/:zone_id/make-main", h.PlanZoneSwitch)
		g.POST("/storage/zones/:zone_id/make-main", h.MakeZoneMain)
		g.POST("/storage/zones/:zone_id/check-files", h.CheckZoneFiles)
		g.DELETE("/storage/zones/:zone_id/check-files", h.StopZoneCheck)
		g.POST("/storage/nodes/:node_id/convert", h.ConvertNode)
	}
	g.GET("/security", h.Security)
	g.GET("/audit-integrity", h.AuditIntegrity)
	g.GET("/users", h.Users)
	g.POST("/administrators/:id", h.GrantAdministrator)
	g.DELETE("/administrators/:id", h.RevokeAdministrator)
	g.GET("/activity", h.Activity)
	g.GET("/audit-logs", h.AuditLogs)
}

// Attention is something a platform administrator should look at. Screen is
// the navigation ID of the page that deals with it.
type Attention struct {
	Severity string `json:"severity"` // critical | warning | info
	Code     string `json:"code"`
	Message  string `json:"message"`
	Screen   string `json:"screen"`
}

// Overview summarises the installation and lists what needs attention.
func (h *PlatformHandler) Overview(c *gin.Context) {
	ctx := c.Request.Context()
	tenants, err := h.repo.TenantCounts(ctx)
	if err != nil {
		respondInternal(c, err, "Failed to load the platform overview")
		return
	}
	infra := h.infrastructure(ctx)
	admins, err := h.repo.Administrators(ctx)
	if err != nil {
		respondInternal(c, err, "Failed to load the platform overview")
		return
	}

	attention := []Attention{}
	add := func(severity, code, screen, format string, args ...interface{}) {
		attention = append(attention, Attention{Severity: severity, Code: code, Screen: screen, Message: fmt.Sprintf(format, args...)})
	}
	out := gin.H{"tenants": tenants, "health": infra.Overall, "generated_at": time.Now().UTC()}

	if h.license != nil {
		if l := h.license.GetCurrentLicense(); l != nil {
			capabilities := h.license.GetCapabilities()
			readOnly := capabilities.IsExpired && !capabilities.IsInGracePeriod
			out["license"] = gin.H{"plan": license.PlanName(l.FeatureTier), "community": l.IsCommunity(), "customer_name": l.CustomerName,
				"status": l.Status, "expires_at": l.ExpiresAt, "days_until_expiry": capabilities.DaysUntilExpiry,
				"in_grace_period": capabilities.IsInGracePeriod, "read_only": readOnly}
			switch {
			case l.Status == license.StatusRevoked:
				add("critical", "license_unverified", "license-management", "The license cannot be verified, so the installation is read-only.")
			case readOnly:
				add("critical", "license_expired", "license-management", "The license has expired and the installation is read-only.")
			case capabilities.IsInGracePeriod:
				add("critical", "license_grace", "license-management", "The license has expired. The installation becomes read-only on %s.",
					l.ExpiresAt.AddDate(0, 0, l.GracePeriodDays).UTC().Format("2 January 2006"))
			case !l.IsCommunity() && capabilities.DaysUntilExpiry <= 30:
				add("warning", "license_expiring", "license-management", "The license expires in %d days.", capabilities.DaysUntilExpiry)
			}
		}
		if metrics, items, err := h.license.Usage(); err == nil {
			out["usage"], out["counted_at"], out["storage_bytes"] = items, metrics.LastCalculatedAt, metrics.CurrentStorageBytes
			for _, it := range items {
				name := strings.ReplaceAll(strings.TrimSuffix(it.Resource, "_gb"), "_", " ")
				switch it.State {
				case license.UsageReached, license.UsageExceeded:
					add("warning", "limit_"+it.Resource, "usage-dashboard", "The licensed limit for %s is used up (%d of %d).", name, it.Current, *it.Limit)
				case license.UsageNear:
					add("info", "limit_"+it.Resource, "usage-dashboard", "%d of %d licensed %s are in use.", it.Current, *it.Limit, strings.Replace(name, "storage", "GB of storage", 1))
				}
			}
		}
	}

	for _, comp := range infra.Components {
		if comp.Status == "unhealthy" || comp.Status == "degraded" {
			severity := "warning"
			if comp.Status == "unhealthy" {
				severity = "critical"
			}
			screen := "super-admin-infrastructure"
			if comp.Name == "backups" {
				screen = "encryption-policies"
			}
			add(severity, "health_"+comp.Name, screen, "%s: %s", comp.Label, comp.Message)
		}
	}
	active, noMFA := 0, 0
	for _, a := range admins {
		if a.IsActive {
			active++
			if !a.MFAEnabled {
				noMFA++
			}
		}
	}
	out["administrators"] = gin.H{"active": active, "without_mfa": noMFA}
	if active < 2 {
		add("info", "one_administrator", "super-admin-security", "There is only one platform administrator. A second one avoids being locked out.")
	}
	if noMFA > 0 {
		add("warning", "administrators_without_mfa", "super-admin-security", "Platform administrators without two-step sign-in: %d.", noMFA)
	}
	if h.sources.RLS != nil {
		if st, err := h.sources.RLS(ctx); err == nil && len(st.Unprotected) > 0 {
			add("critical", "tenant_isolation", "super-admin-security", "Tables without tenant isolation in the database: %d.", len(st.Unprotected))
		}
	}
	if tenants.PendingDeletion > 0 {
		add("info", "tenants_pending_deletion", "super-admin-tenants", "Tenants scheduled for deletion: %d.", tenants.PendingDeletion)
	}
	rank := map[string]int{"critical": 0, "warning": 1, "info": 2}
	slices.SortStableFunc(attention, func(a, b Attention) int { return rank[a.Severity] - rank[b.Severity] })
	out["attention"] = attention
	c.JSON(http.StatusOK, out)
}

func intQuery(c *gin.Context, name string, fallback, low, high int) int {
	n, err := strconv.Atoi(c.Query(name))
	if err != nil || n < low || n > high {
		return fallback
	}
	return n
}

var tenantStatuses = []string{"", service.TenantStatusActive, service.TenantStatusSuspended, service.TenantStatusPendingDeletion}

// Tenants lists tenants with what each uses.
func (h *PlatformHandler) Tenants(c *gin.Context) {
	q := repository.TenantQuery{Search: c.Query("search"), Status: c.Query("status"), Sort: c.Query("sort"),
		Limit: intQuery(c, "limit", 25, 1, 100), Offset: intQuery(c, "offset", 0, 0, 1<<30)}
	if !slices.Contains(tenantStatuses, q.Status) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be active, suspended or pending_deletion"})
		return
	}
	tenants, total, err := h.repo.Tenants(c.Request.Context(), q)
	if err != nil {
		respondInternal(c, err, "Failed to list tenants")
		return
	}
	counts, err := h.repo.TenantCounts(c.Request.Context())
	if err != nil {
		respondInternal(c, err, "Failed to list tenants")
		return
	}
	c.JSON(http.StatusOK, gin.H{"tenants": tenants, "total": total, "counts": counts})
}

// csvCell keeps text a tenant chose from being run as a formula when the
// file is opened in a spreadsheet.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// ExportTenants downloads usage by tenant, for charging it back.
func (h *PlatformHandler) ExportTenants(c *gin.Context) {
	tenants, _, err := h.repo.Tenants(c.Request.Context(), repository.TenantQuery{Sort: "name"})
	if err != nil {
		respondInternal(c, err, "Failed to export tenant usage")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Disposition", `attachment; filename="securestor-tenant-usage-`+time.Now().UTC().Format("2006-01-02")+`.csv"`)
	c.Header("Content-Type", "text/csv; charset=utf-8")
	w := csv.NewWriter(c.Writer)
	_ = w.Write([]string{"tenant_id", "name", "slug", "plan", "status", "users", "max_users", "repositories", "max_repositories", "artifacts", "storage_bytes", "created_at"})
	for _, t := range tenants {
		_ = w.Write([]string{t.ID.String(), csvCell(t.Name), csvCell(t.Slug), csvCell(t.Plan), t.Status, strconv.Itoa(t.Users), strconv.Itoa(t.MaxUsers),
			strconv.Itoa(t.Repositories), strconv.Itoa(t.MaxRepositories), strconv.FormatInt(t.Artifacts, 10),
			strconv.FormatInt(t.StorageBytes, 10), t.CreatedAt.UTC().Format(time.RFC3339)})
	}
	w.Flush()
}

// Component is one checked part of the installation.
type Component struct {
	Name    string `json:"name"`
	Label   string `json:"label"`
	Status  string `json:"status"` // healthy | degraded | unhealthy | not_configured
	Message string `json:"message"`
}

type infrastructure struct {
	Overall     string                    `json:"overall"`
	Components  []Component               `json:"components"`
	Database    *repository.DatabaseInfo  `json:"database,omitempty"`
	Storage     *PlatformStorage          `json:"storage,omitempty"`
	Servers     []repository.PlatformNode `json:"servers"`
	ThisServer  uuid.UUID                 `json:"this_server"`
	Jobs        []PlatformJob             `json:"jobs"`
	ScanMode    string                    `json:"scan_mode"` // embedded | worker
	ScanWorkers []PlatformScanWorker      `json:"scan_workers"`
	CheckedAt   time.Time                 `json:"checked_at"`
}

// Volumes with less free space than this are reported.
const (
	lowSpacePercent      = 10
	criticalSpacePercent = 3
)

// infrastructure checks every part now. What cannot be checked is reported
// as such: nothing here is assumed to be healthy.
func (h *PlatformHandler) infrastructure(parent context.Context) *infrastructure {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	out := &infrastructure{Servers: []repository.PlatformNode{}, Jobs: []PlatformJob{}, ScanWorkers: []PlatformScanWorker{},
		ThisServer: h.sources.NodeID, ScanMode: "embedded", CheckedAt: time.Now().UTC()}
	add := func(name, label, status, message string) {
		out.Components = append(out.Components, Component{name, label, status, message})
	}

	if db, err := h.repo.Database(ctx); err != nil {
		slog.ErrorContext(ctx, "database check failed", "component", "platform", "error", err)
		add("database", "Database", "unhealthy", "The database does not answer.")
	} else {
		out.Database = &db
		status, msg := "healthy", fmt.Sprintf("PostgreSQL %s, %d of %d connections in use.", db.Version, db.Connections, db.MaxConnections)
		if db.MaxConnections > 0 && db.Connections*10 >= db.MaxConnections*9 {
			status = "degraded"
		}
		add("database", "Database", status, msg)
	}

	if h.sources.Cache == nil {
		add("cache", "Cache", "not_configured", "Redis is not configured. Sign-in limits and live updates work per server.")
	} else if version, err := h.sources.Cache(ctx); err != nil {
		slog.ErrorContext(ctx, "cache check failed", "component", "platform", "error", err)
		add("cache", "Cache", "unhealthy", "Redis does not answer.")
	} else {
		add("cache", "Cache", "healthy", strings.TrimSpace("Redis "+version)+" answers.")
	}

	if h.sources.Storage != nil {
		st := h.sources.Storage(ctx)
		out.Storage = &st
		status, msg := storageStatus(st)
		add("storage", "Artifact storage", status, msg)
	}

	if h.sources.Backups != nil {
		status, msg, err := h.sources.Backups(ctx)
		if err != nil {
			slog.ErrorContext(ctx, "backup check failed", "component", "platform", "error", err)
			status, msg = "degraded", "Whether backups succeed could not be checked."
		}
		add("backups", "Backups", status, msg)
	}

	if h.health != nil {
		hs := h.health.GetHealthStatus()
		if len(hs.ReplicationNodes) == 0 && hs.Replication.Status == "healthy" {
			add("replication", "Storage replication", "not_configured", "No replication nodes are configured.")
		} else {
			add("replication", "Storage replication", hs.Replication.Status, hs.Replication.Message)
		}
		add("time_sync", "Clock", hs.TimeSync.Status, hs.TimeSync.Message)
	}

	if h.sources.ScanWorkers != nil {
		out.ScanMode, out.ScanWorkers = "worker", h.sources.ScanWorkers()
		ready := 0
		for _, w := range out.ScanWorkers {
			if w.Connected && w.Ready {
				ready++
			}
		}
		if ready == 0 {
			add("scan_workers", "Scan workers", "unhealthy", "No scan worker is connected and ready, so scans wait.")
		} else {
			add("scan_workers", "Scan workers", "healthy", fmt.Sprintf("Ready workers: %d.", ready))
		}
	}

	if nodes, err := h.repo.Nodes(ctx); err != nil {
		slog.ErrorContext(ctx, "server list failed", "component", "platform", "error", err)
	} else {
		out.Servers = nodes
	}
	if h.sources.Jobs != nil {
		jobs, err := h.sources.Jobs(ctx)
		if err != nil {
			slog.ErrorContext(ctx, "background job check failed", "component", "platform", "error", err)
			add("jobs", "Background jobs", "degraded", "Whether the background jobs run could not be checked.")
		} else {
			out.Jobs = jobs
			idle := []string{}
			for _, j := range jobs {
				if !j.Running {
					idle = append(idle, j.Name)
				}
			}
			if len(idle) > 0 {
				add("jobs", "Background jobs", "degraded", "Not running on any server: "+strings.Join(idle, ", ")+".")
			} else {
				add("jobs", "Background jobs", "healthy", fmt.Sprintf("%d jobs are running.", len(jobs)))
			}
		}
	}

	out.Overall = "healthy"
	for _, comp := range out.Components {
		if comp.Status == "unhealthy" {
			out.Overall = "unhealthy"
			break
		}
		if comp.Status == "degraded" {
			out.Overall = "degraded"
		}
	}
	return out
}

func storageStatus(st PlatformStorage) (status, message string) {
	if st.Error != "" {
		return "unhealthy", "The object store does not answer, or its bucket cannot be listed."
	}
	if st.Kind == "object_store" {
		return "healthy", "Artifacts are stored in " + st.ObjectStore + "."
	}
	status, message = "healthy", fmt.Sprintf("Volumes: %d. Volumes that can fail without losing artifacts: %d.", len(st.Volumes), st.DiskFailuresTolerated)
	for _, v := range st.Volumes {
		switch {
		case v.Error != "":
			return "unhealthy", "The volume " + v.Path + " cannot be read."
		case v.TotalBytes == 0:
		case v.FreeBytes*100 < v.TotalBytes*criticalSpacePercent:
			return "unhealthy", fmt.Sprintf("The volume %s is almost full (%d%% free).", v.Path, v.FreeBytes*100/v.TotalBytes)
		case v.FreeBytes*100 < v.TotalBytes*lowSpacePercent:
			status, message = "degraded", fmt.Sprintf("The volume %s is running out of space (%d%% free).", v.Path, v.FreeBytes*100/v.TotalBytes)
		}
	}
	return status, message
}

// Infrastructure reports the state of every part of the installation.
func (h *PlatformHandler) Infrastructure(c *gin.Context) {
	c.JSON(http.StatusOK, h.infrastructure(c.Request.Context()))
}

// Security lists the platform administrators and the platform's protections.
func (h *PlatformHandler) Security(c *gin.Context) {
	admins, err := h.repo.Administrators(c.Request.Context())
	if err != nil {
		respondInternal(c, err, "Failed to load platform security")
		return
	}
	out := gin.H{"administrators": admins, "mfa_minimum": h.sources.MFAMinimum}
	if h.sources.RLS != nil {
		st, err := h.sources.RLS(c.Request.Context())
		if err != nil {
			respondInternal(c, err, "Failed to load platform security")
			return
		}
		out["tenant_isolation"] = gin.H{"protected": st.Protected, "unprotected": st.Unprotected, "strict": st.Strict}
	}
	c.JSON(http.StatusOK, out)
}

// AuditIntegrity recomputes every tenant's audit chain. It reads whole audit
// logs, so the screen runs it only when asked.
func (h *PlatformHandler) AuditIntegrity(c *gin.Context) {
	if h.chain == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Audit log verification is not available"})
		return
	}
	ctx := c.Request.Context()
	tenants, _, err := h.repo.Tenants(ctx, repository.TenantQuery{Sort: "name"})
	if err != nil {
		respondInternal(c, err, "Failed to verify the audit logs")
		return
	}
	type result struct {
		TenantID string   `json:"tenant_id"`
		Tenant   string   `json:"tenant"`
		Intact   bool     `json:"intact"`
		Entries  int64    `json:"entries"`
		Problems []string `json:"problems,omitempty"`
	}
	out := make([]result, 0, len(tenants))
	intact := true
	for _, t := range tenants {
		rep, err := h.chain.Verify(ctx, t.ID)
		if err != nil {
			respondInternal(c, err, "Failed to verify the audit logs")
			return
		}
		intact = intact && rep.Intact
		out = append(out, result{t.ID.String(), t.Name, rep.Intact, rep.EntriesChecked, rep.Problems})
	}
	c.JSON(http.StatusOK, gin.H{"intact": intact, "tenants": out, "verified_at": time.Now().UTC()})
}

// Users finds people in every tenant, for granting platform access.
func (h *PlatformHandler) Users(c *gin.Context) {
	search := strings.TrimSpace(c.Query("search"))
	if len([]rune(search)) < 2 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Enter at least 2 characters"})
		return
	}
	users, err := h.repo.SearchUsers(c.Request.Context(), search, intQuery(c, "limit", 10, 1, 50))
	if err != nil {
		respondInternal(c, err, "Failed to search users")
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": users})
}

// GrantAdministrator makes a person a platform administrator.
func (h *PlatformHandler) GrantAdministrator(c *gin.Context) { h.setAdministrator(c, true) }

// RevokeAdministrator removes a person's platform administrator access.
func (h *PlatformHandler) RevokeAdministrator(c *gin.Context) { h.setAdministrator(c, false) }

func (h *PlatformHandler) setAdministrator(c *gin.Context, grant bool) {
	userID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&req) // no body is a missing reason
	reason := strings.TrimSpace(req.Reason)
	if n := len([]rune(reason)); n < 10 || n > 1000 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Give a reason of 10 to 1000 characters"})
		return
	}
	actor := licenseActor(c)
	if actor.UserID == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
		return
	}
	err = h.repo.SetAdministrator(c.Request.Context(), userID, grant,
		repository.PlatformAction{ActorID: *actor.UserID, Reason: reason, IP: actor.IP, UserAgent: actor.UserAgent})
	switch {
	case errors.Is(err, repository.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
	case errors.Is(err, repository.ErrNoChange) && grant:
		c.JSON(http.StatusConflict, gin.H{"error": "This person is already a platform administrator"})
	case errors.Is(err, repository.ErrNoChange):
		c.JSON(http.StatusConflict, gin.H{"error": "This person is not a platform administrator"})
	case errors.Is(err, repository.ErrOwnAccess), errors.Is(err, repository.ErrNotEligible):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, repository.ErrAccessWithdrawn):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case err != nil:
		respondInternal(c, err, "Failed to change platform administrators")
	default:
		c.JSON(http.StatusOK, gin.H{"user_id": userID, "is_platform_admin": grant})
	}
}

// Activity lists platform-level events: administrators, licenses, tenant
// lifecycle and access to tenants' data.
func (h *PlatformHandler) Activity(c *gin.Context) {
	kind := c.Query("kind")
	if !slices.Contains([]string{"", "administrators", "license", "tenants", "access"}, kind) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "kind must be administrators, license, tenants or access"})
		return
	}
	entries, total, err := h.repo.Activity(c.Request.Context(), kind, intQuery(c, "limit", 50, 1, 200), intQuery(c, "offset", 0, 0, 1<<30))
	if err != nil {
		respondInternal(c, err, "Failed to load platform activity")
		return
	}
	c.JSON(http.StatusOK, gin.H{"entries": entries, "total": total})
}

// AuditLogs reads the audit logs of every tenant, or of one.
func (h *PlatformHandler) AuditLogs(c *gin.Context) {
	filters := &service.AuditLogFilters{Action: c.Query("action"), EventType: c.Query("event_type"), ResourceType: c.Query("resource_type"),
		Limit: intQuery(c, "limit", 50, 1, 200), Offset: intQuery(c, "offset", 0, 0, 1<<30)}
	for name, target := range map[string]*string{"tenant_id": &filters.TenantID, "user_id": &filters.UserID} {
		if v := c.Query(name); v != "" {
			if _, err := uuid.Parse(v); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": name + " is not a valid ID"})
				return
			}
			*target = v
		}
	}
	for name, target := range map[string]*time.Time{"start_date": &filters.StartTime, "end_date": &filters.EndTime} {
		if v := c.Query(name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": name + " must be a time such as 2026-01-31T00:00:00Z"})
				return
			}
			*target = t.UTC()
		}
	}
	logs, total, err := h.audit.GetAuditLogs(c.Request.Context(), filters)
	if err != nil {
		respondInternal(c, err, "Failed to retrieve audit logs")
		return
	}
	ids := []string{}
	for _, l := range logs {
		if !slices.Contains(ids, l.TenantID) {
			ids = append(ids, l.TenantID)
		}
	}
	names, err := h.repo.TenantNames(c.Request.Context(), ids)
	if err != nil {
		respondInternal(c, err, "Failed to retrieve audit logs")
		return
	}
	if logs == nil {
		logs = []*service.AuditLogEntry{}
	}
	c.JSON(http.StatusOK, gin.H{"logs": logs, "total": total, "tenant_names": names})
}
