package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/zones"
)

// SetZones makes new repositories get a storage zone that their tenant may use.
func (h *RepositoryHandler) SetZones(m *zones.Manager) { h.zoneFor = m.ForNewRepository }

// ZonesHandler lets a tenant choose where its files are kept. The platform
// administrator manages the zones themselves (PlatformHandler).
//
//	GET  /storage/zones           {zones}: those the tenant may use or uses
//	PUT  /storage/default-zone    {zone_id}: for new repositories
//	GET  /repositories/:id/zone   {zone, move}
//	POST /repositories/:id/zone   {zone_id, reason}: moves the repository
type ZonesHandler struct {
	zones *zones.Manager
	audit *service.AuditLogService
}

// NewZonesHandler creates the handler.
func NewZonesHandler(m *zones.Manager, audit *service.AuditLogService) *ZonesHandler {
	return &ZonesHandler{zones: m, audit: audit}
}

// RegisterRoutes registers the routes.
func (h *ZonesHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.GET("/storage/zones", h.list)
	rg.PUT("/storage/default-zone", h.setDefault)
	rg.GET("/repositories/:id/zone", h.get)
	rg.POST("/repositories/:id/zone", h.move)
}

func zoneFailed(c *gin.Context, err error) {
	var refused *zones.Refused
	switch {
	case errors.As(err, &refused):
		c.JSON(http.StatusConflict, gin.H{"error": refused.Message})
	case errors.Is(err, zones.ErrNoRepository):
		c.JSON(http.StatusNotFound, gin.H{"error": "repository not found"})
	case errors.Is(err, zones.ErrNoZone):
		c.JSON(http.StatusNotFound, gin.H{"error": "storage zone not found"})
	default:
		respondInternal(c, err, "The storage zones could not be read or changed. The server's log has the details.")
	}
}

// zoneAudit records what was changed, and why. The request itself is recorded
// for every route, but without its content.
func zoneAudit(c *gin.Context, audit *service.AuditLogService, tenantID uuid.UUID, kind string, id uuid.UUID, action, was, is string, more map[string]any) {
	if audit == nil {
		return
	}
	e := &service.AuditLogEntry{TenantID: tenantID.String(), EventType: "storage_zones", ResourceType: kind, ResourceID: id.String(),
		Action: action, OldValue: was, NewValue: is, IPAddress: c.ClientIP(), UserAgent: c.GetHeader("User-Agent"), Success: true, Metadata: more}
	if v, ok := c.Get("user_id"); ok {
		if uid, ok := v.(uuid.UUID); ok && uid != uuid.Nil {
			s := uid.String()
			e.UserID = &s
		}
	}
	ctx := context.WithoutCancel(c.Request.Context())
	if err := audit.LogEvent(ctx, e); err != nil {
		slog.ErrorContext(ctx, "audit event record failed", "component", "audit", "action", action, "error", err)
	}
}

func (h *ZonesHandler) list(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	list, err := h.zones.Choices(c.Request.Context(), tenantID)
	if err != nil {
		zoneFailed(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"zones": list})
}

func (h *ZonesHandler) setDefault(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	var req struct {
		ZoneID uuid.UUID `json:"zone_id" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "zone_id must be the ID of a storage zone"})
		return
	}
	if err := h.zones.SetTenantDefault(c.Request.Context(), tenantID, req.ZoneID); err != nil {
		zoneFailed(c, err)
		return
	}
	zoneAudit(c, h.audit, tenantID, "tenant", tenantID, "default_storage_zone_changed", "", req.ZoneID.String(), nil)
	h.list(c)
}

func (h *ZonesHandler) get(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	id, ok := pathID(c, "id", "repository not found")
	if !ok {
		return
	}
	h.answer(c, tenantID, id)
}

func (h *ZonesHandler) answer(c *gin.Context, tenantID, id uuid.UUID) {
	z, err := h.zones.OfRepository(c.Request.Context(), tenantID, id)
	if err != nil {
		zoneFailed(c, err)
		return
	}
	c.JSON(http.StatusOK, z)
}

func (h *ZonesHandler) move(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	id, ok := pathID(c, "id", "repository not found")
	if !ok {
		return
	}
	var req struct {
		ZoneID uuid.UUID `json:"zone_id" binding:"required"`
		Reason string    `json:"reason" binding:"max=1000"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "zone_id must be the ID of a storage zone, and the reason at most 1000 characters long"})
		return
	}
	from, to, err := h.zones.MoveRepository(c.Request.Context(), tenantID, id, req.ZoneID,
		zones.Actor{Name: c.GetString("username"), Platform: c.GetBool("is_super_admin"), Reason: req.Reason})
	if err != nil {
		zoneFailed(c, err)
		return
	}
	more := map[string]any{}
	if req.Reason != "" {
		more["reason"] = req.Reason
	}
	zoneAudit(c, h.audit, tenantID, "repository", id, "repository_zone_changed", from, to, more)
	h.answer(c, tenantID, id)
}

// the platform administrator

type zoneRequest struct {
	Name        *string         `json:"name"`
	Description *string         `json:"description" binding:"omitempty,max=1000"`
	Kind        string          `json:"kind"` // disk, folder, object_store
	Confined    *bool           `json:"confined"`
	Online      *bool           `json:"online_lookups"`
	SameFile    *string         `json:"same_file"` // allow, warn, block
	InBackup    *bool           `json:"in_backup"`
	Folder      string          `json:"folder"` // the name of an approved folder
	Location    *string         `json:"location"`
	AllTenants  *bool           `json:"all_tenants"`
	TenantIDs   *[]uuid.UUID    `json:"tenant_ids"`
	Provider    *string         `json:"provider" binding:"omitempty,max=40"`
	Connection  *storageRequest `json:"connection"`
	KeepKeys    bool            `json:"keep_keys"`
	Reason      string          `json:"reason" binding:"max=1000"`
}

func bindZone(c *gin.Context) (zoneRequest, zones.Input, bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 256<<10)
	var req zoneRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
		return req, zones.Input{}, false
	}
	in := zones.Input{Name: req.Name, Description: req.Description, Kind: req.Kind, Confined: req.Confined, AllTenants: req.AllTenants,
		Online: req.Online, SameFile: req.SameFile, InBackup: req.InBackup, Folder: req.Folder, Location: req.Location,
		TenantIDs: req.TenantIDs, Provider: req.Provider, KeepKeys: req.KeepKeys, Reason: req.Reason, By: c.GetString("username")}
	if req.Connection != nil {
		check := req.Connection.check()
		in.Connection = &check
	}
	return req, in, true
}

// ListZones describes the zones, the moves between them, and whether zones in
// object stores can be added.
func (h *PlatformHandler) ListZones(c *gin.Context) {
	ctx, m := c.Request.Context(), h.sources.Zones
	list, err := m.List(ctx)
	if err != nil {
		zoneFailed(c, err)
		return
	}
	moves, err := m.Moves(ctx, uuid.Nil, uuid.Nil, 50)
	if err != nil {
		zoneFailed(c, err)
		return
	}
	hosts, err := m.ServersNotReady(ctx)
	if err != nil {
		zoneFailed(c, err)
		return
	}
	folders, err := m.ListFolders(ctx)
	if err != nil {
		zoneFailed(c, err)
		return
	}
	place, err := m.BackupPlace(ctx)
	if err != nil {
		zoneFailed(c, err)
		return
	}
	nodes, err := m.Nodes(ctx)
	if err != nil {
		zoneFailed(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"nodes": nodes, "copies_allowed": h.copiesAllowed(), "zones": list, "moves": moves, "master_key": h.sources.MasterKey, "no_object_stores": m.NoObjectStores,
		"disk_available": m.Disk != nil, "servers_not_ready": hosts, "folders": folders, "backups": h.sources.BlobBackups, "backup_place": place})
}

// StateBackupPlace records where the administrator says that the backups are.
func (h *PlatformHandler) StateBackupPlace(c *gin.Context) {
	var req struct {
		Statement string `json:"statement" binding:"required,max=500"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Enter where the backup folder is, in up to 500 characters."})
		return
	}
	m := h.sources.Zones
	was, err := m.BackupPlace(c.Request.Context())
	if err == nil {
		err = m.StateBackupPlace(c.Request.Context(), req.Statement, c.GetString("username"))
	}
	if err != nil {
		zoneFailed(c, err)
		return
	}
	old := ""
	if was != nil {
		old = was.Text
	}
	zoneAudit(c, h.audit, h.callerTenant(c), "backup", uuid.Nil, "backup_place_stated", old, req.Statement, nil)
	c.Status(http.StatusNoContent)
}

// CheckZone tests a connection for a zone, with an upload in several parts.
// Nothing is saved, and the answer never repeats a secret.
func (h *PlatformHandler) CheckZone(c *gin.Context) {
	_, in, ok := bindZone(c)
	if !ok {
		return
	}
	if in.Connection == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Enter the connection"})
		return
	}
	res, err := h.sources.Zones.Check(c.Request.Context(), *in.Connection)
	if err != nil {
		zoneFailed(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"result": res})
}

func (h *PlatformHandler) callerTenant(c *gin.Context) uuid.UUID {
	v, _ := c.Get("tenant_id")
	id, _ := v.(uuid.UUID)
	return id
}

// CreateZone tests a connection and saves the zone. When the test fails the
// answer has the result and no ID.
func (h *PlatformHandler) CreateZone(c *gin.Context) {
	req, in, ok := bindZone(c)
	if !ok {
		return
	}
	id, res, err := h.sources.Zones.Create(c.Request.Context(), in)
	if err != nil {
		zoneFailed(c, err)
		return
	}
	if res != nil && !res.OK {
		c.JSON(http.StatusOK, gin.H{"result": res})
		return
	}
	zoneAudit(c, h.audit, h.callerTenant(c), "storage_zone", id, "storage_zone_created", "", *req.Name, map[string]any{"kind": req.Kind, "confined": in.Confined != nil && *in.Confined})
	c.JSON(http.StatusCreated, gin.H{"id": id, "result": res})
}

func zoneID(c *gin.Context) (uuid.UUID, bool) { return pathID(c, "zone_id", "storage zone not found") }

// UpdateZone changes a zone.
func (h *PlatformHandler) UpdateZone(c *gin.Context) {
	id, ok := zoneID(c)
	if !ok {
		return
	}
	_, in, ok := bindZone(c)
	if !ok {
		return
	}
	change, res, err := h.sources.Zones.Update(c.Request.Context(), id, in)
	if err != nil {
		zoneFailed(c, err)
		return
	}
	if change == nil {
		c.JSON(http.StatusOK, gin.H{"saved": false, "result": res})
		return
	}
	action := "storage_zone_changed"
	if change.Was.Confined && !change.Is.Confined {
		action = "storage_zone_opened"
	} else if !change.Was.Confined && change.Is.Confined {
		action = "storage_zone_confined"
	}
	zoneAudit(c, h.audit, h.callerTenant(c), "storage_zone", id, action, change.Was.Name, change.Is.Name,
		map[string]any{"confined": change.Is.Confined, "online_lookups": change.Is.Online, "same_file": change.Is.SameFile, "in_backup": change.Is.InBackup,
			"location": change.Is.Settings.Location, "all_tenants": change.Is.AllTenants, "connection_changed": in.Connection != nil, "reason": in.Reason})
	c.JSON(http.StatusOK, gin.H{"saved": true, "result": res})
}

// DeleteZone removes a zone that nothing uses.
func (h *PlatformHandler) DeleteZone(c *gin.Context) {
	id, ok := zoneID(c)
	if !ok {
		return
	}
	z, err := h.sources.Zones.DeleteZone(c.Request.Context(), id)
	if err != nil {
		zoneFailed(c, err)
		return
	}
	zoneAudit(c, h.audit, h.callerTenant(c), "storage_zone", id, "storage_zone_deleted", z.Name, "", nil)
	c.Status(http.StatusNoContent)
}
