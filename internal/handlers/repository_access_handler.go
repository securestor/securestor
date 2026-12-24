package handlers

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repoaccess"
	"github.com/securestor/securestor/internal/virtualrepo"
)

// RepositoryAccessHandler serves per-repository permissions, virtual
// repository members and the tenant's groups.
//
//	GET    /repositories/:id/permissions                  {restricted, grants}
//	PUT    /repositories/:id/permissions                  {grants: [...]} replaces all
//	DELETE /repositories/:id/permissions/:permission_id
//	GET    /repositories/:id/members                      {members, deploy_repository_id}
//	PUT    /repositories/:id/members                      {members: [ids], deploy_repository_id}
//	GET    /groups
//
// Changing permissions or members needs manage access to the repository: a
// tenant admin, an artifact admin on an unrestricted repository, or a user
// granted manage on a restricted one (repoaccess.Middleware checks it first;
// the handler checks again in case it is mounted without the middleware).
type RepositoryAccessHandler struct {
	repos       repositoryLookup
	permissions *repoaccess.Store
	virtual     *virtualrepo.Store
}

type repositoryLookup interface {
	GetByID(id uuid.UUID) (*models.Repository, error)
}

// NewRepositoryAccessHandler builds the handler.
func NewRepositoryAccessHandler(repos repositoryLookup, permissions *repoaccess.Store, virtual *virtualrepo.Store) *RepositoryAccessHandler {
	return &RepositoryAccessHandler{repos: repos, permissions: permissions, virtual: virtual}
}

// RegisterRoutes mounts the routes on /api/v1.
func (h *RepositoryAccessHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.GET("/repositories/:id/permissions", h.listPermissions)
	rg.PUT("/repositories/:id/permissions", h.replacePermissions)
	rg.DELETE("/repositories/:id/permissions/:permission_id", h.deletePermission)
	rg.GET("/repositories/:id/members", h.listMembers)
	rg.PUT("/repositories/:id/members", h.setMembers)
	rg.GET("/groups", h.listGroups)
	// Group management: tenant admins only (AccessGuard; see access_guard.go)
	rg.POST("/groups", h.createGroup)
	rg.GET("/groups/settings", h.getGroupSettings)
	rg.PUT("/groups/settings", h.setGroupSettings)
	rg.PATCH("/groups/:group_id", h.renameGroup)
	rg.DELETE("/groups/:group_id", h.deleteGroup)
	rg.GET("/groups/:group_id/members", h.listGroupMembers)
	rg.PUT("/groups/:group_id/members", h.setGroupMembers)
}

// repository resolves :id in the caller's tenant and checks the level.
func (h *RepositoryAccessHandler) repository(c *gin.Context, need repoaccess.Level) (*models.Repository, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid repository ID"})
		return nil, false
	}
	repo, err := h.repos.GetByID(id)
	if err != nil || !callerMayAccessTenant(c, repo.TenantID) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Repository not found"})
		return nil, false
	}
	if !repoaccess.Require(c, repo.ID, need) {
		return nil, false
	}
	if need == repoaccess.Manage && !callerMayManage(c, repo) {
		c.JSON(http.StatusForbidden, gin.H{"error": "You need manage access to this repository"})
		return nil, false
	}
	return repo, true
}

// callerMayManage applies the unrestricted-repository rule when the
// middleware is not mounted: tenant admins and artifact admins.
func callerMayManage(c *gin.Context, repo *models.Repository) bool {
	caller, ok := repoaccess.CallerFrom(c)
	if !ok {
		return false
	}
	if caller.TenantAdmin || repoaccess.Enforced(c) {
		return true // with the middleware, Require has decided with the grants in mind
	}
	return caller.RoleLevel >= repoaccess.Manage
}

func (h *RepositoryAccessHandler) permissionsView(c *gin.Context, repo *models.Repository) {
	grants, err := h.permissions.List(c.Request.Context(), repo.TenantID, repo.ID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	c.JSON(http.StatusOK, gin.H{"restricted": len(grants) > 0, "grants": grants})
}

func (h *RepositoryAccessHandler) listPermissions(c *gin.Context) {
	repo, ok := h.repository(c, repoaccess.Manage)
	if !ok {
		return
	}
	h.permissionsView(c, repo)
}

func (h *RepositoryAccessHandler) replacePermissions(c *gin.Context) {
	repo, ok := h.repository(c, repoaccess.Manage)
	if !ok {
		return
	}
	var body struct {
		Grants []repoaccess.GrantInput `json:"grants"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 256<<10)
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request payload"})
		return
	}
	caller, _ := repoaccess.CallerFrom(c)
	// A non-admin manager must not lock themselves out by accident
	if !caller.TenantAdmin && len(body.Grants) > 0 && !keepsManage(body.Grants, caller.UserID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Keep a manage grant for yourself, or ask a tenant admin to make this change"})
		return
	}
	if err := h.permissions.Replace(c.Request.Context(), repo.TenantID, repo.ID, caller.UserID, body.Grants); err != nil {
		if errors.Is(err, repoaccess.ErrInvalid) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		respondInternal(c, err, "")
		return
	}
	h.permissionsView(c, repo)
}

// keepsManage reports whether the list grants the user manage directly.
// (Manage through a group also works, but a direct grant is the safe check.)
func keepsManage(grants []repoaccess.GrantInput, user uuid.UUID) bool {
	for _, g := range grants {
		if g.SubjectType == "user" && g.SubjectID == user {
			if l, err := repoaccess.ParseLevel(g.Level); err == nil && l == repoaccess.Manage {
				return true
			}
		}
	}
	return false
}

func (h *RepositoryAccessHandler) deletePermission(c *gin.Context) {
	repo, ok := h.repository(c, repoaccess.Manage)
	if !ok {
		return
	}
	pid, err := uuid.Parse(c.Param("permission_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid permission ID"})
		return
	}
	found, err := h.permissions.Delete(c.Request.Context(), repo.TenantID, repo.ID, pid)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "Permission not found"})
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *RepositoryAccessHandler) listMembers(c *gin.Context) {
	repo, ok := h.repository(c, repoaccess.Read)
	if !ok {
		return
	}
	if !virtualrepo.IsVirtual(repo) {
		c.JSON(http.StatusConflict, gin.H{"error": "Repository is not a virtual repository"})
		return
	}
	members, deploy, err := h.virtual.List(c.Request.Context(), repo.TenantID, repo.ID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	// Members the caller may not see are left out
	if hidden, err := repoaccess.HiddenFor(c); err == nil && len(hidden) > 0 {
		visible := members[:0]
		for _, m := range members {
			if !hidden[m.RepositoryID] {
				visible = append(visible, m)
			}
		}
		members = visible
	}
	c.JSON(http.StatusOK, gin.H{"members": members, "deploy_repository_id": deploy})
}

func (h *RepositoryAccessHandler) setMembers(c *gin.Context) {
	repo, ok := h.repository(c, repoaccess.Manage)
	if !ok {
		return
	}
	var body struct {
		Members            []uuid.UUID `json:"members"`
		DeployRepositoryID *uuid.UUID  `json:"deploy_repository_id"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request payload"})
		return
	}
	// A manager may only add members they can read themselves
	for _, id := range body.Members {
		if !repoaccess.Require(c, id, repoaccess.Read) {
			return
		}
	}
	if body.DeployRepositoryID != nil && !repoaccess.Require(c, *body.DeployRepositoryID, repoaccess.Write) {
		return
	}
	if !h.applyMembers(c, repo, body.Members, body.DeployRepositoryID) {
		return
	}
	h.listMembers(c)
}

// applyMembers stores the members, answering the request on failure.
func (h *RepositoryAccessHandler) applyMembers(c *gin.Context, repo *models.Repository, members []uuid.UUID, deploy *uuid.UUID) bool {
	err := h.virtual.SetMembers(c.Request.Context(), repo.TenantID, repo.ID, members, deploy)
	switch {
	case err == nil:
		return true
	case errors.Is(err, virtualrepo.ErrNotVirtual):
		c.JSON(http.StatusConflict, gin.H{"error": "Repository is not a virtual repository"})
	case errors.Is(err, virtualrepo.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Repository not found"})
	case errors.Is(err, virtualrepo.ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		respondInternal(c, err, "")
	}
	return false
}

func (h *RepositoryAccessHandler) listGroups(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	groups, err := h.permissions.Groups(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	c.JSON(http.StatusOK, gin.H{"groups": groups})
}

// SetVirtualMembers is used by repository creation to store a new virtual
// repository's members; it answers the request on failure.
func (h *RepositoryAccessHandler) SetVirtualMembers(c *gin.Context, repo *models.Repository, members []uuid.UUID, deploy *uuid.UUID) bool {
	for _, id := range members {
		if !repoaccess.Require(c, id, repoaccess.Read) {
			return false
		}
	}
	return h.applyMembers(c, repo, members, deploy)
}
