package handlers

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/repoaccess"
)

// Local groups, for granting repository access to several people at once.
// Groups provisioned over SCIM are read-only here (repoaccess.ErrGroupManaged).

type groupBody struct {
	DisplayName string      `json:"display_name"`
	MemberIDs   []uuid.UUID `json:"member_ids"`
}

func (h *RepositoryAccessHandler) createGroup(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	var body groupBody
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 512<<10)
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request payload"})
		return
	}
	g, err := h.permissions.CreateGroup(c.Request.Context(), tenantID, body.DisplayName, body.MemberIDs)
	if err != nil {
		respondGroupError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"group": g})
}

func (h *RepositoryAccessHandler) renameGroup(c *gin.Context) {
	tenantID, groupID, ok := groupTarget(c)
	if !ok {
		return
	}
	var body groupBody
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request payload"})
		return
	}
	if err := h.permissions.RenameGroup(c.Request.Context(), tenantID, groupID, body.DisplayName); err != nil {
		respondGroupError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *RepositoryAccessHandler) deleteGroup(c *gin.Context) {
	tenantID, groupID, ok := groupTarget(c)
	if !ok {
		return
	}
	if err := h.permissions.DeleteGroup(c.Request.Context(), tenantID, groupID); err != nil {
		respondGroupError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *RepositoryAccessHandler) listGroupMembers(c *gin.Context) {
	tenantID, groupID, ok := groupTarget(c)
	if !ok {
		return
	}
	members, err := h.permissions.GroupMembers(c.Request.Context(), tenantID, groupID)
	if err != nil {
		respondGroupError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"members": members})
}

func (h *RepositoryAccessHandler) setGroupMembers(c *gin.Context) {
	tenantID, groupID, ok := groupTarget(c)
	if !ok {
		return
	}
	var body struct {
		UserIDs []uuid.UUID `json:"user_ids"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 512<<10)
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request payload"})
		return
	}
	n, err := h.permissions.SetGroupMembers(c.Request.Context(), tenantID, groupID, body.UserIDs)
	if err != nil {
		respondGroupError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"member_count": n})
}

func (h *RepositoryAccessHandler) getGroupSettings(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	gs, err := h.permissions.GroupSettings(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	c.JSON(http.StatusOK, gs)
}

// setGroupSettings stores who may manage groups (tenant admins only).
func (h *RepositoryAccessHandler) setGroupSettings(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	var body struct {
		LocalGroups  string `json:"local_groups"`
		SSOGroupSync *bool  `json:"sso_group_sync"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4<<10)
	if err := c.ShouldBindJSON(&body); err != nil || body.SSOGroupSync == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "local_groups and sso_group_sync are required"})
		return
	}
	actor, _ := c.Get("user_id")
	actorID, _ := actor.(uuid.UUID)
	gs, err := h.permissions.SetGroupSettings(c.Request.Context(), tenantID, actorID, body.LocalGroups, *body.SSOGroupSync)
	if err != nil {
		respondGroupError(c, err)
		return
	}
	c.JSON(http.StatusOK, gs)
}

// groupTarget reads the caller's tenant and :group_id, or answers.
func groupTarget(c *gin.Context) (uuid.UUID, uuid.UUID, bool) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return uuid.Nil, uuid.Nil, false
	}
	groupID, err := uuid.Parse(c.Param("group_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid group ID"})
		return uuid.Nil, uuid.Nil, false
	}
	return tenantID, groupID, true
}

// respondGroupError maps store errors to responses. Validation messages are
// fixed strings written for users; anything else is logged, not returned.
func respondGroupError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, repoaccess.ErrGroupNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Group not found"})
	case errors.Is(err, repoaccess.ErrGroupManaged):
		c.JSON(http.StatusConflict, gin.H{"error": repoaccess.ErrGroupManaged.Error(), "code": "group_managed_by_idp"})
	case errors.Is(err, repoaccess.ErrGroupSynced):
		c.JSON(http.StatusConflict, gin.H{"error": repoaccess.ErrGroupSynced.Error(), "code": "group_synced_at_sign_in"})
	case errors.Is(err, repoaccess.ErrLocalGroupsOff):
		c.JSON(http.StatusConflict, gin.H{"error": repoaccess.ErrLocalGroupsOff.Error(), "code": "local_groups_off"})
	case errors.Is(err, repoaccess.ErrGroupName), errors.Is(err, repoaccess.ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		respondInternal(c, err, "")
	}
}
