package handlers

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/service"
)

// UserManagementHandler handles user management API endpoints using Gin
type UserManagementHandler struct {
	userService     *service.UserManagementService
	passwordService *service.PasswordService
	emailService    *service.EmailService
	notifier        *service.Notifier
}

// SetNotifier emails users when an administrator changes their account.
func (h *UserManagementHandler) SetNotifier(n *service.Notifier) { h.notifier = n }

// NewUserManagementHandler creates a new Gin-based user management handler
func NewUserManagementHandler(
	userService *service.UserManagementService,
	passwordService *service.PasswordService,
	emailService *service.EmailService,
) *UserManagementHandler {
	return &UserManagementHandler{
		userService:     userService,
		passwordService: passwordService,
		emailService:    emailService,
	}
}

// RegisterRoutes registers user management routes
func (h *UserManagementHandler) RegisterRoutes(rg *gin.RouterGroup) {
	// Core user CRUD operations
	rg.GET("/users", h.GetUsers)
	rg.POST("/users", h.CreateUser)
	rg.GET("/users/:id", h.GetUser)
	rg.PUT("/users/:id", h.UpdateUser)
	rg.PATCH("/users/:id", h.UpdateUser)
	rg.DELETE("/users/:id", h.DeleteUser)
	rg.POST("/users/:id/sessions/revoke", h.RevokeUserSessions)

	// Simple roles endpoint for dropdowns
	rg.GET("/users/roles", h.GetSimpleRoles)

	// User role management
	rg.GET("/users/:id/roles", h.GetUserRoles)
	rg.POST("/users/:id/roles", h.AssignUserRole)
	rg.DELETE("/users/:id/roles/:roleId", h.RemoveUserRole)

	// User invitations
	rg.POST("/users/invite", h.InviteUser)
	rg.GET("/users/invites", h.GetUserInvites)
	rg.POST("/users/invites/:id/resend", h.ResendInvite)
	rg.POST("/users/invites/:id/cancel", h.CancelInvite)
	rg.GET("/users/invites/:id/logs", h.GetInviteEmailLogs)
	rg.GET("/users/invite-statistics", h.GetInviteStatistics)
}

// callerTenant returns the caller's tenant and whether they are a platform admin.
func callerTenant(c *gin.Context) (uuid.UUID, bool, bool) {
	v, ok := c.Get("tenant_id")
	tenantID, isUUID := v.(uuid.UUID)
	if !ok || !isUUID {
		return uuid.Nil, false, false
	}
	super, _ := c.Get("is_super_admin")
	isSuper, _ := super.(bool)
	return tenantID, isSuper, true
}

// platformAdminProtected: a tenant administrator must not be able to remove
// a platform administrator, let alone the last one.
const platformAdminProtected = "This person is a platform administrator. A platform administrator must remove that access first."

// userInCallerTenant loads a user and answers 404 if it belongs to another
// tenant (platform admins excepted), so user IDs cannot be probed.
func (h *UserManagementHandler) userInCallerTenant(c *gin.Context, userID uuid.UUID) (*models.User, bool) {
	tenantID, isSuper, ok := callerTenant(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return nil, false
	}
	user, err := h.userService.GetUserByID(c.Request.Context(), userID)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
			return nil, false
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get user"})
		return nil, false
	}
	if user.TenantID != tenantID && !isSuper {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return nil, false
	}
	return user, true
}

// GetUsers handles GET /users - List users with filtering
func (h *UserManagementHandler) GetUsers(c *gin.Context) {
	// Parse query parameters for filtering
	filter := &service.UserFilter{
		Search:    c.Query("search"),
		SortBy:    c.Query("sort_by"),
		SortOrder: c.Query("sort_order"),
	}

	// Parse pagination
	if limitStr := c.Query("limit"); limitStr != "" {
		if limit, err := strconv.Atoi(limitStr); err == nil {
			filter.Limit = limit
		}
	} else {
		filter.Limit = 50 // Default limit
	}

	if offsetStr := c.Query("offset"); offsetStr != "" {
		if offset, err := strconv.Atoi(offsetStr); err == nil {
			filter.Offset = offset
		}
	}

	// Parse boolean filters
	if isActiveStr := c.Query("is_active"); isActiveStr != "" {
		if isActive, err := strconv.ParseBool(isActiveStr); err == nil {
			filter.IsActive = &isActive
		}
	}

	if roleIDStr := c.Query("role_id"); roleIDStr != "" {
		roleID, err := uuid.Parse(roleIDStr)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "role_id is not a valid ID"})
			return
		}
		filter.RoleID = &roleID
	}

	// Always the caller's tenant; platform admins may ask for another one
	tenantID, isSuper, ok := callerTenant(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	if requested, err := uuid.Parse(c.Query("tenant_id")); err == nil && isSuper {
		tenantID = requested
	}
	filter.TenantID = &tenantID

	// Get users
	users, totalCount, err := h.userService.GetUsers(c.Request.Context(), filter)
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "list users failed", "error", err) // detail stays in the log, not the response
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get users"})
		return
	}

	if !middleware.CallerIsAdmin(c) {
		for i, u := range users {
			users[i] = colleague(u)
		}
	}

	// Prepare response
	c.JSON(http.StatusOK, gin.H{
		"users":       users,
		"total_count": totalCount,
		"limit":       filter.Limit,
		"offset":      filter.Offset,
	})
}

// GetUser handles GET /users/:id - Get user by ID
func (h *UserManagementHandler) GetUser(c *gin.Context) {
	userID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}

	user, ok := h.userInCallerTenant(c, userID)
	if !ok {
		return
	}

	if caller, _ := c.Get("user_id"); caller != user.ID && !middleware.CallerIsAdmin(c) {
		user = colleague(user)
	}
	c.JSON(http.StatusOK, user)
}

// colleague is what users who are not administrators see of others: enough
// to choose someone to grant access to, not their roles or last sign-in.
func colleague(u *models.User) *models.User {
	return &models.User{ID: u.ID, TenantID: u.TenantID, Username: u.Username, Email: u.Email,
		FirstName: u.FirstName, LastName: u.LastName, DisplayName: u.DisplayName, IsActive: u.IsActive}
}

// CreateUser handles POST /users - Create new user
func (h *UserManagementHandler) CreateUser(c *gin.Context) {
	// Get tenant ID from context
	tenantIDVal, exists := c.Get("tenant_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	tenantID, ok := tenantIDVal.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid tenant context"})
		return
	}

	var user models.User
	if err := c.ShouldBindJSON(&user); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	// Basic validation
	if user.Username == "" || user.Email == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Username and email are required"})
		return
	}

	// Set tenant ID and defaults
	user.TenantID = tenantID
	user.IsActive = true
	user.IsEmailVerified = false

	createdUser, err := h.userService.CreateUser(c.Request.Context(), &user)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate key") {
			c.JSON(http.StatusConflict, gin.H{"error": "Username or email already exists"})
			return
		}
		respondInternal(c, err, "Failed to create user")
		return
	}

	c.JSON(http.StatusCreated, createdUser)
}

// UpdateUser handles PUT/PATCH /users/:id - Update user
func (h *UserManagementHandler) UpdateUser(c *gin.Context) {
	userID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}

	var updates map[string]interface{}
	if err := c.ShouldBindJSON(&updates); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	// Ignore read-only fields the UI sends back with the user object
	for _, f := range []string{"id", "user_id", "created_at", "updated_at", "last_login_at", "roles", "permissions", "username", "tenant_id", "is_email_verified", "is_super_admin"} {
		if v, present := updates[f]; present {
			if f == "is_super_admin" && v == true {
				c.JSON(http.StatusForbidden, gin.H{"error": "Platform administrator access cannot be granted here"})
				return
			}
			delete(updates, f)
		}
	}

	target, ok := h.userInCallerTenant(c, userID)
	if !ok {
		return
	}

	// With their address a tenant administrator could reset their password
	if _, callerIsPlatformAdmin, _ := callerTenant(c); target.IsSuperAdmin && !callerIsPlatformAdmin {
		c.JSON(http.StatusForbidden, gin.H{"error": "This person is a platform administrator. Only platform administrators can change this account."})
		return
	}

	if active, present := updates["is_active"]; present && active == false && target.IsSuperAdmin && target.IsActive {
		c.JSON(http.StatusConflict, gin.H{"error": platformAdminProtected})
		return
	}

	updatedUser, err := h.userService.UpdateUserInTenant(c.Request.Context(), target.TenantID, userID, updates)
	if err == nil {
		if active, present := updates["is_active"]; present && active == false {
			// A deactivated user is signed out everywhere at once
			if rerr := h.userService.RevokeSessions(c.Request.Context(), userID); rerr == nil {
				middleware.CurrentSessions().Forget(userID)
			}
			h.notifier.AccountDeactivated(c.Request.Context(), userID)
		}
	}
	if err != nil {
		if errors.Is(err, service.ErrFieldNotUpdatable) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if strings.Contains(err.Error(), "not found") {
			c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
			return
		}
		respondInternal(c, err, "Failed to update user")
		return
	}

	c.JSON(http.StatusOK, updatedUser)
}

// DeleteUser handles DELETE /users/:id - Delete user
func (h *UserManagementHandler) DeleteUser(c *gin.Context) {
	userID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}

	target, ok := h.userInCallerTenant(c, userID)
	if !ok {
		return
	}
	if callerID, _ := c.Get("user_id"); callerID == userID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "You cannot delete your own account"})
		return
	}
	if target.IsSuperAdmin {
		c.JSON(http.StatusConflict, gin.H{"error": platformAdminProtected})
		return
	}

	if err := h.userService.RevokeSessions(c.Request.Context(), userID); err == nil {
		middleware.CurrentSessions().Forget(userID)
	}

	if err := h.userService.DeleteUser(c.Request.Context(), userID); err != nil {
		if strings.Contains(err.Error(), "not found") {
			c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
			return
		}
		respondInternal(c, err, "Failed to delete user")
		return
	}

	c.Status(http.StatusNoContent)
}

// RevokeUserSessions handles POST /users/:id/sessions/revoke: an admin signs
// a user out of every session (for example after a lost laptop).
func (h *UserManagementHandler) RevokeUserSessions(c *gin.Context) {
	userID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}
	if _, ok := h.userInCallerTenant(c, userID); !ok {
		return
	}
	if err := h.userService.RevokeSessions(c.Request.Context(), userID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to revoke sessions"})
		return
	}
	middleware.CurrentSessions().Forget(userID)
	h.notifier.SessionsRevoked(c.Request.Context(), userID, true)
	c.JSON(http.StatusOK, gin.H{"message": "All sessions of the user were signed out"})
}

// GetSimpleRoles handles GET /users/roles - Get roles list for dropdowns
func (h *UserManagementHandler) GetSimpleRoles(c *gin.Context) {
	tenantID, _, ok := callerTenant(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
		return
	}
	roles, err := h.userService.GetRoles(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "Failed to get roles")
		return
	}

	c.JSON(http.StatusOK, gin.H{"roles": roles})
}

// GetUserRoles handles GET /users/:id/roles - Get user's assigned roles
func (h *UserManagementHandler) GetUserRoles(c *gin.Context) {
	_, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}

	// Note: getUserRoles is unexported, so we need to use an alternative approach
	// For now, return a placeholder response
	c.JSON(http.StatusOK, gin.H{"roles": []interface{}{}, "message": "getUserRoles is unexported - needs service refactoring"})
}

// AssignUserRole handles POST /users/:id/roles - Assign role to user
func (h *UserManagementHandler) AssignUserRole(c *gin.Context) {
	userID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}

	type AssignRoleRequest struct {
		RoleID uuid.UUID `json:"role_id" binding:"required"`
		// tenant_id in the body is ignored: the role is assigned in the user's own tenant
	}

	var req AssignRoleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	target, ok := h.userInCallerTenant(c, userID)
	if !ok {
		return
	}
	assignable, err := h.userService.RoleAssignableInTenant(c.Request.Context(), req.RoleID, target.TenantID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to check role"})
		return
	}
	if !assignable {
		c.JSON(http.StatusNotFound, gin.H{"error": "Role not found"})
		return
	}

	if err := h.userService.AssignUserRole(c.Request.Context(), userID, req.RoleID, target.TenantID); err != nil {
		if strings.Contains(err.Error(), "not found") {
			c.JSON(http.StatusNotFound, gin.H{"error": "User or role not found"})
			return
		}
		respondInternal(c, err, "Failed to assign role")
		return
	}

	h.notifier.RoleChanged(c.Request.Context(), userID, "a role was added")
	c.JSON(http.StatusOK, gin.H{"message": "Role assigned successfully"})
}

// RemoveUserRole handles DELETE /users/:id/roles/:roleId - Remove role from user
func (h *UserManagementHandler) RemoveUserRole(c *gin.Context) {
	userID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}

	roleID, err := uuid.Parse(c.Param("roleId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid role ID"})
		return
	}

	if _, ok := h.userInCallerTenant(c, userID); !ok {
		return
	}

	if err := h.userService.RemoveUserRole(c.Request.Context(), userID, roleID); err != nil {
		if strings.Contains(err.Error(), "not found") {
			c.JSON(http.StatusNotFound, gin.H{"error": "User or role assignment not found"})
			return
		}
		respondInternal(c, err, "Failed to remove role")
		return
	}

	h.notifier.RoleChanged(c.Request.Context(), userID, "a role was removed")
	c.Status(http.StatusNoContent)
}

// InviteUser handles POST /users/invite - Send user invitation
func (h *UserManagementHandler) InviteUser(c *gin.Context) {
	type InviteRequest struct {
		Email     string   `json:"email" binding:"required,email"`
		FirstName *string  `json:"first_name,omitempty"`
		LastName  *string  `json:"last_name,omitempty"`
		RoleIDs   []string `json:"role_ids"`
		// invited_by and tenant_id in the body are ignored: the invite is
		// always made by the caller, in the caller's own tenant.
	}

	var req InviteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	tenantID, _, ok := callerTenant(c)
	uid, _ := c.Get("user_id")
	invitedBy, isUUID := uid.(uuid.UUID)
	if !ok || !isUUID {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
		return
	}

	var roleUUIDs []uuid.UUID
	for _, roleIDStr := range req.RoleIDs {
		roleID, err := uuid.Parse(roleIDStr)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("Invalid role ID: %s", roleIDStr)})
			return
		}
		roleUUIDs = append(roleUUIDs, roleID)
	}

	invite, err := h.userService.InviteUser(c.Request.Context(), req.Email, req.FirstName, req.LastName, roleUUIDs, invitedBy, tenantID)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrInviteRoleNotAssignable):
			c.JSON(http.StatusBadRequest, gin.H{"error": "One of the roles does not exist in this tenant"})
		case strings.Contains(err.Error(), "already exists") || strings.Contains(err.Error(), "duplicate"):
			c.JSON(http.StatusConflict, gin.H{"error": "User already exists or invite pending"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to invite user"})
		}
		return
	}

	// The invitation is saved either way; say whether the email went out so
	// the administrator is not told "sent" when it was not.
	emailSent := invite.EmailStatus == "sent"
	message := "Invitation sent to " + invite.Email
	problem := ""
	if !emailSent {
		message = "Invitation saved, but the email was not sent"
		if invite.EmailErrorMessage != nil {
			problem = *invite.EmailErrorMessage
		}
	}
	c.JSON(http.StatusCreated, gin.H{
		"message":       message,
		"invite":        invite,
		"email_sent":    emailSent,
		"email_problem": problem,
	})
}

// inviteCaller returns the caller's tenant and user, or answers 401.
func inviteCaller(c *gin.Context) (uuid.UUID, uuid.UUID, bool) {
	tenantID, _, ok := callerTenant(c)
	uid, _ := c.Get("user_id")
	userID, isUUID := uid.(uuid.UUID)
	if !ok || !isUUID {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
		return uuid.Nil, uuid.Nil, false
	}
	return tenantID, userID, true
}

// GetUserInvites handles GET /users/invites - List pending invitations
func (h *UserManagementHandler) GetUserInvites(c *gin.Context) {
	// Parse query parameters
	includeExpired := false
	if expiredStr := c.Query("include_expired"); expiredStr != "" {
		if expired, err := strconv.ParseBool(expiredStr); err == nil {
			includeExpired = expired
		}
	}

	tenantID, _, ok := inviteCaller(c)
	if !ok {
		return
	}
	invites, err := h.userService.GetUserInvites(c.Request.Context(), tenantID, includeExpired)
	if err != nil {
		respondInternal(c, err, "Failed to get invites")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"invites":     invites,
		"total_count": len(invites),
	})
}

// ResendInvite handles POST /users/invites/:id/resend - Resend invitation email
func (h *UserManagementHandler) ResendInvite(c *gin.Context) {
	inviteIDstr := c.Param("id")
	inviteID, err := uuid.Parse(inviteIDstr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid invite ID"})
		return
	}

	tenantID, sentBy, ok := inviteCaller(c)
	if !ok {
		return
	}

	err = h.userService.ResendInvite(c.Request.Context(), tenantID, inviteID, sentBy)
	if err != nil {
		if err.Error() == "invite not found" {
			c.JSON(http.StatusNotFound, gin.H{"error": "Invite not found"})
			return
		}
		if err.Error() == "invite already accepted" {
			c.JSON(http.StatusConflict, gin.H{"error": "Invite has already been accepted"})
			return
		}
		if err.Error() == "invite has been cancelled" {
			c.JSON(http.StatusConflict, gin.H{"error": "Invite has been cancelled"})
			return
		}
		if err.Error() == "invite has expired" {
			c.JSON(http.StatusGone, gin.H{"error": "Invite has expired"})
			return
		}
		if strings.Contains(err.Error(), "maximum resend limit") {
			c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
			return
		}
		if strings.Contains(err.Error(), "failed to resend invitation email") || errors.Is(err, service.ErrEmailNotConfigured) {
			status := http.StatusBadGateway
			if errors.Is(err, service.ErrEmailNotConfigured) {
				status = http.StatusServiceUnavailable
			}
			c.JSON(status, gin.H{"error": service.InviteEmailProblem(err)})
			return
		}
		respondInternal(c, err, "Failed to resend invite")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Invitation email resent successfully",
	})
}

// CancelInvite handles POST /users/invites/:id/cancel - Cancel a pending invitation
func (h *UserManagementHandler) CancelInvite(c *gin.Context) {
	inviteIDstr := c.Param("id")
	inviteID, err := uuid.Parse(inviteIDstr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid invite ID"})
		return
	}

	tenantID, cancelledBy, ok := inviteCaller(c)
	if !ok {
		return
	}

	err = h.userService.CancelInvite(c.Request.Context(), tenantID, inviteID, cancelledBy)
	if err != nil {
		if err.Error() == "invite not found" {
			c.JSON(http.StatusNotFound, gin.H{"error": "Invite not found"})
			return
		}
		if strings.Contains(err.Error(), "cannot cancel accepted invite") {
			c.JSON(http.StatusConflict, gin.H{"error": "Cannot cancel an accepted invite"})
			return
		}
		if strings.Contains(err.Error(), "already cancelled") {
			c.JSON(http.StatusConflict, gin.H{"error": "Invite is already cancelled"})
			return
		}
		respondInternal(c, err, "Failed to cancel invite")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Invitation cancelled successfully",
	})
}

// GetInviteEmailLogs handles GET /users/invites/:id/logs - Get email delivery logs for an invitation
func (h *UserManagementHandler) GetInviteEmailLogs(c *gin.Context) {
	inviteIDstr := c.Param("id")
	inviteID, err := uuid.Parse(inviteIDstr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid invite ID"})
		return
	}

	tenantID, _, ok := inviteCaller(c)
	if !ok {
		return
	}
	logs, err := h.userService.GetInviteEmailLogs(c.Request.Context(), tenantID, inviteID)
	if err != nil {
		respondInternal(c, err, "Failed to get email logs")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"invite_id": inviteID,
		"logs":      logs,
		"count":     len(logs),
	})
}

// GetInviteStatistics handles GET /users/invite-statistics - Get comprehensive invite statistics
func (h *UserManagementHandler) GetInviteStatistics(c *gin.Context) {
	// Always the caller's own tenant (a tenant_id query parameter is ignored)
	tenantID, _, ok := inviteCaller(c)
	if !ok {
		return
	}

	stats, err := h.userService.GetInviteStatistics(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "Failed to get invite statistics")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"tenant_id":  tenantID,
		"statistics": stats,
	})
}

// RegisterPublicInviteRoutes mounts the invitee's endpoints (no session):
//
//	POST /api/auth/invites/preview {token}           -> email, tenant, expiry
//	POST /api/auth/invites/accept  {token, username, password, first_name, last_name}
//
// The token travels in the body, never in a URL, so it stays out of access logs.
func (h *UserManagementHandler) RegisterPublicInviteRoutes(rg *gin.RouterGroup) {
	rg.POST("/invites/preview", h.PreviewInvite)
	rg.POST("/invites/accept", h.AcceptInvite)
}

// PreviewInvite handles POST /api/auth/invites/preview.
func (h *UserManagementHandler) PreviewInvite(c *gin.Context) {
	var req struct {
		Token string `json:"token" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "token is required"})
		return
	}
	p, err := h.userService.PreviewInvite(c.Request.Context(), req.Token)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "This invitation is invalid, expired or was cancelled"})
		return
	}
	c.JSON(http.StatusOK, p)
}

// AcceptInvite handles POST /api/auth/invites/accept: creates the account
// with the invited roles, in the inviting tenant.
func (h *UserManagementHandler) AcceptInvite(c *gin.Context) {
	var req struct {
		Token     string `json:"token" binding:"required"`
		Username  string `json:"username" binding:"required"`
		Password  string `json:"password" binding:"required"`
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "token, username and password are required"})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if !validInviteUsername(req.Username) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Username must be 3-64 characters: letters, digits, dot, dash or underscore"})
		return
	}
	if h.passwordService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Password service unavailable"})
		return
	}
	if err := h.passwordService.ValidatePassword(req.Password); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	invite, err := h.userService.PreviewInvite(c.Request.Context(), req.Token)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "This invitation is invalid, expired or was cancelled"})
		return
	}
	if err := checkTenantPassword(c.Request.Context(), invite.TenantID, req.Password); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	hash, err := h.passwordService.HashPassword(req.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to process password"})
		return
	}
	user, err := h.userService.AcceptInvite(c.Request.Context(), req.Token, req.Username, hash)
	switch {
	case errors.Is(err, service.ErrInviteInvalid):
		c.JSON(http.StatusNotFound, gin.H{"error": "This invitation is invalid, expired or was cancelled"})
		return
	case errors.Is(err, service.ErrUsernameTaken):
		c.JSON(http.StatusConflict, gin.H{"error": "That username is already taken"})
		return
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to accept the invitation"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"message": "Account created. You can sign in now.", "username": user.Username})
}

func validInviteUsername(u string) bool {
	if len(u) < 3 || len(u) > 64 {
		return false
	}
	for _, r := range u {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// Removed duplicate getUserIDFromContext - it already exists in mfa_handler.go
