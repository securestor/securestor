package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/securestor/securestor/internal/metrics"
	"github.com/securestor/securestor/internal/tenantpolicy"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/auth"
	"github.com/securestor/securestor/internal/mfa"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/tenant"
)

// AuthBasicHandler handles basic authentication endpoints using Gin framework
type AuthBasicHandler struct {
	userService        *service.UserManagementService
	passwordService    *service.PasswordService
	jwtAuth            *middleware.JWTAuth
	auditLogService    *service.AuditLogService
	userSessionService *service.UserSessionService
	lockoutService     *auth.LockoutService
	tenantStatus       func(ctx context.Context, tenantID uuid.UUID) (string, error)
	passwordsOff       func(ctx context.Context, tenantID uuid.UUID) (bool, error)
	notifier           *service.Notifier
	passwordReset      *service.PasswordResetService
	mfa                *mfa.Service
	accounts           middleware.AccountLookup // roles for /me; nil leaves them out
}

// SetAccountLookup lets /me report the caller's roles and capabilities, read
// the way the API's access check reads them.
func (h *AuthBasicHandler) SetAccountLookup(l middleware.AccountLookup) { h.accounts = l }

// SetMFA enables two-step verification for password sign-in.
func (h *AuthBasicHandler) SetMFA(m *mfa.Service) { h.mfa = m }

// SetPasswordReset enables self-service password reset by email.
func (h *AuthBasicHandler) SetPasswordReset(r *service.PasswordResetService) { h.passwordReset = r }

// SetNotifier emails users about password changes and sign-outs.
func (h *AuthBasicHandler) SetNotifier(n *service.Notifier) { h.notifier = n }

// SetTenantStatusLookup makes login refuse users of suspended tenants.
func (h *AuthBasicHandler) SetTenantStatusLookup(f func(ctx context.Context, tenantID uuid.UUID) (string, error)) {
	h.tenantStatus = f
}

// SetPasswordsOff makes login refuse passwords in tenants that enforce single sign-on.
func (h *AuthBasicHandler) SetPasswordsOff(f func(ctx context.Context, tenantID uuid.UUID) (bool, error)) {
	h.passwordsOff = f
}

// NewAuthBasicHandler creates a new basic auth handler for Gin
func NewAuthBasicHandler(
	userService *service.UserManagementService,
	passwordService *service.PasswordService,
	jwtAuth *middleware.JWTAuth,
	auditLogService *service.AuditLogService,
	userSessionService *service.UserSessionService,
	lockoutService *auth.LockoutService,
) *AuthBasicHandler {
	return &AuthBasicHandler{
		userService:        userService,
		passwordService:    passwordService,
		jwtAuth:            jwtAuth,
		auditLogService:    auditLogService,
		userSessionService: userSessionService,
		lockoutService:     lockoutService,
	}
}

// BasicLoginRequest represents the basic login request payload
type BasicLoginRequestGin struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

// BasicLoginResponse represents the basic login response payload
type BasicLoginResponseGin struct {
	Token     string      `json:"token"`
	User      interface{} `json:"user"`
	ExpiresAt int64       `json:"expires_at"`
}

// ChangePasswordRequestGin represents the change password request payload
type ChangePasswordRequestGin struct {
	CurrentPassword string `json:"current_password" binding:"required"`
	NewPassword     string `json:"new_password" binding:"required"`
}

// Login handles POST /api/gin/auth/login
// @Summary User login
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body BasicLoginRequestGin true "Login credentials"
// @Success 200 {object} BasicLoginResponseGin
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Router /gin/auth/login [post]
var (
	dummyHashOnce sync.Once
	dummyHash     string
)

// burnPasswordCheck spends the time of a real password check, so a sign-in
// for an unknown user takes as long as one with a wrong password and does
// not reveal which usernames exist.
func (h *AuthBasicHandler) burnPasswordCheck(password string) {
	if h.passwordService == nil {
		return
	}
	dummyHashOnce.Do(func() {
		dummyHash, _ = h.passwordService.HashPassword("securestor-timing-equaliser")
	})
	if dummyHash != "" {
		_ = h.passwordService.VerifyPassword(password, dummyHash)
	}
}

func (h *AuthBasicHandler) Login(c *gin.Context) {
	var req BasicLoginRequestGin
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body: " + err.Error()})
		return
	}

	// SECURITY: Check for account lockout BEFORE attempting authentication
	if h.lockoutService != nil {
		if err := h.lockoutService.CheckLockout(c.Request.Context(), req.Username); err != nil {
			var locked *auth.LockedError
			if errors.As(err, &locked) {
				c.Header("Retry-After", strconv.Itoa(int(locked.RetryAfter.Seconds())+1))
			}
			c.JSON(http.StatusForbidden, gin.H{
				"error":  err.Error(),
				"locked": true,
			})
			return
		}
	}

	// Helper function to log failed login attempts
	// account is nil when the name is not one of an account
	logFailedLogin := func(username, reason string, account *models.User) {
		metrics.Security("login_failed", reason)
		// Record failed attempt for lockout tracking
		if h.lockoutService != nil {
			h.lockoutService.RecordFailedAttempt(c.Request.Context(), username)
		}

		if h.auditLogService != nil {
			ipAddress := c.ClientIP() // believes only TRUSTED_PROXIES
			userAgent := c.GetHeader("User-Agent")

			// The audit log requires an existing tenant. For unknown users, fall back
			// to the request's resolved tenant; without one, the attempt is still
			// recorded by lockout tracking and the security log.
			// An attempt on an account names it by ID (see service.LogEvent).
			tid, who := "", username
			if account != nil {
				tid, who = account.TenantID.String(), account.ID.String()
			} else if ctxTenant, err := tenant.GetTenantID(c.Request.Context()); err == nil && ctxTenant != uuid.Nil {
				tid = ctxTenant.String()
			}
			if tid == "" {
				return
			}

			h.auditLogService.LogUserSession(c.Request.Context(), tid, who, "login", ipAddress, userAgent, "", map[string]interface{}{
				"login_successful": false,
				"login_method":     "basic_auth_gin",
				"failure_reason":   reason,
				"username":         username,
			})
		}
	}

	user, err := h.userService.SignIn(c.Request.Context(), req.Username, func(hash string) bool {
		return h.passwordService.VerifyPassword(req.Password, hash) == nil
	})
	if errors.Is(err, service.ErrWrongPassword) {
		reason := "invalid_password"
		switch {
		case user == nil:
			reason = "user_not_found"
		case user.PasswordHash == nil:
			reason = "no_password_configured"
		}
		if reason != "invalid_password" {
			// Same answer and timing as a wrong password: no hint that the account exists
			h.burnPasswordCheck(req.Password)
		}
		logFailedLogin(req.Username, reason, user)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
		return
	}
	if err != nil {
		logFailedLogin(req.Username, "authentication_error", nil)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Authentication failed"})
		return
	}

	// Check if user is active
	if !user.IsActive {
		logFailedLogin(req.Username, "account_disabled", user)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Account is disabled"})
		return
	}

	// Suspended tenants cannot sign in (platform operators excepted); pending deletion stays readable for export
	if h.tenantStatus != nil && !user.IsSuperAdmin {
		if status, err := h.tenantStatus(c.Request.Context(), user.TenantID); err == nil && status == "suspended" {
			logFailedLogin(req.Username, "tenant_suspended", user)
			c.JSON(http.StatusForbidden, gin.H{"error": "tenant_suspended", "message": "This tenant is suspended. Contact your platform administrator."})
			return
		}
	}

	// The organization's allowed networks (platform operators excepted)
	if !user.IsSuperAdmin {
		policy, err := tenantpolicy.For(c.Request.Context(), user.TenantID)
		if err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Authentication failed, try again"})
			return
		}
		if !policy.AllowsIP(c.ClientIP()) {
			logFailedLogin(req.Username, middleware.ErrNetworkNotAllowed, user)
			c.JSON(http.StatusForbidden, gin.H{"error": middleware.ErrNetworkNotAllowed,
				"message": "Your organization only allows sign-in from approved networks."})
			return
		}
	}

	// Tenants that enforce single sign-on (platform operators excepted, for
	// when the identity provider is down). Said only after a correct password.
	if h.passwordsOff != nil && !user.IsSuperAdmin {
		off, err := h.passwordsOff(c.Request.Context(), user.TenantID)
		if err != nil {
			slog.ErrorContext(c.Request.Context(), "sign-in refused", "component", "auth", "user_id", user.ID, "error", err)
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Authentication failed, try again"})
			return
		}
		if off {
			logFailedLogin(req.Username, "sso_required", user)
			c.JSON(http.StatusForbidden, gin.H{"error": "sso_required",
				"message": "Your organization signs in with single sign-on, not with passwords."})
			return
		}
	}

	// Two-step verification: a correct password alone does not sign in when
	// the user has an authenticator, or when policy requires one. Failure
	// counters are not cleared here, so the password cannot be used to reset
	// them between code guesses.
	if h.mfa != nil {
		if handled := h.beginSecondStep(c, user); handled {
			return
		}
	}

	h.completeLogin(c, user, "basic_auth_gin")
}

// AuditSignIn opens the session record of a completed sign-in and writes its
// one audit entry. Password and single sign-on logins both end here.
func (h *AuthBasicHandler) AuditSignIn(c *gin.Context, tenantID, userID uuid.UUID, method string) {
	if h.auditLogService == nil || h.userSessionService == nil {
		return
	}
	ctx := c.Request.Context()
	ipAddress := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")

	// The sign-in happened even if its session record cannot be stored
	sessionID := ""
	session, err := h.userSessionService.CreateSession(ctx, tenantID.String(), userID.String(), ipAddress, userAgent)
	if err != nil {
		slog.WarnContext(ctx, "session record not stored", "component", "auth", "user_id", userID, "error", err)
	} else {
		sessionID = session.ID
	}
	if err := h.auditLogService.LogUserSession(ctx, tenantID.String(), userID.String(), "login", ipAddress, userAgent, sessionID, map[string]interface{}{
		"login_successful": true,
		"login_method":     method,
	}); err != nil {
		slog.WarnContext(ctx, "sign-in audit entry not written", "component", "auth", "user_id", userID, "error", err)
	}
}

// completeLogin issues the session after every required step passed.
func (h *AuthBasicHandler) completeLogin(c *gin.Context, user *models.User, method string) {
	// SECURITY: clear failed attempts and remember this location as familiar
	if h.lockoutService != nil {
		h.lockoutService.RecordSuccess(c.Request.Context(), user.Username)
	}

	// Generate JWT token (with tenantID for multi-tenancy)
	token, err := h.jwtAuth.GenerateToken(user.ID, user.TenantID, user.Username, user.Email, user.IsAdmin())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate token"})
		return
	}

	if err := h.userService.RecordSignIn(c.Request.Context(), user.ID); err != nil {
		slog.WarnContext(c.Request.Context(), "sign-in time not recorded", "component", "auth", "user_id", user.ID, "error", err)
	}

	h.AuditSignIn(c, user.TenantID, user.ID, method)

	// Prepare user data for response (remove sensitive fields)
	userResponse := gin.H{
		"id":                user.ID,
		"username":          user.Username,
		"email":             user.Email,
		"first_name":        user.FirstName,
		"last_name":         user.LastName,
		"display_name":      user.DisplayName,
		"is_active":         user.IsActive,
		"is_email_verified": user.IsEmailVerified,
		"is_super_admin":    user.IsSuperAdmin,
		"created_at":        user.CreatedAt,
		"updated_at":        user.UpdatedAt,
		"tenant_id":         user.TenantID,
	}
	if h.accounts != nil {
		if account, found, err := h.accounts(c.Request.Context(), user.ID, user.TenantID); err == nil && found {
			userResponse["must_change_password"] = account.MustChangePassword
		}
	}

	// Browsers keep the session in the HttpOnly cookie; API clients read the
	// token from the body as before.
	middleware.SetSessionCookies(c, token)
	resp := gin.H{
		"token": token,
		"user":  userResponse,
	}
	if exp, ok := middleware.TokenExpiry(token); ok {
		resp["expires_at"] = exp.Unix()
	}
	// Set up during this sign-in: the recovery codes are shown once
	if codes, ok := c.Get("mfa_recovery_codes"); ok {
		resp["recovery_codes"] = codes
	}
	c.JSON(http.StatusOK, resp)
}

// Logout handles POST /api/gin/auth/logout
// @Summary User logout
// @Tags Authentication
// @Produce json
// @Success 200 {object} map[string]string
// @Router /gin/auth/logout [post]
func (h *AuthBasicHandler) Logout(c *gin.Context) {
	// Revoke the presented token on the server: it stops working at once on
	// this instance and within seconds everywhere, until it would have expired.
	// The browser's cookies go either way; a header or cookie token is revoked.
	middleware.ClearSessionCookies(c)
	if token, _ := middleware.RequestToken(c.Request); token != "" {
		if claims, err := h.jwtAuth.ValidateToken(token); err == nil {
			if s := middleware.CurrentSessions(); s != nil {
				if err := s.Revoke(c.Request.Context(), claims, "logout"); err != nil {
					c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Could not sign out, try again"})
					return
				}
			}
			if h.auditLogService != nil {
				_ = h.auditLogService.LogUserSession(c.Request.Context(), claims.TenantID, claims.UserID, "logout",
					c.ClientIP(), c.GetHeader("User-Agent"), claims.ID, nil)
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Logged out successfully",
	})
}

// LogoutAll handles POST /api/auth/logout-all: signs the user out of every
// session on every device, including this one.
func (h *AuthBasicHandler) LogoutAll(c *gin.Context) {
	userID, ok := c.Get("user_id")
	uid, isUUID := userID.(uuid.UUID)
	if !ok || !isUUID {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
		return
	}
	if err := h.userService.RevokeSessions(c.Request.Context(), uid); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not sign out everywhere"})
		return
	}
	middleware.CurrentSessions().Forget(uid)
	h.notifier.SessionsRevoked(c.Request.Context(), uid, false)
	middleware.ClearSessionCookies(c)
	c.JSON(http.StatusOK, gin.H{"message": "Signed out of all sessions"})
}

// GetCurrentUser handles GET /api/gin/auth/me
// @Summary Get current user
// @Tags Authentication
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Router /gin/auth/me [get]
func (h *AuthBasicHandler) GetCurrentUser(c *gin.Context) {
	// Get user ID from context (set by JWT middleware)
	userIDVal, exists := c.Get("user_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "User not found in context"})
		return
	}
	userID, ok := userIDVal.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid user context"})
		return
	}

	user, err := h.userService.GetUserByID(c.Request.Context(), userID)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get user"})
		return
	}

	// Prepare user data for response (remove sensitive fields)
	resp := gin.H{
		"id":                user.ID,
		"username":          user.Username,
		"email":             user.Email,
		"first_name":        user.FirstName,
		"last_name":         user.LastName,
		"display_name":      user.DisplayName,
		"is_active":         user.IsActive,
		"is_email_verified": user.IsEmailVerified,
		"is_super_admin":    user.IsSuperAdmin,
		"created_at":        user.CreatedAt,
		"updated_at":        user.UpdatedAt,
		"tenant_id":         user.TenantID,
	}
	// Roles and capabilities let the UI show only what the user can use. When
	// they cannot be read they are left out, and the UI shows the least.
	if h.accounts != nil {
		account, found, err := h.accounts(c.Request.Context(), userID, user.TenantID)
		switch {
		case err != nil:
			slog.WarnContext(c.Request.Context(), "could not read roles for /me", "user_id", userID, "error", err)
		case found:
			roles := account.Roles
			if roles == nil {
				roles = []string{}
			}
			resp["roles"] = roles
			resp["capabilities"] = account.Capabilities()
			resp["must_change_password"] = account.MustChangePassword
		}
	}
	c.JSON(http.StatusOK, resp)
}

// UpdateCurrentUser handles PUT /api/auth/me: people change their own name.
// Everything else about an account (address, roles, status) is changed by an
// administrator.
func (h *AuthBasicHandler) UpdateCurrentUser(c *gin.Context) {
	v, _ := c.Get("user_id")
	userID, ok := v.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "User not found in context"})
		return
	}
	var req struct {
		FirstName   *string `json:"first_name"`
		LastName    *string `json:"last_name"`
		DisplayName *string `json:"display_name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	updates := map[string]interface{}{}
	for field, value := range map[string]*string{"first_name": req.FirstName, "last_name": req.LastName, "display_name": req.DisplayName} {
		if value == nil {
			continue
		}
		name := strings.TrimSpace(*value)
		if utf8.RuneCountInString(name) > 100 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "A name can have at most 100 characters, on one line"})
			return
		}
		updates[field] = name
	}
	if _, err := h.userService.UpdateUser(c.Request.Context(), userID, updates); err != nil {
		respondInternal(c, err, "Failed to update the profile")
		return
	}
	h.GetCurrentUser(c)
}

// ChangePassword handles POST /api/gin/auth/change-password
// @Summary Change password
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body ChangePasswordRequestGin true "Password change request"
// @Success 200 {object} map[string]string
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Router /gin/auth/change-password [post]
func (h *AuthBasicHandler) ChangePassword(c *gin.Context) {
	// Get user ID from context (set by JWT middleware)
	userIDVal, exists := c.Get("user_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "User not found in context"})
		return
	}
	userID, ok := userIDVal.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid user context"})
		return
	}

	var req ChangePasswordRequestGin
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body: " + err.Error()})
		return
	}

	// Get current user
	user, err := h.userService.GetUserByID(c.Request.Context(), userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get user"})
		return
	}

	// Verify current password
	if user.PasswordHash == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Password authentication not available for this user"})
		return
	}

	if err := h.passwordService.VerifyPassword(req.CurrentPassword, *user.PasswordHash); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Current password is incorrect"})
		return
	}

	if req.NewPassword == req.CurrentPassword {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The new password must differ from the current one"})
		return
	}

	// Validate new password strength
	if err := h.passwordService.ValidatePassword(req.NewPassword); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("New password validation failed: %v", err)})
		return
	}
	if err := checkTenantPassword(c.Request.Context(), user.TenantID, req.NewPassword); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("New password validation failed: %v", err)})
		return
	}

	// Hash new password
	hashedPassword, err := h.passwordService.HashPassword(req.NewPassword)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to process new password"})
		return
	}

	// Update password in database
	updates := map[string]interface{}{
		"password_hash":         hashedPassword,
		"force_password_change": false,
	}

	_ = updates
	// Store the new password and sign out every other session (a stolen
	// session must not survive a password change); this one gets a new token.
	if err := h.userService.SetPassword(c.Request.Context(), userID, hashedPassword); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update password"})
		return
	}
	middleware.CurrentSessions().Forget(userID)
	h.notifier.PasswordChanged(c.Request.Context(), userID, c.ClientIP())
	token, err := h.jwtAuth.GenerateToken(user.ID, user.TenantID, user.Username, user.Email, user.IsAdmin())
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"message": "Password changed successfully; sign in again"})
		return
	}

	middleware.SetSessionCookies(c, token)
	c.JSON(http.StatusOK, gin.H{
		"message": "Password changed successfully. Other sessions were signed out.",
		"token":   token,
	})
}

// RegisterRoutes registers authentication routes with Gin router
func (h *AuthBasicHandler) RegisterRoutes(router *gin.RouterGroup) {
	// Public routes (no authentication required)
	router.POST("/login", h.Login)
	router.POST("/logout", h.Logout)
	// Self-service password reset (tokens travel in bodies, never URLs)
	router.POST("/password/forgot", h.ForgotPassword)
	router.POST("/password/reset/check", h.CheckResetToken)
	router.POST("/password/reset", h.ResetPassword)

	// Protected routes will be registered separately with auth middleware
}

// ForgotPassword handles POST /api/auth/password/forgot {identifier}. The
// answer is the same whether or not the account exists.
func (h *AuthBasicHandler) ForgotPassword(c *gin.Context) {
	var req struct {
		Identifier string `json:"identifier"`
		Username   string `json:"username"`
		Email      string `json:"email"`
	}
	_ = c.ShouldBindJSON(&req)
	id := req.Identifier
	if id == "" {
		id = req.Username
	}
	if id == "" {
		id = req.Email
	}
	if h.passwordReset == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Password reset is not available; contact your administrator"})
		return
	}
	if err := h.passwordReset.Request(c.Request.Context(), id, c.ClientIP()); err != nil {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"message": "If an account matches, a reset link has been sent to its email address. The link works for 30 minutes.",
	})
}

// CheckResetToken handles POST /api/auth/password/reset/check {token}.
func (h *AuthBasicHandler) CheckResetToken(c *gin.Context) {
	var req struct {
		Token string `json:"token"`
	}
	_ = c.ShouldBindJSON(&req)
	if h.passwordReset == nil || req.Token == "" || !h.passwordReset.Valid(c.Request.Context(), req.Token) {
		c.JSON(http.StatusNotFound, gin.H{"error": service.ErrResetInvalid.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"valid": true})
}

// ResetPassword handles POST /api/auth/password/reset {token, new_password}.
func (h *AuthBasicHandler) ResetPassword(c *gin.Context) {
	var req struct {
		Token       string `json:"token" binding:"required"`
		NewPassword string `json:"new_password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "token and new_password are required"})
		return
	}
	if h.passwordReset == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Password reset is not available"})
		return
	}
	if err := h.passwordService.ValidatePassword(req.NewPassword); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	tenantID, err := h.passwordReset.TenantOf(c.Request.Context(), req.Token)
	if errors.Is(err, service.ErrResetInvalid) {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to reset the password"})
		return
	}
	if err := checkTenantPassword(c.Request.Context(), tenantID, req.NewPassword); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	hash, err := h.passwordService.HashPassword(req.NewPassword)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to process password"})
		return
	}
	userID, err := h.passwordReset.Complete(c.Request.Context(), req.Token, hash, c.ClientIP())
	if errors.Is(err, service.ErrResetInvalid) {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to reset the password"})
		return
	}
	middleware.CurrentSessions().Forget(userID)
	if user, err := h.userService.GetUserByID(c.Request.Context(), userID); err == nil {
		if h.lockoutService != nil {
			h.lockoutService.ClearAttempts(c.Request.Context(), user.Username)
		}
		if h.auditLogService != nil {
			_ = h.auditLogService.LogEvent(c.Request.Context(), &service.AuditLogEntry{
				TenantID: user.TenantID.String(), EventType: "user_session", ResourceType: "user",
				ResourceID: userID.String(), UserID: ptrString(userID.String()), Action: "password_reset",
				IPAddress: c.ClientIP(), UserAgent: c.GetHeader("User-Agent"), Success: true,
			})
		}
	}
	c.JSON(http.StatusOK, gin.H{"message": "Password changed. Sign in with your new password; other sessions were signed out."})
}

func ptrString(s string) *string { return &s }

// RegisterProtectedRoutes registers authentication routes that require authentication
func (h *AuthBasicHandler) RegisterProtectedRoutes(router *gin.RouterGroup) {
	router.GET("/me", h.GetCurrentUser)
	router.Use(middleware.HumansOnly())
	router.PUT("/me", h.UpdateCurrentUser)
	router.POST("/change-password", h.ChangePassword)
	router.POST("/logout-all", h.LogoutAll)
	router.POST("/session", h.AdoptSession)
}

// AdoptSession handles POST /api/auth/session: it moves a token presented as
// "Authorization: Bearer" (single sign-on hands one over in the URL fragment
// when the sign-in finished on another host) into the HttpOnly session
// cookie, so the page can drop it at once.
func (h *AuthBasicHandler) AdoptSession(c *gin.Context) {
	token, fromCookie := middleware.RequestToken(c.Request)
	if !fromCookie {
		middleware.SetSessionCookies(c, token)
	}
	c.Status(http.StatusNoContent)
}
