package handlers

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/securestor/securestor/internal/metrics"
	"github.com/securestor/securestor/internal/middleware"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/mfa"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/service"
)

// Two-step verification for password sign-in.
//
// Sign-in with two-step verification:
//
//	POST /api/auth/login {username, password}
//	  -> {mfa_required: true, mfa_token}                 (authenticator set up)
//	  -> {mfa_enrollment_required: true, mfa_token}      (policy requires it, not set up)
//	POST /api/auth/mfa/verify {mfa_token, code}          -> session (code or recovery code)
//	POST /api/auth/mfa/enroll/start {mfa_token}          -> {secret, otpauth_uri}
//	POST /api/auth/mfa/enroll/confirm {mfa_token, code}  -> session + {recovery_codes}
//
// Signed in (JWT):
//
//	GET    /api/auth/mfa                      status
//	POST   /api/auth/mfa/setup/start          -> {secret, otpauth_uri}
//	POST   /api/auth/mfa/setup/confirm {code} -> {recovery_codes}
//	POST   /api/auth/mfa/recovery-codes {code} -> new {recovery_codes}
//	DELETE /api/auth/mfa {code}               turn off (not when policy requires it)
//
// Tenant admins (under /api/v1):
//
//	GET/PUT /tenant/security/mfa-policy {policy: off|admins|all}

func isAdminUser(u *models.User) bool {
	if u.IsSuperAdmin {
		return true
	}
	for _, r := range u.Roles {
		if r.Name == "admin" || r.Name == "super_admin" {
			return true
		}
	}
	return false
}

func mfaUser(u *models.User) mfa.User {
	account := u.Email
	if account == "" {
		account = u.Username
	}
	return mfa.User{ID: u.ID, TenantID: u.TenantID, Account: account, IsAdmin: isAdminUser(u)}
}

// beginSecondStep answers the password step with a challenge when two-step
// verification applies. It returns false when the user can sign in now.
func (h *AuthBasicHandler) beginSecondStep(c *gin.Context, user *models.User) bool {
	ctx := c.Request.Context()
	mu := mfaUser(user)
	enabled, err := h.mfa.Enabled(ctx, user.ID, user.TenantID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Authentication failed"})
		return true
	}
	purpose := ""
	if enabled {
		purpose = mfa.PurposeVerify
	} else if required, _ := h.mfa.Required(ctx, mu); required {
		purpose = mfa.PurposeEnroll
	}
	if purpose == "" {
		return false
	}
	token, err := h.mfa.Keys.IssueChallenge(mfa.Challenge{UserID: user.ID, TenantID: user.TenantID, Purpose: purpose}, time.Now())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Authentication failed"})
		return true
	}
	if purpose == mfa.PurposeVerify {
		c.JSON(http.StatusOK, gin.H{"mfa_required": true, "mfa_token": token, "methods": []string{"totp", "recovery_code"}})
	} else {
		c.JSON(http.StatusOK, gin.H{"mfa_enrollment_required": true, "mfa_token": token})
	}
	return true
}

type mfaCodeRequest struct {
	MFAToken string `json:"mfa_token"`
	Code     string `json:"code"`
}

// challengeUser resolves a challenge token to its user, refusing tokens for
// users who can no longer sign in.
func (h *AuthBasicHandler) challengeUser(c *gin.Context, token, purpose string) (*models.User, bool) {
	ch, err := h.mfa.Keys.CheckChallenge(token, purpose, time.Now())
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error(), "restart": true})
		return nil, false
	}
	user, err := h.userService.GetUserByID(c.Request.Context(), ch.UserID)
	if err != nil || !user.IsActive || user.TenantID != ch.TenantID {
		c.JSON(http.StatusUnauthorized, gin.H{"error": mfa.ErrChallenge.Error(), "restart": true})
		return nil, false
	}
	return user, true
}

// lockoutGate refuses while the caller is locked out of username.
func (h *AuthBasicHandler) lockoutGate(c *gin.Context, username string) bool {
	if h.lockoutService == nil {
		return true
	}
	if err := h.lockoutService.CheckLockout(c.Request.Context(), username); err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error(), "locked": true})
		return false
	}
	return true
}

func (h *AuthBasicHandler) codeFailed(c *gin.Context, user *models.User, err error) {
	if h.lockoutService != nil {
		h.lockoutService.RecordFailedAttempt(c.Request.Context(), user.Username)
	}
	h.auditMFA(c, user, "mfa_failed", false)
	metrics.Security("mfa_failed", "invalid_code")
	status, msg := http.StatusUnauthorized, mfa.ErrInvalidCode.Error()
	if !errors.Is(err, mfa.ErrInvalidCode) && !errors.Is(err, mfa.ErrNotEnrolled) {
		status, msg = http.StatusInternalServerError, "Verification failed"
	}
	c.JSON(status, gin.H{"error": msg})
}

// VerifyMFA finishes sign-in with a code from the authenticator or a
// recovery code.
func (h *AuthBasicHandler) VerifyMFA(c *gin.Context) {
	var req mfaCodeRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.MFAToken == "" || req.Code == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "mfa_token and code are required"})
		return
	}
	user, ok := h.challengeUser(c, req.MFAToken, mfa.PurposeVerify)
	if !ok || !h.lockoutGate(c, user.Username) {
		return
	}
	usedRecovery, err := h.mfa.Verify(c.Request.Context(), mfaUser(user), req.Code)
	if err != nil {
		h.codeFailed(c, user, err)
		return
	}
	if usedRecovery {
		h.auditMFA(c, user, "mfa_recovery_code_used", true)
		if h.notifier != nil {
			h.notifier.MFAChanged(c.Request.Context(), user.ID, "A recovery code was used to sign in",
				"A two-step verification recovery code was used to sign in to your account. If this was not you, change your password and create new recovery codes now.")
		}
	}
	h.completeLogin(c, user, "password_totp")
}

// StartEnrollmentForChallenge begins setup during sign-in, when policy
// requires two-step verification the user has not set up.
func (h *AuthBasicHandler) StartEnrollmentForChallenge(c *gin.Context) {
	var req mfaCodeRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.MFAToken == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "mfa_token is required"})
		return
	}
	user, ok := h.challengeUser(c, req.MFAToken, mfa.PurposeEnroll)
	if !ok {
		return
	}
	h.startEnrollment(c, user)
}

// ConfirmEnrollmentForChallenge finishes setup during sign-in and signs in.
func (h *AuthBasicHandler) ConfirmEnrollmentForChallenge(c *gin.Context) {
	var req mfaCodeRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.MFAToken == "" || req.Code == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "mfa_token and code are required"})
		return
	}
	user, ok := h.challengeUser(c, req.MFAToken, mfa.PurposeEnroll)
	if !ok || !h.lockoutGate(c, user.Username) {
		return
	}
	codes, err := h.mfa.ConfirmEnrollment(c.Request.Context(), mfaUser(user), req.Code)
	if err != nil {
		h.codeFailed(c, user, err)
		return
	}
	h.auditMFA(c, user, "mfa_enabled", true)
	c.Set("mfa_recovery_codes", codes)
	h.completeLogin(c, user, "password_totp")
}

func (h *AuthBasicHandler) startEnrollment(c *gin.Context, user *models.User) {
	secret, uri, err := h.mfa.StartEnrollment(c.Request.Context(), mfaUser(user))
	if errors.Is(err, mfa.ErrAlreadyEnabled) {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to start setup"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"secret": secret, "otpauth_uri": uri, "issuer": h.mfa.Issuer, "account": mfaUser(user).Account})
}

// signedInUser loads the caller of a protected route.
func (h *AuthBasicHandler) signedInUser(c *gin.Context) (*models.User, bool) {
	var id uuid.UUID
	switch v, _ := c.Get("user_id"); t := v.(type) {
	case uuid.UUID:
		id = t
	case string:
		id, _ = uuid.Parse(t)
	}
	if id == uuid.Nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
		return nil, false
	}
	user, err := h.userService.GetUserByID(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
		return nil, false
	}
	return user, true
}

// MFAStatus handles GET /api/auth/mfa.
func (h *AuthBasicHandler) MFAStatus(c *gin.Context) {
	user, ok := h.signedInUser(c)
	if !ok {
		return
	}
	st, err := h.mfa.Status(c.Request.Context(), mfaUser(user))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to read two-step verification status"})
		return
	}
	c.JSON(http.StatusOK, st)
}

// StartSetup handles POST /api/auth/mfa/setup/start.
func (h *AuthBasicHandler) StartSetup(c *gin.Context) {
	if user, ok := h.signedInUser(c); ok {
		h.startEnrollment(c, user)
	}
}

// ConfirmSetup handles POST /api/auth/mfa/setup/confirm {code}.
func (h *AuthBasicHandler) ConfirmSetup(c *gin.Context) {
	user, ok := h.signedInUser(c)
	if !ok {
		return
	}
	var req mfaCodeRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Code == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "code is required"})
		return
	}
	codes, err := h.mfa.ConfirmEnrollment(c.Request.Context(), mfaUser(user), req.Code)
	if err != nil {
		h.codeFailed(c, user, err)
		return
	}
	h.auditMFA(c, user, "mfa_enabled", true)
	c.JSON(http.StatusOK, gin.H{"enabled": true, "recovery_codes": codes})
}

// requireCurrentCode checks the caller's current code before a sensitive
// change, so a stolen session alone cannot weaken the account.
func (h *AuthBasicHandler) requireCurrentCode(c *gin.Context, user *models.User) bool {
	var req mfaCodeRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Code == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Enter a code from your authenticator app"})
		return false
	}
	if !h.lockoutGate(c, user.Username) {
		return false
	}
	if _, err := h.mfa.Verify(c.Request.Context(), mfaUser(user), req.Code); err != nil {
		h.codeFailed(c, user, err)
		return false
	}
	return true
}

// RegenerateRecoveryCodes handles POST /api/auth/mfa/recovery-codes {code}.
func (h *AuthBasicHandler) RegenerateRecoveryCodes(c *gin.Context) {
	user, ok := h.signedInUser(c)
	if !ok || !h.requireCurrentCode(c, user) {
		return
	}
	codes, err := h.mfa.RegenerateRecoveryCodes(c.Request.Context(), mfaUser(user))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create recovery codes"})
		return
	}
	h.auditMFA(c, user, "mfa_recovery_codes_regenerated", true)
	c.JSON(http.StatusOK, gin.H{"recovery_codes": codes})
}

// DisableMFA handles DELETE /api/auth/mfa {code}.
func (h *AuthBasicHandler) DisableMFA(c *gin.Context) {
	user, ok := h.signedInUser(c)
	if !ok {
		return
	}
	if required, _ := h.mfa.Required(c.Request.Context(), mfaUser(user)); required {
		c.JSON(http.StatusForbidden, gin.H{"error": mfa.ErrRequired.Error()})
		return
	}
	if !h.requireCurrentCode(c, user) {
		return
	}
	if err := h.mfa.Disable(c.Request.Context(), mfaUser(user)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to turn off two-step verification"})
		return
	}
	h.auditMFA(c, user, "mfa_disabled", true)
	if h.notifier != nil {
		h.notifier.MFAChanged(c.Request.Context(), user.ID, "Two-step verification was turned off",
			"Two-step verification was turned off for your account. If this was not you, change your password and turn it back on.")
	}
	c.JSON(http.StatusOK, gin.H{"enabled": false})
}

// GetMFAPolicy handles GET /api/v1/tenant/security/mfa-policy.
func (h *AuthBasicHandler) GetMFAPolicy(c *gin.Context) {
	tenantID, ok := c.Get("tenant_id")
	tid, isUUID := tenantID.(uuid.UUID)
	if !ok || !isUUID {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
		return
	}
	chosen, effective, err := h.mfa.TenantPolicy(c.Request.Context(), tid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to read the policy"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": chosen, "effective": effective, "minimum": h.mfa.Floor})
}

// SetMFAPolicy handles PUT /api/v1/tenant/security/mfa-policy {policy}.
// AccessGuard limits writes under /tenant to tenant admins.
func (h *AuthBasicHandler) SetMFAPolicy(c *gin.Context) {
	tenantID, ok := c.Get("tenant_id")
	tid, isUUID := tenantID.(uuid.UUID)
	if !ok || !isUUID {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
		return
	}
	var req struct {
		Policy string `json:"policy"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "policy is required"})
		return
	}
	p, err := mfa.ParsePolicy(req.Policy)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := h.mfa.SetTenantPolicy(c.Request.Context(), tid, p); errors.Is(err, mfa.ErrBelowFloor) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "minimum": h.mfa.Floor})
		return
	} else if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to save the policy"})
		return
	}
	if h.auditLogService != nil {
		_ = h.auditLogService.LogEvent(c.Request.Context(), &service.AuditLogEntry{
			TenantID: tid.String(), EventType: "security_settings", ResourceType: "tenant",
			ResourceID: tid.String(), Action: "mfa_policy_changed", NewValue: string(p),
			IPAddress: c.ClientIP(), UserAgent: c.GetHeader("User-Agent"), Success: true,
		})
	}
	h.GetMFAPolicy(c)
}

func (h *AuthBasicHandler) auditMFA(c *gin.Context, user *models.User, action string, success bool) {
	if h.auditLogService == nil {
		return
	}
	uid := user.ID.String()
	_ = h.auditLogService.LogEvent(context.WithoutCancel(c.Request.Context()), &service.AuditLogEntry{
		TenantID: user.TenantID.String(), EventType: "user_session", ResourceType: "user",
		ResourceID: uid, UserID: &uid, Action: action,
		IPAddress: c.ClientIP(), UserAgent: c.GetHeader("User-Agent"), Success: success,
	})
}

// RegisterMFARoutes mounts the sign-in step (public) and the settings
// (signed in).
func (h *AuthBasicHandler) RegisterMFARoutes(public, protected *gin.RouterGroup) {
	if h.mfa == nil {
		return
	}
	public.POST("/mfa/verify", h.VerifyMFA)
	public.POST("/mfa/enroll/start", h.StartEnrollmentForChallenge)
	public.POST("/mfa/enroll/confirm", h.ConfirmEnrollmentForChallenge)

	protected = protected.Group("", middleware.HumansOnly())
	protected.GET("/mfa", h.MFAStatus)
	protected.POST("/mfa/setup/start", h.StartSetup)
	protected.POST("/mfa/setup/confirm", h.ConfirmSetup)
	protected.POST("/mfa/recovery-codes", h.RegenerateRecoveryCodes)
	protected.DELETE("/mfa", h.DisableMFA)
}

// RegisterMFAPolicyRoutes mounts the tenant policy under /api/v1.
func (h *AuthBasicHandler) RegisterMFAPolicyRoutes(apiV1 *gin.RouterGroup) {
	if h.mfa == nil {
		return
	}
	apiV1.GET("/tenant/security/mfa-policy", h.GetMFAPolicy)
	apiV1.PUT("/tenant/security/mfa-policy", h.SetMFAPolicy)
}
