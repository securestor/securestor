package handlers

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/auth"
	"github.com/securestor/securestor/internal/license"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
)

// SSOHandler handles SSO configuration and authentication endpoints
type SSOHandler struct {
	ssoService *auth.SSOService
	repo       *repository.SSORepository
	issueToken TokenIssuer
	features   FeatureChecker
	signedIn   func(c *gin.Context, tenantID, userID uuid.UUID, method string)
}

// SetSignInRecorder sets what records a completed single sign-on login in the
// audit log, as password logins are.
func (h *SSOHandler) SetSignInRecorder(record func(c *gin.Context, tenantID, userID uuid.UUID, method string)) {
	h.signedIn = record
}

func (h *SSOHandler) recordSignIn(c *gin.Context, user *models.User, method string) {
	if h.signedIn != nil {
		h.signedIn(c, user.TenantID, user.ID, method)
	}
}

// FeatureChecker answers whether the installation's license includes a feature.
type FeatureChecker interface {
	CheckFeature(featureCode string) *license.FeatureGateResult
}

// SetFeatureChecker makes SAML (a Team-plan feature) depend on the license.
// OIDC stays available in every edition.
func (h *SSOHandler) SetFeatureChecker(features FeatureChecker) { h.features = features }

// samlLicensed reports whether SAML may be used, writing a 403 if not.
func (h *SSOHandler) samlLicensed(c *gin.Context) bool {
	if h.features == nil {
		return true
	}
	result := h.features.CheckFeature(license.FeatureSAMLSSO)
	if result.Allowed {
		return true
	}
	if result.NotInstalled { // the plan has it, this image does not
		middleware.RefuseNotInstalled(c, license.FeatureSAMLSSO)
		return false
	}
	c.JSON(http.StatusForbidden, gin.H{
		"error":         "feature_not_licensed",
		"message":       "SAML single sign-on is included in the Team and Enterprise plans. OIDC sign-in is available in every plan.",
		"feature_code":  license.FeatureSAMLSSO,
		"required_tier": string(license.TierProfessional),
		"required_plan": "Team",
	})
	return false
}

// NewSSOHandler creates a new SSO handler
func NewSSOHandler(ssoService *auth.SSOService, repo *repository.SSORepository) *SSOHandler {
	return &SSOHandler{
		ssoService: ssoService,
		repo:       repo,
	}
}

// RegisterRoutes registers SSO routes. The login flow is public; configuration
// and audit endpoints go on protected, which must already require a valid JWT.
func (h *SSOHandler) RegisterRoutes(router *gin.Engine, protected *gin.RouterGroup) {
	// Authentication flow endpoints (public)
	auth := router.Group("/api/v1/auth/sso")
	{
		auth.GET("/providers", h.ListLoginProviders)
		auth.GET("/login/:provider_id", h.InitiateSSO)
		auth.GET("/callback", h.HandleSSOCallback)
	}

	// Tenant admin endpoints: authenticated, tenant admin, own tenant only
	tenant := protected.Group("/tenants/:tenantId/sso", requireTenantAdmin)
	{
		tenant.POST("/providers", h.CreateSSOProvider)
		tenant.GET("/providers", h.ListSSOProviders)
		tenant.GET("/providers/:provider_id", h.GetSSOProvider)
		tenant.PUT("/providers/:provider_id", h.UpdateSSOProvider)
		tenant.DELETE("/providers/:provider_id", h.DeleteSSOProvider)
		tenant.POST("/providers/:provider_id/test", h.TestSSOConnection)
		tenant.GET("/templates", h.GetSSOTemplates)
	}

	// Audit endpoints (tenant admin only)
	tenant.GET("/logs", h.GetAuthenticationLogs)
	tenant.GET("/users/:user_id/mappings", h.GetUserSSOMapping)
}

// CreateSSOProvider creates a new SSO provider for the tenant
// POST /api/v1/tenants/:tenant_id/sso/providers
func (h *SSOHandler) CreateSSOProvider(c *gin.Context) {
	// SECURITY: Admin permission check
	if !middleware.CallerIsAdmin(c) {
		c.JSON(http.StatusForbidden, gin.H{"error": "Admin role required"})
		return
	}

	tenantID, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id"})
		return
	}

	var req models.SSOProviderConfig
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Validate tenant access (middleware already validated, double-check)
	userTenantID, _ := c.Get("tenant_id")
	if userTenantID.(uuid.UUID) != tenantID {
		c.JSON(http.StatusForbidden, gin.H{"error": "access denied: cross-tenant operation"})
		return
	}

	if strings.EqualFold(req.ProviderType, "saml") && !h.samlLicensed(c) {
		return
	}

	// Set tenant ID
	req.TenantID = tenantID

	// Create provider (get user ID from context)
	userID, _ := c.Get("user_id")
	provider, err := h.ssoService.CreateSSOProvider(c.Request.Context(), tenantID, &req, userID.(uuid.UUID))
	if refuseUnknownRole(c, err) || refuseEnforcing(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "")
		return
	}

	maskSSOProviderSecrets(provider)
	c.JSON(http.StatusCreated, provider)
}

// refuseUnknownRole answers 400 if err is about a role the tenant does not have.
func refuseUnknownRole(c *gin.Context, err error) bool {
	var unknown *auth.UnknownRoleError
	if !errors.As(err, &unknown) {
		return false
	}
	c.JSON(http.StatusBadRequest, gin.H{"error": unknown.Error()})
	return true
}

// refuseEnforcing answers if err says why single sign-on cannot be enforced.
func refuseEnforcing(c *gin.Context, err error) bool {
	switch {
	case errors.Is(err, auth.ErrNoSSOAdmin):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, auth.ErrCannotEnforce):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		return false
	}
	return true
}

// ListSSOProviders lists all SSO providers for the tenant
// GET /api/v1/tenants/:tenant_id/sso/providers
func (h *SSOHandler) ListSSOProviders(c *gin.Context) {
	tenantID, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id"})
		return
	}

	providers, err := h.ssoService.ListSSOProviders(c.Request.Context(), tenantID, true)
	if err != nil {
		respondInternal(c, err, "")
		return
	}

	c.JSON(http.StatusOK, providers)
}

// GetSSOProvider retrieves a specific SSO provider
// GET /api/v1/tenants/:tenant_id/sso/providers/:provider_id
func (h *SSOHandler) GetSSOProvider(c *gin.Context) {
	tenantID, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id"})
		return
	}

	providerID, err := uuid.Parse(c.Param("provider_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid provider_id"})
		return
	}

	provider, err := h.ssoService.GetSSOProvider(c.Request.Context(), tenantID, providerID)
	if err != nil {
		if err == sql.ErrNoRows {
			c.JSON(http.StatusNotFound, gin.H{"error": "provider not found"})
			return
		}
		respondInternal(c, err, "")
		return
	}

	maskSSOProviderSecrets(provider)

	c.JSON(http.StatusOK, provider)
}

// UpdateSSOProvider updates an SSO provider
// PUT /api/v1/tenants/:tenant_id/sso/providers/:provider_id
func (h *SSOHandler) UpdateSSOProvider(c *gin.Context) {
	// SECURITY: Admin permission check
	if !middleware.CallerIsAdmin(c) {
		c.JSON(http.StatusForbidden, gin.H{"error": "Admin role required"})
		return
	}

	tenantID, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id"})
		return
	}

	providerID, err := uuid.Parse(c.Param("provider_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid provider_id"})
		return
	}

	var req models.SSOProviderConfig
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if strings.EqualFold(req.ProviderType, "saml") {
		if !h.samlLicensed(c) {
			return
		}
	} else if existing, err := h.ssoService.GetSSOProvider(c.Request.Context(), tenantID, providerID); err == nil &&
		strings.EqualFold(existing.ProviderType, "saml") && !h.samlLicensed(c) {
		return
	}

	req.ProviderID = providerID
	req.TenantID = tenantID

	// Get user ID from context
	userID, _ := c.Get("user_id")
	err = h.ssoService.UpdateSSOProvider(c.Request.Context(), tenantID, providerID, &req, userID.(uuid.UUID))
	if refuseUnknownRole(c, err) || refuseEnforcing(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "")
		return
	}

	// Fetch updated provider
	provider, err := h.ssoService.GetSSOProvider(c.Request.Context(), tenantID, providerID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}

	maskSSOProviderSecrets(provider)
	c.JSON(http.StatusOK, provider)
}

// DeleteSSOProvider deletes an SSO provider
// DELETE /api/v1/tenants/:tenant_id/sso/providers/:provider_id
func (h *SSOHandler) DeleteSSOProvider(c *gin.Context) {
	// SECURITY: Admin permission check
	if !middleware.CallerIsAdmin(c) {
		c.JSON(http.StatusForbidden, gin.H{"error": "Admin role required"})
		return
	}

	tenantID, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id"})
		return
	}

	providerID, err := uuid.Parse(c.Param("provider_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid provider_id"})
		return
	}

	if err := h.ssoService.DeleteSSOProvider(c.Request.Context(), tenantID, providerID); err != nil {
		respondInternal(c, err, "")
		return
	}

	c.JSON(http.StatusNoContent, nil)
}

// TestSSOConnection tests the SSO connection
// POST /api/v1/tenants/:tenant_id/sso/providers/:provider_id/test
func (h *SSOHandler) TestSSOConnection(c *gin.Context) {
	tenantID, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id"})
		return
	}

	providerID, err := uuid.Parse(c.Param("provider_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid provider_id"})
		return
	}

	provider, err := h.ssoService.GetSSOProvider(c.Request.Context(), tenantID, providerID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "provider not found"})
		return
	}

	protocol := provider.Protocol
	if protocol == "" {
		protocol = provider.ProviderType
	}
	if protocol == "ad" {
		protocol = "ldap"
	}

	now := time.Now()
	result := map[string]interface{}{
		"provider_id":   provider.ProviderID,
		"provider_type": provider.ProviderType,
		"protocol":      protocol,
		"tested_at":     now.Format(time.RFC3339),
	}

	switch protocol {
	case "oidc":
		if err := h.testOIDCConnection(c.Request.Context(), provider); err != nil {
			result["status"] = "failed"
			result["success"] = false
			result["error"] = err.Error()
			c.JSON(http.StatusOK, result)
			return
		}
		result["status"] = "success"
		result["success"] = true
		result["endpoints_discovered"] = true
		result["issuer"] = provider.OIDCIssuerURL

	case "saml", "ldap":
		status, message, err := checkSSOProviderWithoutSignIn(provider, now)
		result["status"] = status
		// Only a test that reached the provider is a full success; "checked" is partial.
		result["success"] = false
		result["message"] = message
		if protocol == "saml" {
			result["entity_id"] = provider.SAMLEntityID
			result["sso_url"] = provider.SAMLSSOServiceURL
		} else {
			result["server_url"] = provider.LDAPServerURL
			result["base_dn"] = provider.LDAPBaseDN
		}
		if err != nil {
			result["error"] = err.Error()
		}

	default:
		result["status"] = "failed"
		result["success"] = false
		result["error"] = "unsupported protocol: " + protocol
	}

	c.JSON(http.StatusOK, result)
}

// checkSSOProviderWithoutSignIn runs the connection checks that need no sign-in
// and never contact the identity provider. A SAML provider is "checked" when its
// single sign-on address is http(s) and its certificate can be read and is
// within its validity period. LDAP is a preview, so it is "not_testable", never a success.
func checkSSOProviderWithoutSignIn(provider *models.SSOProviderConfig, now time.Time) (status, message string, err error) {
	protocol := provider.Protocol
	if protocol == "" {
		protocol = provider.ProviderType
	}
	if protocol == "ad" {
		protocol = "ldap"
	}
	if protocol == "ldap" {
		return "not_testable", "LDAP connection testing is not available yet. The directory server was not contacted.", nil
	}
	if checkErr := checkSAMLConfiguration(provider, now); checkErr != nil {
		return "failed", "", checkErr
	}
	return "checked", "The address and certificate are valid. The identity provider was not contacted, so sign-in is not verified.", nil
}

// checkSAMLConfiguration checks the SAML single sign-on address and signing certificate.
func checkSAMLConfiguration(provider *models.SSOProviderConfig, now time.Time) error {
	u, err := url.Parse(provider.SAMLSSOServiceURL)
	// http is allowed as it is on save and at sign-in, for a local identity provider.
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("SAML single sign-on URL must be a valid http:// or https:// address")
	}
	cert, err := parseSAMLCertificate(provider.SAMLX509Certificate)
	if err != nil {
		return err
	}
	// Sign-in refuses a certificate outside its validity period, at either end.
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("SAML certificate is not valid until %s", cert.NotBefore.Format(time.RFC3339))
	}
	if now.After(cert.NotAfter) {
		return fmt.Errorf("SAML certificate expired on %s", cert.NotAfter.Format(time.RFC3339))
	}
	return nil
}

// parseSAMLCertificate reads a PEM certificate, or bare base64 DER as found in IdP metadata.
func parseSAMLCertificate(raw string) (*x509.Certificate, error) {
	der := []byte(strings.TrimSpace(raw))
	if block, _ := pem.Decode(der); block != nil {
		der = block.Bytes
	} else {
		decoded, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(raw), ""))
		if err != nil {
			return nil, errors.New("SAML certificate is missing or cannot be read")
		}
		der = decoded
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("SAML certificate cannot be read: %w", err)
	}
	return cert, nil
}

// GetSSOTemplates returns pre-configured SSO templates
// GET /api/v1/tenants/:tenant_id/sso/templates
func (h *SSOHandler) GetSSOTemplates(c *gin.Context) {
	templates := models.GetCommonSSOTemplates()
	c.JSON(http.StatusOK, templates)
}

// InitiateSSO initiates SSO authentication flow
// GET /api/v1/auth/sso/login/:provider_id
func (h *SSOHandler) InitiateSSO(c *gin.Context) {
	providerID, err := uuid.Parse(c.Param("provider_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid provider_id"})
		return
	}

	tenantSlug := c.Query("tenant")
	if tenantSlug == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant parameter required"})
		return
	}
	tenantID, err := h.resolveTenantID(c.Request.Context(), tenantSlug)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "tenant not found"})
		return
	}

	// Only same-site destinations are allowed after login (no open redirect)
	returnURL := SafeReturnURL(c.Query("redirect_uri"), auth.PublicBaseURL())

	response, err := h.ssoService.InitiateSSO(c.Request.Context(), tenantID, providerID, returnURL, c.ClientIP(), c.Request.UserAgent())
	if errors.Is(err, auth.ErrProtocolNotInstalled) && !h.samlLicensed(c) {
		return
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unable to start single sign-on"})
		return
	}

	if strings.EqualFold(response.ProviderType, "saml") && !h.samlLicensed(c) {
		return
	}

	// Bind the login to this browser: the callback must present the same state cookie.
	// SAML responses arrive as a cross-site POST, which needs SameSite=None.
	setSSOStateCookie(c, response.State, int((10 * time.Minute).Seconds()), response.ProviderType == "saml")
	c.Redirect(http.StatusFound, response.AuthURL)
}

// HandleSSOCallback completes an OIDC login and hands the SecureStor token to the UI.
// GET /api/v1/auth/sso/callback
func (h *SSOHandler) HandleSSOCallback(c *gin.Context) {
	state := c.Query("state")
	defer setSSOStateCookie(c, "", -1, false)

	if idpErr := c.Query("error"); idpErr != "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "identity provider returned an error", "detail": idpErr})
		return
	}
	code := c.Query("code")
	if code == "" || state == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing code or state"})
		return
	}
	cookieState, _ := c.Cookie(ssoStateCookie)
	if !statesMatch(cookieState, state) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "login session mismatch; start the sign-in again from the same browser"})
		return
	}
	if h.issueToken == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "SSO token issuing is not configured"})
		return
	}

	authResult, user, err := h.ssoService.HandleSSOCallback(c.Request.Context(), state, code, uuid.Nil)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "single sign-on failed"})
		return
	}

	token, err := h.issueToken(withSessionLimit(c.Request.Context(), authResult.SessionLimit), user.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to issue session token"})
		return
	}

	h.recordSignIn(c, user, "sso_oidc")
	finishSSO(c, http.StatusFound, authResult.ReturnURL, token)
}

// GetAuthenticationLogs retrieves SSO authentication logs
// GET /api/v1/tenants/:tenant_id/sso/logs
func (h *SSOHandler) GetAuthenticationLogs(c *gin.Context) {
	tenantID, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id"})
		return
	}

	limit, offset := ssoLogsPage(c.Query("limit"), c.Query("offset"))

	logs, err := h.repo.SSOAuthenticationLogs(c.Request.Context(), tenantID, limit, offset)
	if err != nil {
		respondInternal(c, err, "")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"logs":   logs,
		"count":  len(logs),
		"limit":  limit,
		"offset": offset,
	})
}

// GetUserSSOMapping retrieves SSO mapping for a user
// GET /api/v1/tenants/:tenant_id/sso/users/:user_id/mappings
func (h *SSOHandler) GetUserSSOMapping(c *gin.Context) {
	tenantID, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id"})
		return
	}

	userID, err := uuid.Parse(c.Param("user_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user_id"})
		return
	}

	mapping, err := h.repo.SSOUserMapping(c.Request.Context(), tenantID, userID)
	if errors.Is(err, repository.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "mapping not found"})
		return
	}
	if err != nil {
		respondInternal(c, err, "")
		return
	}

	c.JSON(http.StatusOK, mapping)
}

// Helper functions

func maskSSOProviderSecrets(provider *models.SSOProviderConfig) {
	if provider.OIDCClientSecret != "" {
		provider.OIDCClientSecret = auth.RedactedSecret
	}
	if provider.LDAPBindPassword != "" {
		provider.LDAPBindPassword = auth.RedactedSecret
	}
	provider.SAMLPrivateKey = ""
}

// resolveTenantID finds the active tenant a login page's slug names.
func (h *SSOHandler) resolveTenantID(ctx context.Context, slug string) (uuid.UUID, error) {
	return h.repo.ActiveTenantIDBySlug(ctx, slug)
}

// ssoLogsPage reads the log page size (1-1000, default 100) and offset
// (default 0); values out of range fall back to the defaults.
func ssoLogsPage(limitParam, offsetParam string) (limit, offset int) {
	limit = 100
	if n, err := strconv.Atoi(limitParam); err == nil && n > 0 && n <= 1000 {
		limit = n
	}
	if n, err := strconv.Atoi(offsetParam); err == nil && n >= 0 {
		offset = n
	}
	return limit, offset
}

func (h *SSOHandler) testOIDCConnection(ctx context.Context, provider *models.SSOProviderConfig) error {
	if provider.OIDCIssuerURL == "" {
		return errors.New("OIDC issuer URL is not configured")
	}
	discoveryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := auth.NewOIDCProvider(discoveryCtx, provider.OIDCIssuerURL); err != nil {
		return fmt.Errorf("OIDC discovery failed for issuer %s: %w", provider.OIDCIssuerURL, err)
	}
	return nil
}
