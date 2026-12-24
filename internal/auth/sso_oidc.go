package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/publicurl"
	"golang.org/x/oauth2"
)

// SSOOIDCHandler handles OIDC-specific SSO operations
type SSOOIDCHandler struct {
	ssoService *SSOService
}

// NewSSOOIDCHandler creates a new OIDC handler
func NewSSOOIDCHandler(ssoService *SSOService) *SSOOIDCHandler {
	return &SSOOIDCHandler{
		ssoService: ssoService,
	}
}

// BuildAuthURL builds the OIDC authorization URL
func (h *SSOOIDCHandler) BuildAuthURL(provider *models.SSOProviderConfig, state, nonce string) (string, error) {
	// Discover OIDC endpoints if not cached
	if provider.OIDCAuthorizationEndpoint == "" {
		if err := h.discoverOIDCEndpoints(provider); err != nil {
			return "", fmt.Errorf("failed to discover OIDC endpoints: %w", err)
		}
	}

	// Build OAuth2 config
	oauth2Config := &oauth2.Config{
		ClientID:     provider.OIDCClientID,
		ClientSecret: provider.OIDCClientSecret,
		RedirectURL:  h.buildRedirectURL(provider),
		Endpoint: oauth2.Endpoint{
			AuthURL:  provider.OIDCAuthorizationEndpoint,
			TokenURL: provider.OIDCTokenEndpoint,
		},
		Scopes: provider.OIDCScopes,
	}

	// Build auth URL with PKCE
	codeVerifier := generateCodeVerifier()
	codeChallenge := generateCodeChallenge(codeVerifier)

	authURL := oauth2Config.AuthCodeURL(state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)

	// Store code verifier in session state
	if err := h.ssoService.storeCodeVerifier(state, codeVerifier); err != nil {
		return "", fmt.Errorf("failed to store code verifier: %w", err)
	}

	return authURL, nil
}

// HandleCallback processes the OIDC callback
func (h *SSOOIDCHandler) HandleCallback(ctx context.Context, provider *models.SSOProviderConfig, code, state, nonce string) (*models.SSOAuthenticationResult, error) {
	// Discover OIDC endpoints if needed
	if provider.OIDCTokenEndpoint == "" {
		if err := h.discoverOIDCEndpoints(provider); err != nil {
			return nil, fmt.Errorf("failed to discover OIDC endpoints: %w", err)
		}
	}

	// Retrieve code verifier
	codeVerifier, err := h.ssoService.getCodeVerifier(state)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve code verifier: %w", err)
	}

	// Build OAuth2 config
	oauth2Config := &oauth2.Config{
		ClientID:     provider.OIDCClientID,
		ClientSecret: provider.OIDCClientSecret,
		RedirectURL:  h.buildRedirectURL(provider),
		Endpoint: oauth2.Endpoint{
			AuthURL:  provider.OIDCAuthorizationEndpoint,
			TokenURL: provider.OIDCTokenEndpoint,
		},
		Scopes: provider.OIDCScopes,
	}

	// Token, key and user-info endpoints come from tenant-supplied discovery
	ctx = GuardedContext(ctx, provider.OIDCIssuerURL)

	// Exchange authorization code for tokens with PKCE
	token, err := oauth2Config.Exchange(ctx, code,
		oauth2.SetAuthURLParam("code_verifier", codeVerifier),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to exchange code for token: %w", err)
	}

	// Extract and verify ID token
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		return nil, fmt.Errorf("no id_token in token response")
	}

	// Initialize OIDC provider
	oidcProvider, err := NewOIDCProvider(ctx, provider.OIDCIssuerURL)
	if err != nil {
		return nil, fmt.Errorf("failed to create OIDC provider: %w", err)
	}

	// Verify ID token with clock skew tolerance (5 minutes)
	verifier := oidcProvider.Verifier(&oidc.Config{
		ClientID:        provider.OIDCClientID,
		SkipExpiryCheck: false,
		SkipIssuerCheck: false,
		Now:             time.Now,
	})

	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("failed to verify ID token: %w", err)
	}

	// SECURITY: the nonce binds the ID token to this login attempt (prevents replay)
	if nonce == "" || idToken.Nonce != nonce {
		return nil, fmt.Errorf("ID token nonce mismatch")
	}

	// Extract claims including MFA assertion
	var claims oidcClaims

	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("failed to parse ID token claims: %w", err)
	}

	// SECURITY: refuse addresses the IdP explicitly reports as unverified
	if claims.EmailVerified != nil && !*claims.EmailVerified {
		return nil, fmt.Errorf("email %s is not verified by the identity provider", claims.Email)
	}

	// SECURITY: Enforce MFA if required (CRA-aligned)
	if provider.RequireMFA {
		if !h.validateMFAAssertion(&claims) {
			return nil, fmt.Errorf("MFA required but not asserted by IdP - authentication rejected")
		}
		slog.InfoContext(ctx, "mfa assertion validated", "component", "sso", "provider_id", provider.ProviderID)
	}

	// Validate email domain if domain restrictions are configured
	if len(provider.AllowedDomains) > 0 && !h.isEmailDomainAllowed(claims.Email, provider.AllowedDomains) {
		return nil, fmt.Errorf("email domain not allowed: %s", claims.Email)
	}

	// Get user info for additional attributes (optional)
	userInfo, err := h.getUserInfo(ctx, oidcProvider, token.AccessToken)
	if err != nil {
		slog.WarnContext(ctx, "oidc user info fetch failed", "component", "sso", "provider_id", provider.ProviderID, "error", err)
	}

	// Build authentication result
	result := &models.SSOAuthenticationResult{
		Subject:               claims.Subject,
		Email:                 claims.Email,
		Name:                  claims.Name,
		GivenName:             claims.GivenName,
		FamilyName:            claims.FamilyName,
		Groups:                append(append([]string{}, claims.Groups...), claims.Roles...), // Combine groups and roles
		GroupClaims:           claims.Groups,
		GroupClaimsIncomplete: claims.HasGroups || claims.ClaimNames["groups"] != "",
		Attributes:            make(map[string]string),
		AccessToken:           token.AccessToken,
		IDToken:               rawIDToken,
		RefreshToken:          token.RefreshToken,
		ExpiresAt:             token.Expiry,
		MFAVerified:           h.validateMFAAssertion(&claims),
	}

	// Add additional attributes from user info
	if userInfo != nil {
		result.Attributes = h.extractUserAttributes(userInfo, provider.UserAttributeMapping)
	}

	return result, nil
}

// discoverOIDCEndpoints performs OIDC discovery
func (h *SSOOIDCHandler) discoverOIDCEndpoints(provider *models.SSOProviderConfig) error {
	ctx := context.Background()

	// Check cache first. Endpoints of another issuer are left over from before
	// the provider's issuer URL was changed.
	cachedMetadata, err := h.ssoService.getMetadataCache(provider.ProviderID, "oidc_discovery")
	if err == nil && cachedMetadata["issuer"] == provider.OIDCIssuerURL {
		// Use cached metadata
		if authURL, ok := cachedMetadata["authorization_endpoint"].(string); ok {
			provider.OIDCAuthorizationEndpoint = authURL
		}
		if tokenURL, ok := cachedMetadata["token_endpoint"].(string); ok {
			provider.OIDCTokenEndpoint = tokenURL
		}
		if userinfoURL, ok := cachedMetadata["userinfo_endpoint"].(string); ok {
			provider.OIDCUserInfoEndpoint = userinfoURL
		}
		if jwksURI, ok := cachedMetadata["jwks_uri"].(string); ok {
			provider.OIDCJWKsURI = jwksURI
		}
		if endSessionURL, ok := cachedMetadata["end_session_endpoint"].(string); ok {
			provider.OIDCEndSessionEndpoint = endSessionURL
		}
		return nil
	}

	// Perform discovery
	oidcProvider, err := NewOIDCProvider(ctx, provider.OIDCIssuerURL)
	if err != nil {
		return fmt.Errorf("OIDC discovery failed: %w", err)
	}

	// Extract endpoints
	endpoint := oidcProvider.Endpoint()
	provider.OIDCAuthorizationEndpoint = endpoint.AuthURL
	provider.OIDCTokenEndpoint = endpoint.TokenURL

	// Get additional endpoints from provider claims
	var claims struct {
		UserinfoEndpoint   string `json:"userinfo_endpoint"`
		JWKsURI            string `json:"jwks_uri"`
		EndSessionEndpoint string `json:"end_session_endpoint"`
	}
	if err := oidcProvider.Claims(&claims); err == nil {
		provider.OIDCUserInfoEndpoint = claims.UserinfoEndpoint
		provider.OIDCJWKsURI = claims.JWKsURI
		provider.OIDCEndSessionEndpoint = claims.EndSessionEndpoint
	}

	// Cache metadata for 24 hours
	metadata := map[string]interface{}{
		"issuer":                 provider.OIDCIssuerURL,
		"authorization_endpoint": provider.OIDCAuthorizationEndpoint,
		"token_endpoint":         provider.OIDCTokenEndpoint,
		"userinfo_endpoint":      provider.OIDCUserInfoEndpoint,
		"jwks_uri":               provider.OIDCJWKsURI,
		"end_session_endpoint":   provider.OIDCEndSessionEndpoint,
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour)
	if err := h.ssoService.cacheMetadata(provider.ProviderID, "oidc_discovery", metadata, &expiresAt); err != nil {
		slog.Warn("oidc metadata cache failed", "component", "sso", "provider_id", provider.ProviderID, "error", err)
	}

	return nil
}

// getUserInfo retrieves user information from the UserInfo endpoint
func (h *SSOOIDCHandler) getUserInfo(ctx context.Context, provider *oidc.Provider, accessToken string) (map[string]interface{}, error) {
	userInfo, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: accessToken}))
	if err != nil {
		return nil, err
	}

	var claims map[string]interface{}
	if err := userInfo.Claims(&claims); err != nil {
		return nil, err
	}

	return claims, nil
}

// extractUserAttributes extracts user attributes based on mapping configuration
func (h *SSOOIDCHandler) extractUserAttributes(userInfo map[string]interface{}, mapping map[string]string) map[string]string {
	attributes := make(map[string]string)

	for key, value := range userInfo {
		if mappedKey, ok := mapping[key]; ok {
			if strValue, ok := value.(string); ok {
				attributes[mappedKey] = strValue
			}
		}
	}

	return attributes
}

// isEmailDomainAllowed checks if the email domain is in the allowed list
func (h *SSOOIDCHandler) isEmailDomainAllowed(email string, allowedDomains []string) bool {
	if len(allowedDomains) == 0 {
		return true
	}

	// Extract domain from email
	atIndex := -1
	for i, c := range email {
		if c == '@' {
			atIndex = i
			break
		}
	}
	if atIndex == -1 {
		return false
	}
	domain := email[atIndex+1:]

	// Check if domain is in allowed list
	for _, allowedDomain := range allowedDomains {
		if domain == allowedDomain {
			return true
		}
	}

	return false
}

// validateMFAAssertion checks if MFA was performed by the IdP
// Verifies MFA assertion from IdP (SecureStor does not implement MFA)
// oidcClaims are the ID token claims SecureStor reads, including MFA hints.
type oidcClaims struct {
	Subject       string   `json:"sub"`
	Email         string   `json:"email"`
	EmailVerified *bool    `json:"email_verified"` // nil when the IdP omits it
	Name          string   `json:"name"`
	GivenName     string   `json:"given_name"`
	FamilyName    string   `json:"family_name"`
	Groups        []string `json:"groups"`
	Roles         []string `json:"roles"`
	// Entra ID group overage: the groups are behind a Graph call, not in the token.
	ClaimNames   map[string]string `json:"_claim_names,omitempty"`
	HasGroups    bool              `json:"hasgroups,omitempty"`
	AMR          []string          `json:"amr,omitempty"`           // Authentication Methods References
	ACR          string            `json:"acr,omitempty"`           // Authentication Context Class Reference
	AuthTime     int64             `json:"auth_time,omitempty"`     // Time of authentication
	MFACompleted bool              `json:"mfa_completed,omitempty"` // Custom MFA claim (Azure AD)
}

func (h *SSOOIDCHandler) validateMFAAssertion(claims interface{}) bool {
	type mfaClaims struct {
		AMR          []string `json:"amr,omitempty"`
		ACR          string   `json:"acr,omitempty"`
		MFACompleted bool     `json:"mfa_completed,omitempty"`
	}

	c, ok := claims.(*oidcClaims)
	if !ok {
		return false
	}

	// Check Azure AD MFA claim
	if c.MFACompleted {
		return true
	}

	// Check AMR (Authentication Methods References)
	// Common MFA values: "mfa", "otp", "sms", "totp", "phone", "hwk" (hardware key)
	for _, method := range c.AMR {
		if method == "mfa" || method == "otp" || method == "totp" || method == "sms" || method == "hwk" {
			return true
		}
	}

	// Check ACR (Authentication Context Class Reference)
	// Example: "urn:oasis:names:tc:SAML:2.0:ac:classes:MFA"
	if c.ACR != "" && (c.ACR == "urn:oasis:names:tc:SAML:2.0:ac:classes:MFA" ||
		c.ACR == "http://schemas.microsoft.com/claims/multipleauthn") {
		return true
	}

	return false
}

// buildRedirectURL builds the OAuth2 redirect URL
func (h *SSOOIDCHandler) buildRedirectURL(provider *models.SSOProviderConfig) string {
	// This should be configurable per environment
	baseURL := getBaseURL() // Get from config
	return fmt.Sprintf("%s/api/v1/auth/sso/callback", baseURL)
}

// generateCodeVerifier generates a PKCE code verifier
func generateCodeVerifier() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// generateCodeChallenge generates a PKCE code challenge
func generateCodeChallenge(verifier string) string {
	hash := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

// getBaseURL returns the base URL for the application
// It reads PUBLIC_URL, the externally reachable origin serving /api/v1/auth/sso/callback.
func getBaseURL() string {
	return PublicBaseURL()
}

// PublicBaseURL returns PUBLIC_URL without a trailing slash (default http://localhost:8080).
func PublicBaseURL() string {
	if v := publicurl.FromEnv(); v != "" {
		return v
	}
	return "http://localhost:8080"
}

// Placeholder methods for SSOService integration
func (s *SSOService) storeCodeVerifier(state, verifier string) error {
	query := `UPDATE sso_session_state SET pkce_code_verifier = $1 WHERE state_value = $2`
	_, err := s.db.Exec(query, verifier, state)
	return err
}

func (s *SSOService) getCodeVerifier(state string) (string, error) {
	var verifier string
	query := `SELECT pkce_code_verifier FROM sso_session_state WHERE state_value = $1`
	err := s.db.QueryRow(query, state).Scan(&verifier)
	return verifier, err
}

func (s *SSOService) getMetadataCache(providerID uuid.UUID, metadataType string) (map[string]interface{}, error) {
	query := `
		SELECT metadata_content 
		FROM sso_metadata_cache 
		WHERE provider_id = $1 AND metadata_type = $2 
		AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)`

	var raw []byte
	if err := s.db.QueryRow(query, providerID, metadataType).Scan(&raw); err != nil {
		return nil, err
	}
	var content map[string]interface{}
	if err := json.Unmarshal(raw, &content); err != nil {
		return nil, err
	}
	return content, nil
}

func (s *SSOService) cacheMetadata(providerID uuid.UUID, metadataType string, metadata map[string]interface{}, expiresAt *time.Time) error {
	query := `
		INSERT INTO sso_metadata_cache (provider_id, metadata_type, metadata_content, expires_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (provider_id, metadata_type) 
		DO UPDATE SET metadata_content = $3, expires_at = $4, cached_at = CURRENT_TIMESTAMP`

	content, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(query, providerID, metadataType, content, expiresAt)
	return err
}
