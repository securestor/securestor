package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/models"
)

// SSOService handles tenant-scoped SSO operations
// OIDC is built in; modules add other protocols (AddProtocol), SAML among them.
type SSOService struct {
	db        *sql.DB
	protocols map[string]SSOProtocol // by provider type, without OIDC
}

// NewSSOService creates a new multi-tenant SSO service
func NewSSOService(db *sql.DB) *SSOService {
	return &SSOService{
		db: db,
	}
}

// ============================================================
// Provider Management
// ============================================================

// CreateSSOProvider creates a new SSO provider configuration for a tenant
// Only tenant admins can create SSO providers (not super admin from tenant UI)
func (s *SSOService) CreateSSOProvider(ctx context.Context, tenantID uuid.UUID, provider *models.SSOProviderConfig, createdBy uuid.UUID) (*models.SSOProviderConfig, error) {
	slog.DebugContext(ctx, "creating sso provider", "component", "sso", "tenant_id", tenantID, "provider_type", provider.ProviderType)

	// Validate provider configuration
	if err := s.validateProviderConfig(provider); err != nil {
		return nil, fmt.Errorf("invalid SSO provider configuration: %w", err)
	}

	// Generate provider ID and slug
	provider.ProviderID = uuid.New()
	if provider.ProviderSlug == "" {
		provider.ProviderSlug = generateSlug(provider.ProviderName)
	}

	// Set defaults
	if provider.SessionTimeoutMinutes == 0 {
		provider.SessionTimeoutMinutes = 480 // 8 hours default
	}
	if err := s.mayEnforce(ctx, tenantID, provider); err != nil {
		return nil, err
	}
	if err := s.resolveProviderRoles(ctx, tenantID, provider); err != nil {
		return nil, err
	}

	// Insert provider configuration
	query := `
		INSERT INTO sso_providers (
			provider_id, tenant_id, provider_name, provider_type, provider_slug,
			oidc_issuer_url, oidc_client_id, oidc_client_secret, oidc_scopes,
			saml_entity_id, saml_sso_url, saml_certificate, saml_slo_url,
			saml_name_id_format, saml_attribute_mapping,
			ldap_url, ldap_bind_dn, ldap_bind_password, ldap_base_dn,
			auto_provision_users, auto_update_user_attributes,
			user_attribute_mapping, role_mapping, default_role,
			enabled, enforced, allowed_domains, require_mfa,
			session_timeout_minutes, status, created_by
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
			$17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29,
			COALESCE(NULLIF($30, ''), 'draft'), $31
		)
		RETURNING created_at, updated_at`

	err := s.db.QueryRowContext(ctx, query,
		provider.ProviderID, tenantID, provider.ProviderName, provider.ProviderType, provider.ProviderSlug,
		provider.OIDCIssuerURL, provider.OIDCClientID, provider.OIDCClientSecret, pq.Array(provider.OIDCScopes),
		provider.SAMLEntityID, provider.SAMLSSOServiceURL, provider.SAMLX509Certificate, provider.SAMLSLOURL,
		provider.SAMLNameIDFormat, jsonMarshal(provider.SAMLAttributeMapping),
		provider.LDAPServerURL, provider.LDAPBindDN, provider.LDAPBindPassword, provider.LDAPBaseDN,
		provider.AutoProvisionUsers, provider.AutoUpdateUserAttributes,
		jsonMarshal(provider.UserAttributeMapping), jsonMarshal(provider.RoleMapping), provider.DefaultRole,
		provider.Enabled, provider.EnforcedSSO, pq.Array(provider.AllowedDomains), provider.RequireMFA,
		provider.SessionTimeoutMinutes, provider.Status, nullUUID(createdBy),
	).Scan(&provider.CreatedAt, &provider.UpdatedAt)

	if err != nil {
		return nil, fmt.Errorf("failed to create SSO provider: %w", err)
	}

	slog.InfoContext(ctx, "sso provider created", "component", "sso", "tenant_id", tenantID, "provider_id", provider.ProviderID, "provider_type", provider.ProviderType)

	return provider, nil
}

// RedactedSecret replaces secrets in API responses.
const RedactedSecret = "***REDACTED***"

// GetSSOProvider retrieves an SSO provider configuration
func (s *SSOService) GetSSOProvider(ctx context.Context, tenantID, providerID uuid.UUID) (*models.SSOProviderConfig, error) {
	return s.getProvider(ctx, "provider_id = $1 AND tenant_id = $2", providerID, tenantID)
}

// GetSSOProviderByID retrieves a provider without knowing its tenant. Only for
// public, per-provider endpoints (SAML metadata) whose URL carries the ID.
func (s *SSOService) GetSSOProviderByID(ctx context.Context, providerID uuid.UUID) (*models.SSOProviderConfig, error) {
	return s.getProvider(ctx, "provider_id = $1", providerID)
}

const providerColumns = `
	provider_id, tenant_id, provider_name, provider_type, COALESCE(provider_slug, ''),
	COALESCE(oidc_issuer_url, ''), COALESCE(oidc_client_id, ''), COALESCE(oidc_client_secret, ''), oidc_scopes,
	COALESCE(saml_entity_id, ''), COALESCE(saml_sso_url, ''), COALESCE(saml_slo_url, ''), COALESCE(saml_certificate, ''),
	COALESCE(saml_name_id_format, ''), COALESCE(saml_attribute_mapping, 'null'::jsonb),
	COALESCE(saml_want_assertions_signed, true), COALESCE(saml_want_response_signed, true),
	COALESCE(ldap_url, ''), COALESCE(ldap_bind_dn, ''), COALESCE(ldap_bind_password, ''), COALESCE(ldap_base_dn, ''),
	COALESCE(auto_provision_users, true), COALESCE(auto_update_user_attributes, true),
	COALESCE(user_attribute_mapping, 'null'::jsonb), COALESCE(role_mapping, 'null'::jsonb), COALESCE(default_role, ''),
	COALESCE(enabled, false), COALESCE(enforced, false), allowed_domains, COALESCE(require_mfa, false),
	COALESCE(session_timeout_minutes, 480), COALESCE(status, ''),
	last_tested_at, COALESCE(last_test_result::text, ''),
	created_at, updated_at`

func (s *SSOService) getProvider(ctx context.Context, where string, args ...interface{}) (*models.SSOProviderConfig, error) {
	provider := &models.SSOProviderConfig{}
	var lastTestedAt sql.NullTime
	var samlAttrs, userAttrs, roleMap []byte

	err := s.db.QueryRowContext(ctx, "SELECT "+providerColumns+" FROM sso_providers WHERE "+where, args...).Scan(
		&provider.ProviderID, &provider.TenantID, &provider.ProviderName, &provider.ProviderType, &provider.ProviderSlug,
		&provider.OIDCIssuerURL, &provider.OIDCClientID, &provider.OIDCClientSecret, pq.Array(&provider.OIDCScopes),
		&provider.SAMLEntityID, &provider.SAMLSSOServiceURL, &provider.SAMLSLOURL, &provider.SAMLX509Certificate,
		&provider.SAMLNameIDFormat, &samlAttrs,
		&provider.SAMLWantAssertionsSigned, &provider.SAMLWantResponseSigned,
		&provider.LDAPServerURL, &provider.LDAPBindDN, &provider.LDAPBindPassword, &provider.LDAPBaseDN,
		&provider.AutoProvisionUsers, &provider.AutoUpdateUserAttributes,
		&userAttrs, &roleMap, &provider.DefaultRole,
		&provider.Enabled, &provider.EnforcedSSO, pq.Array(&provider.AllowedDomains), &provider.RequireMFA,
		&provider.SessionTimeoutMinutes, &provider.Status,
		&lastTestedAt, &provider.LastTestResult,
		&provider.CreatedAt, &provider.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, errors.New("SSO provider not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get SSO provider: %w", err)
	}
	for _, m := range []struct {
		raw []byte
		dst *map[string]string
	}{{samlAttrs, &provider.SAMLAttributeMapping}, {userAttrs, &provider.UserAttributeMapping}, {roleMap, &provider.RoleMapping}} {
		if len(m.raw) > 0 && string(m.raw) != "null" {
			if err := json.Unmarshal(m.raw, m.dst); err != nil {
				return nil, fmt.Errorf("SSO provider has an invalid attribute or role mapping: %w", err)
			}
		}
	}
	if lastTestedAt.Valid {
		provider.LastTestedAt = &lastTestedAt.Time
	}
	return provider, nil
}

// GetSSOProviderBySlug retrieves an SSO provider by tenant and slug
func (s *SSOService) GetSSOProviderBySlug(ctx context.Context, tenantID uuid.UUID, providerSlug string) (*models.SSOProviderConfig, error) {
	query := `
		SELECT provider_id
		FROM sso_providers
		WHERE tenant_id = $1 AND provider_slug = $2`

	var providerID uuid.UUID
	err := s.db.QueryRowContext(ctx, query, tenantID, providerSlug).Scan(&providerID)
	if err == sql.ErrNoRows {
		return nil, errors.New("SSO provider not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to lookup SSO provider: %w", err)
	}

	return s.GetSSOProvider(ctx, tenantID, providerID)
}

// ListSSOProviders lists all SSO providers for a tenant
func (s *SSOService) ListSSOProviders(ctx context.Context, tenantID uuid.UUID, includeDisabled bool) ([]*models.SSOProviderConfig, error) {
	query := `
		SELECT 
			provider_id, provider_name, provider_type, COALESCE(provider_slug, ''),
			COALESCE(enabled, false), COALESCE(enforced, false), COALESCE(status, ''), created_at, updated_at
		FROM sso_providers
		WHERE tenant_id = $1`

	if !includeDisabled {
		query += " AND enabled = true"
	}
	query += " ORDER BY provider_name"

	rows, err := s.db.QueryContext(ctx, query, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to list SSO providers: %w", err)
	}
	defer rows.Close()

	var providers []*models.SSOProviderConfig
	for rows.Next() {
		p := &models.SSOProviderConfig{}
		err := rows.Scan(
			&p.ProviderID, &p.ProviderName, &p.ProviderType, &p.ProviderSlug,
			&p.Enabled, &p.EnforcedSSO, &p.Status, &p.CreatedAt, &p.UpdatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan SSO provider: %w", err)
		}
		providers = append(providers, p)
	}

	return providers, nil
}

// UpdateSSOProvider updates an SSO provider configuration
func (s *SSOService) UpdateSSOProvider(ctx context.Context, tenantID, providerID uuid.UUID, updates *models.SSOProviderConfig, updatedBy uuid.UUID) error {
	slog.DebugContext(ctx, "updating sso provider", "component", "sso", "tenant_id", tenantID, "provider_id", providerID)

	// Validate updates
	if err := s.validateProviderConfig(updates); err != nil {
		return fmt.Errorf("invalid SSO provider configuration: %w", err)
	}
	if err := s.mayEnforce(ctx, tenantID, updates); err != nil {
		return err
	}

	if err := s.resolveProviderRoles(ctx, tenantID, updates); err != nil {
		return err
	}

	// Secrets are write-only: an empty or redacted value keeps the stored one
	query := `
		UPDATE sso_providers SET
			provider_name = $1,
			oidc_issuer_url = $2, oidc_client_id = $3,
			oidc_client_secret = COALESCE(NULLIF(NULLIF($4, ''), '` + RedactedSecret + `'), oidc_client_secret), oidc_scopes = $5,
			saml_entity_id = $6, saml_sso_url = $7, saml_certificate = $8, saml_slo_url = $9,
			saml_name_id_format = $10, saml_attribute_mapping = $11,
			ldap_url = $12, ldap_bind_dn = $13,
			ldap_bind_password = COALESCE(NULLIF(NULLIF($14, ''), '` + RedactedSecret + `'), ldap_bind_password), ldap_base_dn = $15,
			auto_provision_users = $16, auto_update_user_attributes = $17,
			user_attribute_mapping = $18, role_mapping = $19, default_role = $20,
			enabled = $21, enforced = $22, allowed_domains = $23, require_mfa = $24,
			session_timeout_minutes = $25, status = COALESCE(NULLIF($26, ''), status), updated_by = $27,
			updated_at = CURRENT_TIMESTAMP
		WHERE provider_id = $28 AND tenant_id = $29`

	result, err := s.db.ExecContext(ctx, query,
		updates.ProviderName,
		updates.OIDCIssuerURL, updates.OIDCClientID, updates.OIDCClientSecret, pq.Array(updates.OIDCScopes),
		updates.SAMLEntityID, updates.SAMLSSOServiceURL, updates.SAMLX509Certificate, updates.SAMLSLOURL,
		updates.SAMLNameIDFormat, jsonMarshal(updates.SAMLAttributeMapping),
		updates.LDAPServerURL, updates.LDAPBindDN, updates.LDAPBindPassword, updates.LDAPBaseDN,
		updates.AutoProvisionUsers, updates.AutoUpdateUserAttributes,
		jsonMarshal(updates.UserAttributeMapping), jsonMarshal(updates.RoleMapping), updates.DefaultRole,
		updates.Enabled, updates.EnforcedSSO, pq.Array(updates.AllowedDomains), updates.RequireMFA,
		updates.SessionTimeoutMinutes, updates.Status, nullUUID(updatedBy),
		providerID, tenantID,
	)

	if err != nil {
		return fmt.Errorf("failed to update SSO provider: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return errors.New("SSO provider not found")
	}

	slog.InfoContext(ctx, "sso provider updated", "component", "sso", "tenant_id", tenantID, "provider_id", providerID)
	return nil
}

// DeleteSSOProvider deletes an SSO provider
func (s *SSOService) DeleteSSOProvider(ctx context.Context, tenantID, providerID uuid.UUID) error {
	slog.InfoContext(ctx, "deleting sso provider", "component", "sso", "tenant_id", tenantID, "provider_id", providerID)

	query := `DELETE FROM sso_providers WHERE provider_id = $1 AND tenant_id = $2`
	result, err := s.db.ExecContext(ctx, query, providerID, tenantID)
	if err != nil {
		return fmt.Errorf("failed to delete SSO provider: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return errors.New("SSO provider not found")
	}

	return nil
}

// ============================================================
// Authentication Flow
// ============================================================

// InitiateSSO initiates SSO authentication for a tenant
// Returns authorization URL and state parameter
func (s *SSOService) InitiateSSO(ctx context.Context, tenantID, providerID uuid.UUID, returnURL string, clientIP string, userAgent string) (*models.SSOInitiateResponse, error) {
	slog.DebugContext(ctx, "sso initiated", "component", "sso", "tenant_id", tenantID, "provider_id", providerID)

	// Get provider configuration
	provider, err := s.GetSSOProvider(ctx, tenantID, providerID)
	if err != nil {
		return nil, fmt.Errorf("failed to get SSO provider: %w", err)
	}

	if !provider.Enabled {
		return nil, errors.New("SSO provider is disabled")
	}

	// Generate state and nonce
	state, err := generateRandomString(32)
	if err != nil {
		return nil, fmt.Errorf("failed to generate state: %w", err)
	}

	nonce, err := generateRandomString(32)
	if err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	// Store session state
	expiresAt := time.Now().Add(10 * time.Minute)
	err = s.storeSessionState(ctx, tenantID, providerID, state, nonce, returnURL, clientIP, userAgent, expiresAt)
	if err != nil {
		return nil, fmt.Errorf("failed to store session state: %w", err)
	}

	var authURL string

	// Generate authorization URL based on provider type
	switch provider.ProviderType {
	case "oidc":
		authURL, err = s.buildOIDCAuthURL(provider, state, nonce)
	case "saml":
		var protocol SSOProtocol
		if protocol, err = s.protocol(provider.ProviderType); err == nil {
			authURL, err = protocol.AuthURL(provider, state, nonce)
		}
	case "ldap", "ad":
		// LDAP doesn't use redirect-based auth
		return nil, errors.New("LDAP authentication requires direct credential submission")
	default:
		return nil, fmt.Errorf("unsupported provider type: %s", provider.ProviderType)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to build authorization URL: %w", err)
	}

	return &models.SSOInitiateResponse{
		AuthURL:      authURL,
		State:        state,
		ProviderType: provider.ProviderType,
		ProviderName: provider.ProviderName,
	}, nil
}

// HandleSSOCallback processes SSO callback after user authentication.
// credential is the OIDC authorization code or the base64 SAMLResponse.
// The tenant comes from the stored login state, which is consumed atomically so
// each state value can be used only once. expectedProvider, if set, must match
// the provider the login was started with.
func (s *SSOService) HandleSSOCallback(ctx context.Context, state, credential string, expectedProvider uuid.UUID) (*models.SSOAuthenticationResult, *models.User, error) {
	sessionState, err := s.consumeSessionState(ctx, state)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid or expired session state: %w", err)
	}
	tenantID := sessionState.TenantID
	if expectedProvider != uuid.Nil && expectedProvider != sessionState.ProviderID {
		return nil, nil, errors.New("response is for a different SSO provider than the login")
	}

	// Get provider configuration
	provider, err := s.GetSSOProvider(ctx, tenantID, sessionState.ProviderID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get SSO provider: %w", err)
	}
	if !provider.Enabled {
		return nil, nil, errors.New("SSO provider is disabled")
	}

	var authResult *models.SSOAuthenticationResult

	// Handle callback based on provider type
	switch provider.ProviderType {
	case "oidc":
		authResult, err = s.handleOIDCCallback(ctx, provider, credential, state, sessionState.Nonce)
	case "saml":
		var protocol SSOProtocol
		if protocol, err = s.protocol(provider.ProviderType); err == nil {
			authResult, err = protocol.Authenticate(ctx, provider, credential, sessionState.Nonce)
		}
	default:
		return nil, nil, fmt.Errorf("unsupported provider type: %s", provider.ProviderType)
	}

	if err != nil {
		s.logAuthAttempt(ctx, sessionState, uuid.Nil, nil, "auth_error", err.Error())
		return nil, nil, fmt.Errorf("authentication failed: %w", err)
	}

	// Provision or update user
	user, err := s.provisionUser(ctx, tenantID, provider, authResult)
	if err != nil {
		s.logAuthAttempt(ctx, sessionState, uuid.Nil, authResult, "provisioning_error", err.Error())
		return nil, nil, fmt.Errorf("user provisioning failed: %w", err)
	}
	if !user.IsActive {
		s.logAuthAttempt(ctx, sessionState, user.ID, authResult, "user_inactive", "user is deactivated")
		return nil, nil, errors.New("user account is deactivated")
	}

	authResult.UserID = user.ID
	authResult.ReturnURL = sessionState.ReturnURL
	authResult.SessionLimit = time.Duration(provider.SessionTimeoutMinutes) * time.Minute

	// Log successful authentication
	s.logAuthAttempt(ctx, sessionState, user.ID, authResult, "", "")

	slog.InfoContext(ctx, "sso authentication succeeded", "component", "sso", "tenant_id", tenantID, "user_id", user.ID, "provider_id", provider.ProviderID)

	return authResult, user, nil
}

// consumeSessionState marks an unexpired, unused login state as used and returns it,
// in one statement so concurrent callbacks cannot both use it.
func (s *SSOService) consumeSessionState(ctx context.Context, state string) (*models.SSOSessionState, error) {
	sessionState := &models.SSOSessionState{StateValue: state}
	var nonce, returnURL sql.NullString
	err := s.db.QueryRowContext(ctx, `
		UPDATE sso_session_state SET used_at = CURRENT_TIMESTAMP
		WHERE state_value = $1 AND used_at IS NULL AND expires_at > CURRENT_TIMESTAMP
		RETURNING tenant_id, provider_id, nonce, return_url,
			COALESCE(host(request_ip), ''), COALESCE(request_user_agent, '')`, state).Scan(
		&sessionState.TenantID, &sessionState.ProviderID, &nonce, &returnURL,
		&sessionState.RequestIP, &sessionState.RequestUserAgent)
	if err == sql.ErrNoRows {
		return nil, errors.New("invalid or expired session state")
	}
	if err != nil {
		return nil, err
	}
	sessionState.Nonce, sessionState.ReturnURL = nonce.String, returnURL.String
	return sessionState, nil
}

// ============================================================
// Helper Functions
// ============================================================

func (s *SSOService) validateProviderConfig(provider *models.SSOProviderConfig) error {
	if provider.ProviderName == "" {
		return errors.New("provider name is required")
	}

	switch provider.ProviderType {
	case "oidc":
		if provider.OIDCIssuerURL == "" {
			return errors.New("OIDC issuer URL is required")
		}
		if provider.OIDCClientID == "" {
			return errors.New("OIDC client ID is required")
		}
	case "saml":
		protocol, err := s.protocol(provider.ProviderType)
		if err != nil {
			return err
		}
		return protocol.Validate(provider)
	case "ldap":
		if provider.LDAPServerURL == "" {
			return errors.New("LDAP URL is required")
		}
		if provider.LDAPBaseDN == "" {
			return errors.New("LDAP base DN is required")
		}
	default:
		return fmt.Errorf("unsupported provider type: %s", provider.ProviderType)
	}

	return nil
}

func (s *SSOService) storeSessionState(ctx context.Context, tenantID, providerID uuid.UUID, state, nonce, returnURL, clientIP, userAgent string, expiresAt time.Time) error {
	query := `
		INSERT INTO sso_session_state (
			tenant_id, provider_id, state_value, nonce, return_url,
			request_ip, request_user_agent, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`

	_, err := s.db.ExecContext(ctx, query, tenantID, providerID, state, nonce, returnURL, clientIP, userAgent, expiresAt)
	return err
}

func (s *SSOService) getSessionState(ctx context.Context, state string) (*models.SSOSessionState, error) {
	query := `
		SELECT tenant_id, provider_id, nonce, return_url, created_at, expires_at
		FROM sso_session_state
		WHERE state_value = $1 AND expires_at > CURRENT_TIMESTAMP AND used_at IS NULL`

	sessionState := &models.SSOSessionState{}
	err := s.db.QueryRowContext(ctx, query, state).Scan(
		&sessionState.TenantID, &sessionState.ProviderID, &sessionState.Nonce,
		&sessionState.ReturnURL, &sessionState.CreatedAt, &sessionState.ExpiresAt,
	)

	if err == sql.ErrNoRows {
		return nil, errors.New("invalid or expired session state")
	}
	if err != nil {
		return nil, err
	}

	return sessionState, nil
}

func (s *SSOService) markSessionStateUsed(ctx context.Context, state string) error {
	query := `UPDATE sso_session_state SET used_at = CURRENT_TIMESTAMP WHERE state_value = $1`
	_, err := s.db.ExecContext(ctx, query, state)
	return err
}

// logAuthAttempt records the outcome of a login in the tenant's SSO log. result
// is nil when the identity provider's answer was not accepted; an empty
// errorCode means the login succeeded.
func (s *SSOService) logAuthAttempt(ctx context.Context, login *models.SSOSessionState, userID uuid.UUID, result *models.SSOAuthenticationResult, errorCode, errorMsg string) {
	status := "success"
	if errorCode != "" {
		status = "failed"
	}
	if result == nil {
		result = &models.SSOAuthenticationResult{}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sso_authentication_logs (
			tenant_id, provider_id, user_id, user_email, user_identifier,
			auth_method, auth_status, error_code, error_message,
			ip_address, user_agent, mfa_used
		) VALUES ($1, $2, $3, $4, $5, 'sso', $6, $7, $8, NULLIF($9, '')::inet, $10, $11)`,
		login.TenantID, login.ProviderID, nullUUID(userID), result.Email, result.Subject,
		status, errorCode, errorMsg, login.RequestIP, login.RequestUserAgent, result.MFAVerified)
	if err != nil {
		slog.WarnContext(ctx, "sso authentication attempt audit failed", "component", "sso", "error", err)
	}
}

func generateRandomString(length int) (string, error) {
	b := make([]byte, length)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(b)[:length], nil
}

func generateSlug(name string) string {
	// Simple slug generation - replace with proper implementation
	return fmt.Sprintf("%s-%s", name, uuid.New().String()[:8])
}

func nullUUID(id uuid.UUID) interface{} {
	if id == uuid.Nil {
		return nil
	}
	return id
}

// Note: The following methods are implemented in separate files:
// - buildOIDCAuthURL, handleOIDCCallback: implemented in sso_provisioning.go (via NewSSOOIDCHandler)
// - SAML: ee/internal/saml, through SSOProtocol
// - provisionUser: implemented in sso_provisioning.go (via NewSSOProvisioningHandler)
// - jsonMarshal, pqArray: helper functions in sso_provisioning.go
