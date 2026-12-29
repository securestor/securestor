package models

import (
	"time"

	"github.com/google/uuid"
)

// ============================================================
// SSO Provider Configuration Models
// ============================================================

// SSOProviderConfig represents a tenant's SSO provider configuration
type SSOProviderConfig struct {
	ProviderID   uuid.UUID `json:"provider_id"`
	TenantID     uuid.UUID `json:"tenant_id"`
	ProviderName string    `json:"provider_name"`
	ProviderType string    `json:"provider_type"` // oidc, saml, ldap, ad
	ProviderSlug string    `json:"provider_slug"`
	Protocol     string    `json:"protocol"` // oidc, saml, ldap
	IsEnabled    bool      `json:"is_enabled"`
	IsDefault    bool      `json:"is_default"`

	// OIDC Configuration
	OIDCIssuerURL             string   `json:"oidc_issuer_url,omitempty"`
	OIDCClientID              string   `json:"oidc_client_id,omitempty"`
	OIDCClientSecret          string   `json:"oidc_client_secret,omitempty"`
	OIDCScopes                []string `json:"oidc_scopes,omitempty"`
	OIDCAuthorizationEndpoint string   `json:"oidc_authorization_endpoint,omitempty"`
	OIDCTokenEndpoint         string   `json:"oidc_token_endpoint,omitempty"`
	OIDCUserInfoEndpoint      string   `json:"oidc_userinfo_endpoint,omitempty"`
	OIDCJWKsURI               string   `json:"oidc_jwks_uri,omitempty"`
	OIDCEndSessionEndpoint    string   `json:"oidc_end_session_endpoint,omitempty"`

	// SAML Configuration
	SAMLEntityID             string            `json:"saml_entity_id,omitempty"`
	SAMLSSOServiceURL        string            `json:"saml_sso_service_url,omitempty"`
	SAMLSLOURL               string            `json:"saml_slo_url,omitempty"`
	SAMLX509Certificate      string            `json:"saml_x509_certificate,omitempty"`
	SAMLPrivateKey           string            `json:"saml_private_key,omitempty"`
	SAMLNameIDFormat         string            `json:"saml_name_id_format,omitempty"`
	SAMLAttributeMapping     map[string]string `json:"saml_attribute_mapping,omitempty"`
	SAMLWantAssertionsSigned bool              `json:"saml_want_assertions_signed,omitempty"`
	SAMLWantResponseSigned   bool              `json:"saml_want_response_signed,omitempty"`

	// LDAP Configuration
	LDAPServerURL        string            `json:"ldap_server_url,omitempty"`
	LDAPBindDN           string            `json:"ldap_bind_dn,omitempty"`
	LDAPBindPassword     string            `json:"ldap_bind_password,omitempty"`
	LDAPBaseDN           string            `json:"ldap_base_dn,omitempty"`
	LDAPUserSearchBase   string            `json:"ldap_user_search_base,omitempty"`
	LDAPUserFilter       string            `json:"ldap_user_filter,omitempty"`
	LDAPGroupSearchBase  string            `json:"ldap_group_search_base,omitempty"`
	LDAPGroupFilter      string            `json:"ldap_group_filter,omitempty"`
	LDAPAttributeMapping map[string]string `json:"ldap_attribute_mapping,omitempty"`
	LDAPUseSSL           bool              `json:"ldap_use_ssl,omitempty"`
	LDAPUseStartTLS      bool              `json:"ldap_use_start_tls,omitempty"`

	// User Provisioning
	AutoProvisionUsers       bool              `json:"auto_provision_users"`
	AutoUpdateUserAttributes bool              `json:"auto_update_user_attributes"`
	UserAttributeMapping     map[string]string `json:"user_attribute_mapping,omitempty"`
	RoleMapping              map[string]string `json:"role_mapping,omitempty"`
	DefaultRole              string            `json:"default_role"`

	// Security Settings
	Enabled               bool     `json:"enabled"`
	EnforcedSSO           bool     `json:"enforce_sso"`
	AllowedDomains        []string `json:"allowed_domains,omitempty"`
	RequireMFA            bool     `json:"require_mfa"`
	SessionTimeoutMinutes int      `json:"session_timeout_minutes"`

	// Operational Metadata
	Status         string     `json:"status"`
	LastTestedAt   *time.Time `json:"last_tested_at,omitempty"`
	LastTestResult string     `json:"last_test_result,omitempty"`
	LastSyncAt     *time.Time `json:"last_sync_at,omitempty"`
	SyncStatus     string     `json:"sync_status,omitempty"`
	ErrorMessage   string     `json:"error_message,omitempty"`

	// Audit Fields
	CreatedBy uuid.UUID `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedBy uuid.UUID `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SSOInitiateResponse represents the response for SSO initiation
type SSOInitiateResponse struct {
	AuthURL      string `json:"auth_url"`
	State        string `json:"state"`
	ProviderType string `json:"provider_type"`
	ProviderName string `json:"provider_name"`
}

// SSOAuthenticationResult represents the result of SSO authentication
type SSOAuthenticationResult struct {
	UserID     uuid.UUID `json:"user_id"`
	Subject    string    `json:"subject"` // IdP user identifier
	Email      string    `json:"email"`
	Name       string    `json:"name"`
	GivenName  string    `json:"given_name"`
	FamilyName string    `json:"family_name"`
	Groups     []string  `json:"groups"`
	// GroupClaims are the identity provider's group memberships alone (no
	// app roles), for syncing groups at sign-in.
	GroupClaims []string `json:"-"`
	// GroupClaimsIncomplete: the provider left groups out of the token (Entra
	// ID does above 200 groups), so memberships must not be removed.
	GroupClaimsIncomplete bool              `json:"-"`
	Attributes            map[string]string `json:"attributes"`
	ReturnURL             string            `json:"return_url"`
	AccessToken           string            `json:"access_token,omitempty"`  // SECURITY: Never expose to frontend
	IDToken               string            `json:"id_token,omitempty"`      // SECURITY: Never expose to frontend
	RefreshToken          string            `json:"refresh_token,omitempty"` // SECURITY: Never expose to frontend
	ExpiresAt             time.Time         `json:"expires_at"`
	MFAVerified           bool              `json:"mfa_verified"`
	SessionLimit          time.Duration     `json:"-"` // the provider's session timeout; 0: none
}

// SSOSessionState represents the state of an SSO session
type SSOSessionState struct {
	StateID          uuid.UUID  `json:"state_id"`
	TenantID         uuid.UUID  `json:"tenant_id"`
	ProviderID       uuid.UUID  `json:"provider_id"`
	StateValue       string     `json:"state_value"`
	Nonce            string     `json:"nonce,omitempty"`
	PKCEVerifier     string     `json:"pkce_verifier,omitempty"`
	RelayState       string     `json:"relay_state,omitempty"`
	SAMLRequestID    string     `json:"saml_request_id,omitempty"`
	ReturnURL        string     `json:"return_url"`
	RequestIP        string     `json:"request_ip"`
	RequestUserAgent string     `json:"request_user_agent"`
	CreatedAt        time.Time  `json:"created_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	UsedAt           *time.Time `json:"used_at,omitempty"`
}

// SSOUserMapping represents the mapping between IdP user and SecureStor user
type SSOUserMapping struct {
	MappingID         uuid.UUID         `json:"mapping_id"`
	TenantID          uuid.UUID         `json:"tenant_id"`
	ProviderID        uuid.UUID         `json:"provider_id"`
	UserID            uuid.UUID         `json:"user_id"`
	IdPUserID         string            `json:"idp_user_id"`
	IdPUserEmail      string            `json:"idp_user_email"`
	IdPUsername       string            `json:"idp_username"`
	FirstLoginAt      *time.Time        `json:"first_login_at,omitempty"`
	LastLoginAt       *time.Time        `json:"last_login_at,omitempty"`
	LoginCount        int               `json:"login_count"`
	IdPUserAttributes map[string]string `json:"idp_user_attributes,omitempty"`
	IdPGroups         []string          `json:"idp_groups,omitempty"`
	LastSyncedAt      *time.Time        `json:"last_synced_at,omitempty"`
	SyncStatus        string            `json:"sync_status,omitempty"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

// SSOAuthenticationLog represents an SSO authentication attempt
type SSOAuthenticationLog struct {
	LogID             uuid.UUID              `json:"log_id"`
	TenantID          uuid.UUID              `json:"tenant_id"`
	ProviderID        uuid.UUID              `json:"provider_id"`
	UserID            *uuid.UUID             `json:"user_id,omitempty"`
	UserEmail         string                 `json:"user_email"`
	UserIdentifier    string                 `json:"user_identifier"`
	AuthMethod        string                 `json:"auth_method"`
	AuthStatus        string                 `json:"auth_status"`
	AuthTimestamp     time.Time              `json:"auth_timestamp"`
	IPAddress         string                 `json:"ip_address"`
	UserAgent         string                 `json:"user_agent"`
	RequestID         string                 `json:"request_id"`
	SessionID         string                 `json:"session_id"`
	IdPResponse       map[string]interface{} `json:"idp_response,omitempty"`
	ErrorCode         string                 `json:"error_code,omitempty"`
	ErrorMessage      string                 `json:"error_message,omitempty"`
	MFAUsed           bool                   `json:"mfa_used"`
	DeviceFingerprint string                 `json:"device_fingerprint,omitempty"`
	RiskScore         float64                `json:"risk_score,omitempty"`
	CreatedAt         time.Time              `json:"created_at"`
}

// ============================================================
// SSO Test Configuration Request/Response
// ============================================================

// SSOTestRequest represents a request to test SSO configuration
type SSOTestRequest struct {
	ProviderID   uuid.UUID `json:"provider_id"`
	TestUsername string    `json:"test_username,omitempty"`
	TestPassword string    `json:"test_password,omitempty"`
}

// SSOTestResult represents the result of SSO configuration test
type SSOTestResult struct {
	Success           bool              `json:"success"`
	ProviderReachable bool              `json:"provider_reachable"`
	MetadataValid     bool              `json:"metadata_valid"`
	CertificateValid  bool              `json:"certificate_valid"`
	TestAuthSuccess   bool              `json:"test_auth_success,omitempty"`
	UserAttributes    map[string]string `json:"user_attributes,omitempty"`
	Groups            []string          `json:"groups,omitempty"`
	Errors            []string          `json:"errors,omitempty"`
	Warnings          []string          `json:"warnings,omitempty"`
	TestedAt          time.Time         `json:"tested_at"`
}

// ============================================================
// SSO Metadata and Discovery
// ============================================================

// SSOMetadataCache represents cached IdP metadata
type SSOMetadataCache struct {
	CacheID         uuid.UUID              `json:"cache_id"`
	ProviderID      uuid.UUID              `json:"provider_id"`
	MetadataType    string                 `json:"metadata_type"` // oidc_discovery, saml_metadata, ldap_schema
	MetadataContent map[string]interface{} `json:"metadata_content"`
	MetadataURL     string                 `json:"metadata_url,omitempty"`
	CachedAt        time.Time              `json:"cached_at"`
	ExpiresAt       *time.Time             `json:"expires_at,omitempty"`
	ETag            string                 `json:"etag,omitempty"`
	LastModified    *time.Time             `json:"last_modified,omitempty"`
	CreatedAt       time.Time              `json:"created_at"`
}

// ============================================================
// Common IdP Provider Templates
// ============================================================

// SSOProviderTemplate represents a pre-configured SSO provider template
type SSOProviderTemplate struct {
	TemplateName     string            `json:"template_name"`
	ProviderType     string            `json:"provider_type"`
	DisplayName      string            `json:"display_name"`
	Description      string            `json:"description"`
	IconURL          string            `json:"icon_url,omitempty"`
	DocumentationURL string            `json:"documentation_url,omitempty"`
	DefaultScopes    []string          `json:"default_scopes,omitempty"`
	RequiredFields   []string          `json:"required_fields"`
	OptionalFields   []string          `json:"optional_fields,omitempty"`
	ConfigHints      map[string]string `json:"config_hints,omitempty"`
}

// GetCommonSSOTemplates returns templates for common SSO providers
func GetCommonSSOTemplates() []SSOProviderTemplate {
	return []SSOProviderTemplate{
		// Azure AD / Entra ID
		{
			TemplateName:     "azure_ad",
			ProviderType:     "oidc",
			DisplayName:      "Microsoft Azure AD / Entra ID",
			Description:      "Enterprise SSO with Microsoft Azure Active Directory",
			IconURL:          "/static/icons/microsoft.svg",
			DocumentationURL: "https://docs.microsoft.com/en-us/azure/active-directory/develop/v2-protocols-oidc",
			DefaultScopes:    []string{"openid", "profile", "email", "User.Read"},
			RequiredFields:   []string{"oidc_issuer_url", "oidc_client_id", "oidc_client_secret"},
			ConfigHints: map[string]string{
				"oidc_issuer_url": "https://login.microsoftonline.com/{tenant-id}/v2.0",
			},
		},
		// Okta
		{
			TemplateName:     "okta",
			ProviderType:     "oidc",
			DisplayName:      "Okta",
			Description:      "Enterprise SSO with Okta Identity Platform",
			IconURL:          "/static/icons/okta.svg",
			DocumentationURL: "https://developer.okta.com/docs/guides/implement-grant-type/authcode/main/",
			DefaultScopes:    []string{"openid", "profile", "email", "groups"},
			RequiredFields:   []string{"oidc_issuer_url", "oidc_client_id", "oidc_client_secret"},
			ConfigHints: map[string]string{
				"oidc_issuer_url": "https://{your-okta-domain}/oauth2/default",
			},
		},
		// Google Workspace
		{
			TemplateName:     "google_workspace",
			ProviderType:     "oidc",
			DisplayName:      "Google Workspace",
			Description:      "SSO with Google Workspace (G Suite)",
			IconURL:          "/static/icons/google.svg",
			DocumentationURL: "https://developers.google.com/identity/protocols/oauth2/openid-connect",
			DefaultScopes:    []string{"openid", "profile", "email"},
			RequiredFields:   []string{"oidc_client_id", "oidc_client_secret"},
			ConfigHints: map[string]string{
				"oidc_issuer_url": "https://accounts.google.com",
			},
		},
		// Keycloak
		{
			TemplateName:     "keycloak",
			ProviderType:     "oidc",
			DisplayName:      "Keycloak",
			Description:      "Open-source identity and access management",
			IconURL:          "/static/icons/keycloak.svg",
			DocumentationURL: "https://www.keycloak.org/docs/latest/securing_apps/",
			DefaultScopes:    []string{"openid", "profile", "email", "roles"},
			RequiredFields:   []string{"oidc_issuer_url", "oidc_client_id", "oidc_client_secret"},
			ConfigHints: map[string]string{
				"oidc_issuer_url": "https://{keycloak-server}/realms/{realm-name}",
			},
		},
		// Ping Identity
		{
			TemplateName:     "ping_identity",
			ProviderType:     "saml",
			DisplayName:      "Ping Identity (SAML)",
			Description:      "Enterprise SSO with Ping Identity via SAML 2.0",
			IconURL:          "/static/icons/ping.svg",
			DocumentationURL: "https://docs.pingidentity.com/",
			RequiredFields:   []string{"saml_sso_service_url", "saml_entity_id", "saml_x509_certificate"},
		},
		// ADFS
		{
			TemplateName:     "adfs",
			ProviderType:     "saml",
			DisplayName:      "Active Directory Federation Services (ADFS)",
			Description:      "On-premises SSO with Microsoft ADFS",
			IconURL:          "/static/icons/microsoft.svg",
			DocumentationURL: "https://docs.microsoft.com/en-us/windows-server/identity/ad-fs/",
			RequiredFields:   []string{"saml_sso_service_url", "saml_entity_id", "saml_x509_certificate"},
			ConfigHints: map[string]string{
				"saml_entity_id": "http://your-adfs-server/adfs/services/trust",
			},
		},
		// Active Directory (LDAP)
		{
			TemplateName:     "active_directory",
			ProviderType:     "ldap",
			DisplayName:      "Active Directory (LDAP)",
			Description:      "On-premises authentication with Active Directory via LDAP",
			IconURL:          "/static/icons/microsoft.svg",
			DocumentationURL: "https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/",
			RequiredFields:   []string{"ldap_url", "ldap_bind_dn", "ldap_bind_password", "ldap_base_dn"},
			ConfigHints: map[string]string{
				"ldap_url":                "ldaps://dc.company.com:636",
				"ldap_bind_dn":            "CN=ServiceAccount,OU=Service Accounts,DC=company,DC=com",
				"ldap_base_dn":            "DC=company,DC=com",
				"ldap_user_search_filter": "(sAMAccountName={username})",
			},
		},
		// Generic LDAP
		{
			TemplateName:   "ldap",
			ProviderType:   "ldap",
			DisplayName:    "Generic LDAP Server",
			Description:    "Authentication with any LDAP-compatible directory service",
			IconURL:        "/static/icons/ldap.svg",
			RequiredFields: []string{"ldap_url", "ldap_bind_dn", "ldap_bind_password", "ldap_base_dn"},
			ConfigHints: map[string]string{
				"ldap_url":                "ldaps://ldap.company.com:636",
				"ldap_user_search_filter": "(uid={username})",
			},
		},
	}
}
