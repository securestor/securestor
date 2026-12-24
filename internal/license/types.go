package license

import (
	"time"

	"github.com/google/uuid"
)

// DeploymentScope represents the deployment environment
type DeploymentScope string

const (
	DeploymentSelfHosted DeploymentScope = "self-hosted"
	DeploymentSaaS       DeploymentScope = "saas"
	DeploymentAirGapped  DeploymentScope = "air-gapped"
	DeploymentHybrid     DeploymentScope = "hybrid"
)

// FeatureTier represents the license edition
type FeatureTier string

const (
	TierCommunity    FeatureTier = "community"
	TierProfessional FeatureTier = "professional"
	TierEnterprise   FeatureTier = "enterprise"
	TierUltimate     FeatureTier = "ultimate"
)

// LicenseStatus represents the current status of a license
type LicenseStatus string

const (
	StatusInactive  LicenseStatus = "inactive"
	StatusActive    LicenseStatus = "active"
	StatusExpired   LicenseStatus = "expired"
	StatusSuspended LicenseStatus = "suspended"
	StatusRevoked   LicenseStatus = "revoked"
)

// LicenseType represents the license category
type LicenseType string

const (
	LicenseTrial       LicenseType = "trial"
	LicenseCommercial  LicenseType = "commercial"
	LicenseNFR         LicenseType = "nfr" // Not For Resale
	LicenseEducational LicenseType = "educational"
	LicenseOpenSource  LicenseType = "open-source"
)

// License represents a complete license entity
type License struct {
	LicenseID            uuid.UUID              `json:"license_id" db:"license_id"`
	LicenseKey           string                 `json:"license_key" db:"license_key"`
	CustomerName         string                 `json:"customer_name" db:"customer_name"`
	CustomerEmail        string                 `json:"customer_email,omitempty" db:"customer_email"`
	CustomerOrganization string                 `json:"customer_organization,omitempty" db:"customer_organization"`
	DeploymentScope      DeploymentScope        `json:"deployment_scope" db:"deployment_scope"`
	FeatureTier          FeatureTier            `json:"feature_tier" db:"feature_tier"`
	EnabledFeatures      []string               `json:"enabled_features" db:"enabled_features"`
	DisabledFeatures     []string               `json:"disabled_features,omitempty" db:"disabled_features"`
	MaxTenants           *int                   `json:"max_tenants,omitempty" db:"max_tenants"`
	MaxNodes             int                    `json:"max_nodes" db:"max_nodes"`
	MaxStorageGB         *int64                 `json:"max_storage_gb,omitempty" db:"max_storage_gb"`
	MaxArtifacts         *int64                 `json:"max_artifacts,omitempty" db:"max_artifacts"`
	MaxUsers             *int                   `json:"max_users,omitempty" db:"max_users"`
	MaxRepositories      *int                   `json:"max_repositories,omitempty" db:"max_repositories"`
	IssuedAt             time.Time              `json:"issued_at" db:"issued_at"`
	ActivatedAt          *time.Time             `json:"activated_at,omitempty" db:"activated_at"`
	ExpiresAt            time.Time              `json:"expires_at" db:"expires_at"`
	GracePeriodDays      int                    `json:"grace_period_days" db:"grace_period_days"`
	Status               LicenseStatus          `json:"status" db:"status"`
	LicenseSignature     string                 `json:"-" db:"license_signature"`
	SignatureAlgorithm   string                 `json:"signature_algorithm" db:"signature_algorithm"`
	PublicKeyFingerprint string                 `json:"public_key_fingerprint,omitempty" db:"public_key_fingerprint"`
	Verified             bool                   `json:"verified" db:"verified"`
	VerifiedAt           *time.Time             `json:"verified_at,omitempty" db:"verified_at"`
	Issuer               string                 `json:"issuer" db:"issuer"`
	LicenseType          LicenseType            `json:"license_type" db:"license_type"`
	KeyID                string                 `json:"key_id,omitempty" db:"-"`
	InstallationID       string                 `json:"installation_id,omitempty" db:"-"`
	NotBefore            *time.Time             `json:"not_before,omitempty" db:"-"`
	Metadata             map[string]interface{} `json:"metadata,omitempty" db:"metadata"`
	Notes                string                 `json:"notes,omitempty" db:"notes"`
	CreatedAt            time.Time              `json:"created_at" db:"created_at"`
	UpdatedAt            time.Time              `json:"updated_at" db:"updated_at"`
	CreatedBy            *uuid.UUID             `json:"created_by,omitempty" db:"created_by"`
	ActivatedBy          *uuid.UUID             `json:"activated_by,omitempty" db:"activated_by"`
}

// LicenseFeature represents a feature in the catalog
type LicenseFeature struct {
	FeatureID               uuid.UUID              `json:"feature_id" db:"feature_id"`
	FeatureCode             string                 `json:"feature_code" db:"feature_code"`
	FeatureName             string                 `json:"feature_name" db:"feature_name"`
	FeatureCategory         string                 `json:"feature_category" db:"feature_category"`
	Description             string                 `json:"description,omitempty" db:"description"`
	DocumentationURL        string                 `json:"documentation_url,omitempty" db:"documentation_url"`
	AvailableInCommunity    bool                   `json:"available_in_community" db:"available_in_community"`
	AvailableInProfessional bool                   `json:"available_in_professional" db:"available_in_professional"`
	AvailableInEnterprise   bool                   `json:"available_in_enterprise" db:"available_in_enterprise"`
	AvailableInUltimate     bool                   `json:"available_in_ultimate" db:"available_in_ultimate"`
	Enabled                 bool                   `json:"enabled" db:"enabled"`
	Deprecated              bool                   `json:"deprecated" db:"deprecated"`
	DeprecatedAt            *time.Time             `json:"deprecated_at,omitempty" db:"deprecated_at"`
	ReplacementFeature      string                 `json:"replacement_feature,omitempty" db:"replacement_feature"`
	Metadata                map[string]interface{} `json:"metadata,omitempty" db:"metadata"`
	CreatedAt               time.Time              `json:"created_at" db:"created_at"`
	UpdatedAt               time.Time              `json:"updated_at" db:"updated_at"`
}

// UsageMetrics is the last count of what the installation uses, and the
// highest count since the license was activated.
type UsageMetrics struct {
	LicenseID           uuid.UUID `json:"license_id"`
	CurrentTenants      int       `json:"current_tenants"`
	CurrentNodes        int       `json:"current_nodes"`
	CurrentStorageGB    int64     `json:"current_storage_gb"`
	CurrentStorageBytes int64     `json:"current_storage_bytes"`
	CurrentArtifacts    int64     `json:"current_artifacts"`
	CurrentUsers        int       `json:"current_users"`
	CurrentRepositories int       `json:"current_repositories"`
	PeakTenants         int       `json:"peak_tenants"`
	PeakNodes           int       `json:"peak_nodes"`
	PeakStorageGB       int64     `json:"peak_storage_gb"`
	PeakStorageBytes    int64     `json:"peak_storage_bytes"`
	PeakArtifacts       int64     `json:"peak_artifacts"`
	PeakUsers           int       `json:"peak_users"`
	PeakRepositories    int       `json:"peak_repositories"`
	LastCalculatedAt    time.Time `json:"last_calculated_at"`
}

// LicenseAuditEvent represents an audit log entry
type LicenseAuditEvent struct {
	AuditID       uuid.UUID              `json:"audit_id" db:"audit_id"`
	LicenseID     *uuid.UUID             `json:"license_id,omitempty" db:"license_id"`
	EventType     string                 `json:"event_type" db:"event_type"`
	EventCategory string                 `json:"event_category" db:"event_category"`
	EventMessage  string                 `json:"event_message" db:"event_message"`
	Username      string                 `json:"username,omitempty" db:"-"`
	FeatureCode   string                 `json:"feature_code,omitempty" db:"feature_code"`
	UserID        *uuid.UUID             `json:"user_id,omitempty" db:"user_id"`
	TenantID      *uuid.UUID             `json:"tenant_id,omitempty" db:"tenant_id"`
	OldValue      map[string]interface{} `json:"old_value,omitempty" db:"old_value"`
	NewValue      map[string]interface{} `json:"new_value,omitempty" db:"new_value"`
	Metadata      map[string]interface{} `json:"metadata,omitempty" db:"metadata"`
	IPAddress     string                 `json:"ip_address,omitempty" db:"ip_address"`
	UserAgent     string                 `json:"user_agent,omitempty" db:"user_agent"`
	CreatedAt     time.Time              `json:"created_at" db:"created_at"`
}

// LicenseNotification represents a warning or alert
type LicenseNotification struct {
	NotificationID   uuid.UUID              `json:"notification_id" db:"notification_id"`
	LicenseID        uuid.UUID              `json:"license_id" db:"license_id"`
	NotificationType string                 `json:"notification_type" db:"notification_type"`
	Severity         string                 `json:"severity" db:"severity"`
	Title            string                 `json:"title" db:"title"`
	Message          string                 `json:"message" db:"message"`
	Status           string                 `json:"status" db:"status"`
	SentAt           *time.Time             `json:"sent_at,omitempty" db:"sent_at"`
	DismissedAt      *time.Time             `json:"dismissed_at,omitempty" db:"dismissed_at"`
	DismissedBy      *uuid.UUID             `json:"dismissed_by,omitempty" db:"dismissed_by"`
	EmailSent        bool                   `json:"email_sent" db:"email_sent"`
	UIDisplayed      bool                   `json:"ui_displayed" db:"ui_displayed"`
	WebhookSent      bool                   `json:"webhook_sent" db:"webhook_sent"`
	Metadata         map[string]interface{} `json:"metadata,omitempty" db:"metadata"`
	CreatedAt        time.Time              `json:"created_at" db:"created_at"`
}

// LicenseCapabilities represents what the current license allows
type LicenseCapabilities struct {
	DeploymentScope DeploymentScope `json:"deployment_scope"`
	FeatureTier     FeatureTier     `json:"feature_tier"`
	IsActive        bool            `json:"is_active"`
	IsExpired       bool            `json:"is_expired"`
	// Unverified: this server does not accept the license's signature, or the
	// license was revoked. It is treated like an expired one (IsExpired is
	// set too), but renewing it is not the remedy.
	Unverified        bool            `json:"unverified,omitempty"`
	IsInGracePeriod   bool            `json:"is_in_grace_period"`
	DaysUntilExpiry   int             `json:"days_until_expiry"`
	EnabledFeatures   []string        `json:"enabled_features"`
	AvailableFeatures map[string]bool `json:"available_features"`
	Limits            LicenseLimits   `json:"limits"`
	Usage             UsageSummary    `json:"usage"`
	Warnings          []string        `json:"warnings,omitempty"`
}

// LicenseLimits represents the maximum allowed resources
type LicenseLimits struct {
	MaxTenants      *int   `json:"max_tenants"`
	MaxNodes        int    `json:"max_nodes"`
	MaxStorageGB    *int64 `json:"max_storage_gb"`
	MaxArtifacts    *int64 `json:"max_artifacts"`
	MaxUsers        *int   `json:"max_users"`
	MaxRepositories *int   `json:"max_repositories"`
}

// UsageSummary represents current usage summary
type UsageSummary struct {
	Tenants      int   `json:"tenants"`
	Nodes        int   `json:"nodes"`
	StorageGB    int64 `json:"storage_gb"`
	Artifacts    int64 `json:"artifacts"`
	Users        int   `json:"users"`
	Repositories int   `json:"repositories"`
}

// LicensePayload represents the data to be signed in a license
type LicensePayload struct {
	LicenseID        string          `json:"license_id"`
	CustomerName     string          `json:"customer_name"`
	CustomerEmail    string          `json:"customer_email"`
	DeploymentScope  DeploymentScope `json:"deployment_scope"`
	FeatureTier      FeatureTier     `json:"feature_tier"`
	EnabledFeatures  []string        `json:"enabled_features"`
	DisabledFeatures []string        `json:"disabled_features,omitempty"`
	MaxTenants       *int            `json:"max_tenants"`
	MaxNodes         int             `json:"max_nodes"`
	MaxStorageGB     *int64          `json:"max_storage_gb"`
	MaxArtifacts     *int64          `json:"max_artifacts"`
	MaxUsers         *int            `json:"max_users"`
	MaxRepositories  *int            `json:"max_repositories"`
	IssuedAt         string          `json:"issued_at"`
	ExpiresAt        string          `json:"expires_at"`
	NotBefore        string          `json:"not_before,omitempty"`
	GracePeriodDays  *int            `json:"grace_period_days,omitempty"`
	InstallationID   string          `json:"installation_id,omitempty"`
	Issuer           string          `json:"issuer"`
	LicenseType      LicenseType     `json:"license_type"`
}

// FeatureGateResult represents the result of a feature gate check
type FeatureGateResult struct {
	// NotInstalled: the license includes the feature, but this build does not.
	NotInstalled bool   `json:"not_installed,omitempty"`
	Allowed      bool   `json:"allowed"`
	FeatureCode  string `json:"feature_code"`
	Reason       string `json:"reason,omitempty"`
	LicenseTier  string `json:"license_tier,omitempty"`
	RequiredTier string `json:"required_tier,omitempty"`
}
