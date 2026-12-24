package license

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

// Manager handles license management and enforcement
type Manager struct {
	db               *sql.DB
	verifier         *Verifier
	meter            *UsageMeter
	offlineValidator *OfflineValidator
	currentLicense   *License
	capabilities     *LicenseCapabilities
	featureCache     map[string]*LicenseFeature
	mu               sync.RWMutex
	refreshMu        sync.Mutex // one refresh at a time; never held with mu during database work
	lastRefresh      time.Time
	refreshInterval  time.Duration
	offlineMode      bool // Switches to offline mode when DB unavailable
	licenseFilePath  string
	notInstalled     map[string]bool // paid features this build does not contain
}

// ReasonNotInstalled is the reason given for a feature that the license
// includes and this build does not contain.
const ReasonNotInstalled = "This SecureStor image does not contain the feature"

// SetNotInstalled names the paid features this build does not contain. Call it
// before the server starts.
func (m *Manager) SetNotInstalled(features ...string) {
	missing := make(map[string]bool, len(features))
	for _, f := range features {
		missing[f] = true
	}
	m.mu.Lock()
	m.notInstalled = missing
	m.mu.Unlock()
}

func (m *Manager) installed(feature string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return !m.notInstalled[feature]
}

func licenseInGracePeriod(license *License, now time.Time) bool {
	return (license.Status == StatusActive || license.Status == StatusExpired) &&
		license.GracePeriodDays > 0 &&
		!now.Before(license.ExpiresAt) &&
		now.Before(license.ExpiresAt.Add(time.Duration(license.GracePeriodDays)*24*time.Hour))
}

// NewManager creates a new license manager
func NewManager(db *sql.DB) *Manager {
	return NewManagerWithOffline(db, "/etc/securestor/license.json")
}

// NewManagerWithOffline creates a new license manager with offline support
func NewManagerWithOffline(db *sql.DB, licenseFilePath string) *Manager {
	manager := &Manager{
		db:               db,
		verifier:         NewVerifier(),
		meter:            NewUsageMeter(db),
		offlineValidator: NewOfflineValidator(licenseFilePath),
		featureCache:     make(map[string]*LicenseFeature),
		refreshInterval:  5 * time.Minute,
		licenseFilePath:  licenseFilePath,
		offlineMode:      false,
	}

	// Initialize license (with offline fallback)
	if err := manager.initialize(); err != nil {
		slog.Error("Failed to initialize license manager", "error", err)
		// Try offline fallback
		if err := manager.switchToOfflineMode(); err != nil {
			slog.Error("Failed to initialize offline mode", "error", err)
		}
	}

	// Start background refresh
	go manager.backgroundRefresh()
	go manager.watch(context.Background(), 30*time.Second)

	return manager
}

// initialize loads the active license and features
func (m *Manager) initialize() error {
	slog.Info("Initializing license manager...")
	if EnvTrustedKeysIgnored() {
		slog.Info("LICENSE_PUBLIC_KEY / LICENSE_PUBLIC_KEYS are ignored: this build trusts only its compiled-in license keys")
	}

	// Load feature catalog
	if err := m.loadFeatureCatalog(); err != nil {
		slog.Error("Failed to load feature catalog", "error", err)
	}

	ctx := database.WithSystemScope(context.Background())
	current, err := m.getActiveLicense(ctx)
	if err != nil && !errors.Is(err, errNoLicense) && !errors.Is(err, errUnverified) {
		return err
	}
	if current == nil || current.IsCommunity() {
		if os.Getenv("LICENSE_KEY") != "" {
			if next, berr := m.bootstrapLicense(ctx); berr != nil {
				slog.Warn("LICENSE_KEY was not activated", "component", "license", "reason", berr)
			} else if serr := m.putInUse(ctx, next); serr != nil {
				return fmt.Errorf("failed to store bootstrap license: %w", serr)
			} else {
				slog.Info("Activated the license in LICENSE_KEY", "component", "license", "tier", next.FeatureTier)
				m.logAuditEvent(ctx, next.LicenseID, "activated", "lifecycle",
					fmt.Sprintf("%s license activated for %s from LICENSE_KEY", planTitle(next.FeatureTier), next.CustomerName), Actor{}, nil, nil)
			}
		}
		if _, err := m.getActiveLicense(ctx); errors.Is(err, errNoLicense) {
			slog.Info("No active license found, using community tier")
			if err := m.putInUse(ctx, m.createDefaultCommunityLicense()); err != nil {
				return fmt.Errorf("failed to create default license: %w", err)
			}
		}
	}

	if err := m.refresh(); err != nil {
		return err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	slog.Info("License manager initialized",
		"tier", m.currentLicense.FeatureTier,
		"scope", m.currentLicense.DeploymentScope,
		"status", m.currentLicense.Status)
	return nil
}

// backgroundRefresh periodically refreshes license and usage data
func (m *Manager) backgroundRefresh() {
	ticker := time.NewTicker(m.refreshInterval)
	defer ticker.Stop()

	for range ticker.C {
		if err := m.refresh(); err != nil {
			slog.Error("License refresh failed", "error", err)
		}
	}
}

// refresh reloads the license and usage. The database work happens before the
// lock is taken: every request reads the license, and counting a large
// installation takes a while.
func (m *Manager) refresh() error {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()

	m.mu.RLock()
	noCatalog := len(m.featureCache) == 0
	m.mu.RUnlock()
	if noCatalog { // the database was unavailable at startup
		if err := m.loadFeatureCatalog(); err != nil {
			slog.Error("Failed to load feature catalog", "error", err)
		}
	}

	license, err := m.getActiveLicense(database.WithSystemScope(context.Background()))
	if errors.Is(err, errUnverified) {
		// Kept as the license in use: the installation is read-only until it
		// verifies again, is replaced or is removed.
		slog.Error("the license in use cannot be verified; the installation is read-only", "component", "license", "error", err)
	} else if err != nil {
		return fmt.Errorf("failed to reload license: %w", err)
	}

	if license.Status == StatusActive && !license.IsCommunity() {
		m.noteExpiry(license)
	}

	if err := m.meter.CalculateUsage(license.LicenseID); err != nil {
		slog.Error("Failed to calculate usage", "error", err)
	}
	capabilities := m.calculateCapabilities(license)
	if metrics, err := m.usageMetrics(license.LicenseID); err == nil {
		m.meter.warn(license.LicenseID, metrics.Items(license))
	}

	m.mu.Lock()
	m.currentLicense = license
	m.capabilities = capabilities
	m.lastRefresh = time.Now()
	m.offlineMode = false
	m.mu.Unlock()
	return nil
}

// noteExpiry records that a license ran out, or warns that it soon will: one
// notification per milestone, however often this runs.
func (m *Manager) noteExpiry(license *License) {
	if !time.Now().Before(license.ExpiresAt) {
		slog.Info("License has expired")
		license.Status = StatusExpired
		if err := m.updateLicenseStatus(license.LicenseID, StatusExpired); err != nil {
			slog.Error("Failed to record the license's expiry", "error", err)
		}
		m.createNotification(license.LicenseID, "license_expired", "critical",
			"License Expired", "Your license has expired. Please contact support for renewal.",
			"expired:"+license.ExpiresAt.UTC().Format("2006-01-02"))
		return
	}
	daysUntilExpiry := calendarDaysBetween(time.Now(), license.ExpiresAt)
	if milestone, ok := expiryMilestone(daysUntilExpiry); ok {
		m.createNotification(license.LicenseID, "expiry_warning", expiryWarningSeverity(milestone),
			expiryWarningTitle(daysUntilExpiry),
			fmt.Sprintf("Your license will expire on %s. Please renew soon.", license.ExpiresAt.Format("2006-01-02")),
			fmt.Sprintf("expiry:%s:%d", license.ExpiresAt.UTC().Format("2006-01-02"), milestone))
	}
}

// GetCapabilities returns the current license capabilities
func (m *Manager) GetCapabilities() *LicenseCapabilities {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.capabilities == nil {
		return &LicenseCapabilities{
			FeatureTier:       TierCommunity,
			IsActive:          false,
			EnabledFeatures:   []string{},
			AvailableFeatures: make(map[string]bool),
		}
	}

	capabilities := *m.capabilities
	if m.currentLicense != nil {
		now := time.Now()
		capabilities.DaysUntilExpiry = calendarDaysBetween(now, m.currentLicense.ExpiresAt)
		capabilities.IsExpired = m.currentLicense.Status == StatusExpired || !now.Before(m.currentLicense.ExpiresAt)
		capabilities.IsInGracePeriod = capabilities.IsExpired && licenseInGracePeriod(m.currentLicense, now)
		capabilities.IsActive = m.currentLicense.Status == StatusActive && !capabilities.IsExpired
		if m.currentLicense.Status == StatusRevoked || m.verifier.VerifyLicense(m.currentLicense) != nil {
			capabilities.IsActive = false
			capabilities.IsExpired = true
			capabilities.Unverified = true
			capabilities.IsInGracePeriod = false
			capabilities.DaysUntilExpiry = 0
			capabilities.Warnings = append(slices.Clone(capabilities.Warnings), "License verification failed")
		}
	}
	return &capabilities
}

// ErrLicenseReadOnly is returned for writes once a license has expired and
// its grace period has ended.
var ErrLicenseReadOnly = fmt.Errorf("the SecureStor license has expired; publishing is disabled until it is renewed (read-only mode)")

// ErrLicenseUnverified is returned for writes while the active license cannot
// be verified: it was signed with a key this build does not trust, was
// changed, or was revoked.
var ErrLicenseUnverified = errors.New("the SecureStor license cannot be verified; publishing is disabled until a platform administrator activates a valid license or removes this one (read-only mode)")

// WritesAllowed reports whether the installation may accept new content. It
// applies the same rule as the /api/v1 read-only guard, so that native
// registry pushes (Docker, npm, PyPI) cannot bypass it.
func (m *Manager) WritesAllowed() error {
	capabilities := m.GetCapabilities()
	if capabilities.Unverified {
		return ErrLicenseUnverified
	}
	if capabilities.IsExpired && !capabilities.IsInGracePeriod {
		return ErrLicenseReadOnly
	}
	return nil
}

// ErrLicenseLimit is returned when new content would exceed a licensed limit.
type ErrLicenseLimit struct {
	Resource string
	Used     int64
	Limit    int64
}

func (e *ErrLicenseLimit) Error() string {
	return fmt.Sprintf("the SecureStor license allows %d %s and %d are in use; contact your administrator to extend the license",
		e.Limit, strings.ReplaceAll(e.Resource, "_", " "), e.Used)
}

// ContentWritesAllowed reports whether new artifacts may be stored: the
// license must not be read-only, and the licensed artifact and storage limits
// (when the license sets them) must not already be reached. Usage comes from
// the meter, refreshed every few minutes, so a limit can be overshot by what
// is uploaded in that window.
func (m *Manager) ContentWritesAllowed() error {
	if err := m.WritesAllowed(); err != nil {
		return err
	}
	capabilities := m.GetCapabilities()
	if limit := capabilities.Limits.MaxArtifacts; limit != nil && capabilities.Usage.Artifacts >= *limit {
		return &ErrLicenseLimit{Resource: "artifacts", Used: capabilities.Usage.Artifacts, Limit: *limit}
	}
	if limit := capabilities.Limits.MaxStorageGB; limit != nil && capabilities.Usage.StorageGB >= *limit {
		return &ErrLicenseLimit{Resource: "storage_gb", Used: capabilities.Usage.StorageGB, Limit: *limit}
	}
	return nil
}

// CheckFeature performs a detailed feature check with reason
func (m *Manager) CheckFeature(featureCode string) *FeatureGateResult {
	result := m.checkLicense(featureCode)
	if result.Allowed && !m.installed(featureCode) {
		return &FeatureGateResult{FeatureCode: featureCode, Reason: ReasonNotInstalled, LicenseTier: result.LicenseTier, NotInstalled: true}
	}
	return result
}

// checkLicense says whether the license includes a feature.
func (m *Manager) checkLicense(featureCode string) *FeatureGateResult {
	m.mu.RLock()
	license := m.currentLicense
	m.mu.RUnlock()

	if license == nil {
		return &FeatureGateResult{
			Allowed:     false,
			FeatureCode: featureCode,
			Reason:      "No active license",
		}
	}

	now := time.Now()
	if err := m.verifier.VerifyLicense(license); err != nil {
		return &FeatureGateResult{
			Allowed:     false,
			FeatureCode: featureCode,
			Reason:      "License verification failed",
			LicenseTier: string(license.FeatureTier),
		}
	}
	isExpired := !now.Before(license.ExpiresAt)
	inGracePeriod := isExpired && licenseInGracePeriod(license, now)
	if (license.Status != StatusActive && !(license.Status == StatusExpired && inGracePeriod)) ||
		(isExpired && !inGracePeriod) {
		return &FeatureGateResult{
			Allowed:     false,
			FeatureCode: featureCode,
			Reason:      fmt.Sprintf("License is %s", license.Status),
			LicenseTier: string(license.FeatureTier),
		}
	}

	// Check if feature is explicitly enabled
	for _, disabled := range license.DisabledFeatures {
		if disabled == featureCode {
			return &FeatureGateResult{
				Allowed:     false,
				FeatureCode: featureCode,
				Reason:      "Feature explicitly disabled by license",
				LicenseTier: string(license.FeatureTier),
			}
		}
	}

	// Check if feature is explicitly enabled
	for _, enabled := range license.EnabledFeatures {
		if enabled == featureCode {
			return &FeatureGateResult{
				Allowed:     true,
				FeatureCode: featureCode,
				LicenseTier: string(license.FeatureTier),
			}
		}
	}

	// Paid features: the compiled-in tier table is authoritative
	if minimum, paid := MinimumTier(featureCode); paid {
		if !TierIncludes(license.FeatureTier, minimum) {
			return &FeatureGateResult{
				Allowed:      false,
				FeatureCode:  featureCode,
				Reason:       "Feature not available in current tier",
				LicenseTier:  string(license.FeatureTier),
				RequiredTier: string(minimum),
			}
		}
		return &FeatureGateResult{Allowed: true, FeatureCode: featureCode, LicenseTier: string(license.FeatureTier)}
	}

	// Check feature by tier
	m.mu.RLock()
	feature, exists := m.featureCache[featureCode]
	m.mu.RUnlock()
	if !exists {
		return &FeatureGateResult{
			Allowed:     false,
			FeatureCode: featureCode,
			Reason:      "Feature not found in catalog",
		}
	}

	allowed := m.isFeatureAvailableInTier(feature, license.FeatureTier)
	if !allowed {
		return &FeatureGateResult{
			Allowed:      false,
			FeatureCode:  featureCode,
			Reason:       "Feature not available in current tier",
			LicenseTier:  string(license.FeatureTier),
			RequiredTier: m.getRequiredTier(feature),
		}
	}

	return &FeatureGateResult{
		Allowed:     true,
		FeatureCode: featureCode,
		LicenseTier: string(license.FeatureTier),
	}
}

// GetCurrentLicense returns the active license
func (m *Manager) GetCurrentLicense() *License {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.currentLicense == nil {
		return nil
	}
	license := *m.currentLicense
	license.EnabledFeatures = slices.Clone(m.currentLicense.EnabledFeatures)
	license.DisabledFeatures = slices.Clone(m.currentLicense.DisabledFeatures)
	if err := m.verifier.VerifyLicense(&license); err != nil {
		license.Status = StatusRevoked
	} else if !time.Now().Before(license.ExpiresAt) {
		license.Status = StatusExpired
	}
	return &license
}

// CanVerify reports whether this build trusts any signing key. Without one it
// refuses every paid license.
func (m *Manager) CanVerify() bool {
	return len(m.verifier.publicKeys) > 0 || m.verifier.legacyPublicKey != nil
}

// Usage returns the last count and how it compares with the license's limits.
func (m *Manager) Usage() (*UsageMetrics, []UsageItem, error) {
	license := m.GetCurrentLicense()
	if license == nil {
		return nil, nil, errNoLicense
	}
	metrics, err := m.usageMetrics(license.LicenseID)
	if err != nil {
		return nil, nil, err
	}
	return metrics, metrics.Items(license), nil
}

// UsageHistory returns daily usage, oldest first.
func (m *Manager) UsageHistory(ctx context.Context, days int) ([]UsageDay, error) {
	return m.meter.History(ctx, days)
}

// Internal helper methods

// getActiveLicense loads the license in use from its signed key. With
// errUnverified it still returns the license, which then grants nothing.
func (m *Manager) getActiveLicense(ctx context.Context) (*License, error) {
	query := `
		SELECT 
			license_id, license_key, customer_name, customer_email, customer_organization,
			deployment_scope, feature_tier, enabled_features, disabled_features,
			max_tenants, max_nodes, max_storage_gb, max_artifacts, max_users, max_repositories,
			issued_at, activated_at, expires_at, grace_period_days, status,
			license_signature, signature_algorithm, public_key_fingerprint,
			verified, verified_at, issuer, license_type, metadata, notes,
			created_at, updated_at, created_by, activated_by
		FROM licenses
		WHERE status IN ('active', 'expired')
		ORDER BY activated_at DESC NULLS LAST, created_at DESC
		LIMIT 1
	`

	var license License
	var enabledFeaturesJSON, disabledFeaturesJSON, metadataJSON []byte

	err := m.db.QueryRowContext(ctx, query).Scan(
		&license.LicenseID, &license.LicenseKey, &license.CustomerName,
		&license.CustomerEmail, &license.CustomerOrganization,
		&license.DeploymentScope, &license.FeatureTier, &enabledFeaturesJSON, &disabledFeaturesJSON,
		&license.MaxTenants, &license.MaxNodes, &license.MaxStorageGB, &license.MaxArtifacts,
		&license.MaxUsers, &license.MaxRepositories,
		&license.IssuedAt, &license.ActivatedAt, &license.ExpiresAt, &license.GracePeriodDays,
		&license.Status, &license.LicenseSignature, &license.SignatureAlgorithm,
		&license.PublicKeyFingerprint, &license.Verified, &license.VerifiedAt,
		&license.Issuer, &license.LicenseType, &metadataJSON, &license.Notes,
		&license.CreatedAt, &license.UpdatedAt, &license.CreatedBy, &license.ActivatedBy,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, errNoLicense
		}
		return nil, fmt.Errorf("failed to query license: %w", err)
	}

	// Parse JSON fields
	if len(metadataJSON) > 0 {
		if err := json.Unmarshal(metadataJSON, &license.Metadata); err != nil {
			return nil, fmt.Errorf("failed to parse license metadata: %w", err)
		}
	}

	if license.IsCommunity() {
		// The community license is unsigned, so nothing in its row is
		// trusted: whatever the database says, it is the free tier with no
		// extra features and no limits.
		license.FeatureTier = TierCommunity
		license.DeploymentScope = DeploymentSelfHosted
		license.LicenseType = LicenseOpenSource
		license.EnabledFeatures = nil
		license.DisabledFeatures = nil
		license.MaxTenants, license.MaxStorageGB, license.MaxArtifacts = nil, nil, nil
		license.MaxUsers, license.MaxRepositories = nil, nil
		license.MaxNodes = 1
		license.GracePeriodDays = 0
		license.Status = StatusActive
		if license.ExpiresAt.Before(time.Now().AddDate(1, 0, 0)) {
			license.ExpiresAt = time.Now().AddDate(100, 0, 0)
		}
		return &license, nil
	}
	signed, err := m.verifier.ParseLicenseKey(license.LicenseKey)
	if err != nil {
		// Nothing in the row is trusted without its signature
		return &License{LicenseID: license.LicenseID, LicenseKey: license.LicenseKey, FeatureTier: TierCommunity,
			Status: StatusRevoked, IssuedAt: license.IssuedAt, ExpiresAt: license.ExpiresAt, ActivatedAt: license.ActivatedAt}, fmt.Errorf("%w: %v", errUnverified, err)
	}
	var unverified error
	if signed.LicenseID != uuid.Nil && signed.LicenseID != license.LicenseID {
		unverified = fmt.Errorf("%w: its ID does not match the signed license", errUnverified)
	} else if err := m.verifier.VerifyLicense(signed); err != nil {
		unverified = fmt.Errorf("%w: %v", errUnverified, err)
	}
	signed.LicenseID = license.LicenseID
	signed.Status = license.Status
	if unverified != nil {
		signed.Status = StatusRevoked
	}
	signed.ActivatedAt = license.ActivatedAt
	signed.Verified = unverified == nil
	signed.VerifiedAt = license.VerifiedAt
	signed.CreatedAt = license.CreatedAt
	signed.UpdatedAt = license.UpdatedAt
	signed.CreatedBy = license.CreatedBy
	signed.ActivatedBy = license.ActivatedBy
	signed.CustomerOrganization = license.CustomerOrganization
	signed.Metadata = license.Metadata
	signed.Notes = license.Notes
	return signed, unverified
}

func (m *Manager) loadFeatureCatalog() error {
	query := `SELECT feature_id, feature_code, feature_name, feature_category, description,
		available_in_community, available_in_professional, available_in_enterprise, available_in_ultimate,
		enabled, deprecated FROM license_features WHERE enabled = true`

	rows, err := m.db.Query(query)
	if err != nil {
		return err
	}
	defer rows.Close()

	m.mu.Lock()
	defer m.mu.Unlock()

	for rows.Next() {
		var feature LicenseFeature
		err := rows.Scan(
			&feature.FeatureID, &feature.FeatureCode, &feature.FeatureName,
			&feature.FeatureCategory, &feature.Description,
			&feature.AvailableInCommunity, &feature.AvailableInProfessional,
			&feature.AvailableInEnterprise, &feature.AvailableInUltimate,
			&feature.Enabled, &feature.Deprecated,
		)
		if err != nil {
			slog.Error("Failed to scan feature", "error", err)
			continue
		}
		m.featureCache[feature.FeatureCode] = &feature
	}

	slog.Info("Loaded features from catalog", "count", len(m.featureCache))
	return nil
}

func (m *Manager) calculateCapabilities(license *License) *LicenseCapabilities {
	now := time.Now()
	daysUntilExpiry := calendarDaysBetween(now, license.ExpiresAt)
	isExpired := !now.Before(license.ExpiresAt)
	isInGracePeriod := isExpired && license.GracePeriodDays > 0 && daysUntilExpiry > -license.GracePeriodDays

	capabilities := &LicenseCapabilities{
		DeploymentScope:   license.DeploymentScope,
		FeatureTier:       license.FeatureTier,
		IsActive:          license.Status == StatusActive && !isExpired,
		IsExpired:         isExpired,
		IsInGracePeriod:   isInGracePeriod,
		DaysUntilExpiry:   daysUntilExpiry,
		EnabledFeatures:   license.EnabledFeatures,
		AvailableFeatures: make(map[string]bool),
		Limits: LicenseLimits{
			MaxTenants:      license.MaxTenants,
			MaxNodes:        license.MaxNodes,
			MaxStorageGB:    license.MaxStorageGB,
			MaxArtifacts:    license.MaxArtifacts,
			MaxUsers:        license.MaxUsers,
			MaxRepositories: license.MaxRepositories,
		},
		Warnings: []string{},
	}

	// Calculate available features
	for code, feature := range m.featureCache {
		// Check if explicitly enabled
		explicitlyEnabled := false
		for _, enabled := range license.EnabledFeatures {
			if enabled == code {
				explicitlyEnabled = true
				break
			}
		}
		explicitlyDisabled := slices.Contains(license.DisabledFeatures, code)

		// Check if available by tier
		availableByTier := m.isFeatureAvailableInTier(feature, license.FeatureTier)

		capabilities.AvailableFeatures[code] = !explicitlyDisabled && (explicitlyEnabled || availableByTier)
	}
	// Paid features missing from the catalog still get an answer
	for code, minimum := range featureMinimumTier {
		if _, listed := capabilities.AvailableFeatures[code]; listed {
			continue
		}
		capabilities.AvailableFeatures[code] = !slices.Contains(license.DisabledFeatures, code) &&
			(slices.Contains(license.EnabledFeatures, code) || TierIncludes(license.FeatureTier, minimum))
	}

	// Get usage metrics
	if metrics, err := m.usageMetrics(license.LicenseID); err == nil {
		capabilities.Usage = metrics.summary()
		for _, it := range metrics.Items(license) {
			if it.State == UsageReached || it.State == UsageExceeded {
				capabilities.Warnings = append(capabilities.Warnings,
					fmt.Sprintf("License limit reached: %d of %d %s", it.Current, *it.Limit, resourceLabel(it.Resource)))
			}
		}
	}

	// Add expiry warnings
	if isExpired {
		capabilities.Warnings = append(capabilities.Warnings, "License has expired")
	} else if daysUntilExpiry <= 30 {
		capabilities.Warnings = append(capabilities.Warnings,
			fmt.Sprintf("License expires in %d days", daysUntilExpiry))
	}

	return capabilities
}

// usageMetrics returns the metered usage, or an error when there is no meter.
func (m *Manager) usageMetrics(licenseID uuid.UUID) (*UsageMetrics, error) {
	if m.meter == nil {
		return nil, fmt.Errorf("usage meter not configured")
	}
	return m.meter.GetMetrics(licenseID)
}

func calendarDaysBetween(from, to time.Time) int {
	from = from.UTC()
	to = to.UTC()
	fromDate := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, time.UTC)
	toDate := time.Date(to.Year(), to.Month(), to.Day(), 0, 0, 0, 0, time.UTC)
	return int(toDate.Sub(fromDate) / (24 * time.Hour))
}

func (m *Manager) isFeatureAvailableInTier(feature *LicenseFeature, tier FeatureTier) bool {
	if minimum, paid := MinimumTier(feature.FeatureCode); paid {
		return TierIncludes(tier, minimum)
	}
	switch tier {
	case TierCommunity:
		return feature.AvailableInCommunity
	case TierProfessional:
		return feature.AvailableInProfessional
	case TierEnterprise:
		return feature.AvailableInEnterprise
	case TierUltimate:
		return feature.AvailableInUltimate
	default:
		return false
	}
}

func (m *Manager) getRequiredTier(feature *LicenseFeature) string {
	if minimum, paid := MinimumTier(feature.FeatureCode); paid {
		return string(minimum)
	}
	if feature.AvailableInCommunity {
		return "community"
	}
	if feature.AvailableInProfessional {
		return "professional"
	}
	if feature.AvailableInEnterprise {
		return "enterprise"
	}
	if feature.AvailableInUltimate {
		return "ultimate"
	}
	return "unknown"
}

func (m *Manager) updateLicenseStatus(licenseID uuid.UUID, status LicenseStatus) error {
	_, err := m.db.Exec(
		"UPDATE licenses SET status = $1, updated_at = CURRENT_TIMESTAMP WHERE license_id = $2 AND status = 'active'",
		status, licenseID,
	)
	return err
}

func (m *Manager) createDefaultCommunityLicense() *License {
	now := time.Now()
	expiresAt := now.AddDate(100, 0, 0) // 100 years for community

	return &License{
		LicenseID:        uuid.New(),
		LicenseKey:       CommunityKey,
		CustomerName:     "Community User",
		DeploymentScope:  DeploymentSelfHosted,
		FeatureTier:      TierCommunity,
		EnabledFeatures:  []string{},
		MaxNodes:         1,
		IssuedAt:         now,
		ExpiresAt:        expiresAt,
		GracePeriodDays:  0,
		Status:           StatusActive,
		Verified:         true,
		Issuer:           "SecureStor",
		LicenseType:      LicenseOpenSource,
		LicenseSignature: "community",
	}
}

func (m *Manager) logAuditEvent(ctx context.Context, licenseID uuid.UUID, eventType, category, message string, by Actor, oldValue, newValue map[string]interface{}) {
	asJSON := func(v map[string]interface{}) interface{} {
		if v == nil {
			return nil
		}
		b, _ := json.Marshal(v)
		return string(b)
	}
	agent := []rune(by.UserAgent)
	if len(agent) > 500 {
		agent = agent[:500]
	}
	_, err := m.db.ExecContext(database.WithSystemScope(ctx), `
		INSERT INTO license_audit_log (license_id, event_type, event_category, event_message, user_id, tenant_id, old_value, new_value, ip_address, user_agent)
		VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb, NULLIF($9, ''), NULLIF($10, ''))
	`, licenseID, eventType, category, message, by.UserID, by.TenantID, asJSON(oldValue), asJSON(newValue), by.IP, string(agent))
	if err != nil {
		slog.Error("Failed to log audit event", "error", err)
	}
}

// createNotification records a license notification once per dedupeKey.
func (m *Manager) createNotification(licenseID uuid.UUID, notifType, severity, title, message, dedupeKey string) {
	if err := insertNotification(m.db, licenseID, notifType, severity, title, message, dedupeKey); err != nil {
		slog.Error("Failed to create notification", "error", err)
	}
}

// insertNotification inserts a notification unless one with the same
// (license, dedupe key) already exists, so repeated refreshes and multiple
// replicas produce one row per event.
func insertNotification(db *sql.DB, licenseID uuid.UUID, notifType, severity, title, message, dedupeKey string) error {
	_, err := db.Exec(`
		INSERT INTO license_notifications (license_id, notification_type, severity, title, message, dedupe_key)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (license_id, dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING
	`, licenseID, notifType, severity, title, message, dedupeKey)
	return err
}

// expiryWarningMilestones are the days-before-expiry at which a new warning is raised.
var expiryWarningMilestones = []int{0, 1, 3, 7, 14, 30}

// expiryMilestone returns the warning milestone that daysUntilExpiry falls in:
// the smallest milestone that is at least daysUntilExpiry.
func expiryMilestone(daysUntilExpiry int) (int, bool) {
	if daysUntilExpiry < 0 {
		return 0, false
	}
	for _, milestone := range expiryWarningMilestones {
		if daysUntilExpiry <= milestone {
			return milestone, true
		}
	}
	return 0, false
}

func expiryWarningSeverity(milestone int) string {
	switch {
	case milestone <= 3:
		return "critical"
	case milestone <= 7:
		return "error"
	default:
		return "warning"
	}
}

func expiryWarningTitle(daysUntilExpiry int) string {
	switch daysUntilExpiry {
	case 0:
		return "License Expires Today"
	case 1:
		return "License Expires Tomorrow"
	default:
		return fmt.Sprintf("License Expiring in %d Days", daysUntilExpiry)
	}
}

// ========== OFFLINE MODE SUPPORT ==========

// switchToOfflineMode enables offline license validation when database is unavailable
func (m *Manager) switchToOfflineMode() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	slog.Info("Switching to offline license validation mode")
	m.offlineMode = true

	// Load license from offline file
	licenseFile, err := m.offlineValidator.LoadLicenseFile()
	if err != nil {
		return fmt.Errorf("failed to load offline license: %w", err)
	}

	// Use cached license from validator
	m.currentLicense = m.offlineValidator.GetCachedLicense()

	// Build capabilities from offline data
	capabilities, err := m.offlineValidator.GetOfflineCapabilities()
	if err != nil {
		return fmt.Errorf("failed to get offline capabilities: %w", err)
	}

	// Convert to LicenseCapabilities structure
	m.capabilities = &LicenseCapabilities{
		FeatureTier:       FeatureTier(licenseFile.FeatureTier),
		DeploymentScope:   DeploymentScope(licenseFile.DeploymentScope),
		IsActive:          boolFromMap(capabilities, "is_active"),
		IsExpired:         boolFromMap(capabilities, "is_expired"),
		IsInGracePeriod:   boolFromMap(capabilities, "is_in_grace_period"),
		DaysUntilExpiry:   intFromMap(capabilities, "days_until_expiry"),
		EnabledFeatures:   licenseFile.EnabledFeatures,
		AvailableFeatures: mapStringBoolFromMap(capabilities, "available_features"),
		Limits: LicenseLimits{
			MaxTenants:      intPtr(licenseFile.MaxTenants),
			MaxNodes:        licenseFile.MaxNodes,
			MaxStorageGB:    int64Ptr(int64(licenseFile.MaxStorageGB)),
			MaxArtifacts:    int64Ptr(int64(licenseFile.MaxArtifacts)),
			MaxUsers:        intPtr(licenseFile.MaxUsers),
			MaxRepositories: intPtr(licenseFile.MaxRepositories),
		},
		Usage:    UsageSummary{},
		Warnings: stringSliceFromMap(capabilities, "warnings"),
	}

	slog.Info("Offline mode enabled successfully", "customer", licenseFile.CustomerName)
	return nil
}

// ExportCurrentLicense exports the current license to an offline file
func (m *Manager) ExportCurrentLicense() error {
	m.mu.RLock()
	license := m.currentLicense
	m.mu.RUnlock()

	if license == nil {
		return fmt.Errorf("no active license to export")
	}

	// Get all features from database
	features, err := m.getAllFeatures()
	if err != nil {
		return fmt.Errorf("failed to get features: %w", err)
	}

	// Export to offline file
	if err := m.offlineValidator.SaveLicenseFile(license, features); err != nil {
		return fmt.Errorf("failed to save offline license: %w", err)
	}

	slog.Info("License exported for offline use", "path", m.licenseFilePath)
	return nil
}

// OfflineFile returns the current license as an offline license file, for
// installations whose database may be unavailable at startup.
func (m *Manager) OfflineFile() ([]byte, error) {
	m.mu.RLock()
	license := m.currentLicense
	m.mu.RUnlock()
	if license == nil || license.IsCommunity() {
		return nil, ErrNoLicenseToRemove
	}
	features, err := m.getAllFeatures()
	if err != nil {
		return nil, fmt.Errorf("failed to get features: %w", err)
	}
	return m.offlineValidator.encode(license, features)
}

// getAllFeatures retrieves all features from database
func (m *Manager) getAllFeatures() ([]LicenseFeature, error) {
	rows, err := m.db.Query(`
		SELECT feature_code, feature_name, description, feature_category,
		       available_in_professional, available_in_enterprise, available_in_ultimate
		FROM license_features
		ORDER BY feature_category, feature_code
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var features []LicenseFeature
	for rows.Next() {
		var feature LicenseFeature
		if err := rows.Scan(
			&feature.FeatureCode,
			&feature.FeatureName,
			&feature.Description,
			&feature.FeatureCategory,
			&feature.AvailableInProfessional,
			&feature.AvailableInEnterprise,
			&feature.AvailableInUltimate,
		); err != nil {
			return nil, err
		}
		features = append(features, feature)
	}

	return features, nil
}

// HealthCheck returns the health status of the license manager
func (m *Manager) HealthCheck() map[string]interface{} {
	m.mu.RLock()
	defer m.mu.RUnlock()

	health := map[string]interface{}{
		"healthy":        m.currentLicense != nil,
		"offline_mode":   m.offlineMode,
		"last_refresh":   m.lastRefresh,
		"license_active": m.currentLicense != nil && m.currentLicense.Status == StatusActive,
	}

	if m.currentLicense != nil {
		health["feature_tier"] = m.currentLicense.FeatureTier
		health["deployment_scope"] = m.currentLicense.DeploymentScope
		health["days_until_expiry"] = calendarDaysBetween(time.Now(), m.currentLicense.ExpiresAt)
		health["license_active"] = m.currentLicense.Status == StatusActive &&
			time.Now().Before(m.currentLicense.ExpiresAt) && m.verifier.VerifyLicense(m.currentLicense) == nil
	}

	// Test database connectivity
	if err := m.db.Ping(); err != nil {
		health["database_connected"] = false
		health["database_error"] = err.Error()
	} else {
		health["database_connected"] = true
	}

	return health
}

// Helper functions for pointer conversion
func intPtr(i int) *int {
	return &i
}

func int64Ptr(i int64) *int64 {
	return &i
}

func boolFromMap(data map[string]interface{}, key string) bool {
	value, exists := data[key]
	if !exists {
		return false
	}

	boolValue, ok := value.(bool)
	if !ok {
		return false
	}

	return boolValue
}

func intFromMap(data map[string]interface{}, key string) int {
	value, exists := data[key]
	if !exists {
		return 0
	}

	intValue, ok := value.(int)
	if ok {
		return intValue
	}

	floatValue, ok := value.(float64)
	if ok {
		return int(floatValue)
	}

	return 0
}

func mapStringBoolFromMap(data map[string]interface{}, key string) map[string]bool {
	value, exists := data[key]
	if !exists {
		return make(map[string]bool)
	}

	typedMap, ok := value.(map[string]bool)
	if ok {
		return typedMap
	}

	interfaceMap, ok := value.(map[string]interface{})
	if !ok {
		return make(map[string]bool)
	}

	result := make(map[string]bool, len(interfaceMap))
	for featureCode, rawValue := range interfaceMap {
		if enabled, isBool := rawValue.(bool); isBool {
			result[featureCode] = enabled
		}
	}

	return result
}

func stringSliceFromMap(data map[string]interface{}, key string) []string {
	value, exists := data[key]
	if !exists {
		return []string{}
	}

	stringSlice, ok := value.([]string)
	if ok {
		return stringSlice
	}

	interfaceSlice, ok := value.([]interface{})
	if !ok {
		return []string{}
	}

	result := make([]string, 0, len(interfaceSlice))
	for _, entry := range interfaceSlice {
		if value, isString := entry.(string); isString {
			result = append(result, value)
		}
	}

	return result
}
