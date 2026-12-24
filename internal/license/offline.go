package license

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// OfflineValidator handles license validation without database connectivity
// Supports air-gapped and offline enterprise deployments
type OfflineValidator struct {
	verifier      *Verifier
	licenseFile   string
	cachedLicense *License
	mu            sync.RWMutex
	gracePeriod   time.Duration
	lastValidated time.Time
}

// OfflineLicenseFile represents the structure of a license file for offline validation
type OfflineLicenseFile struct {
	Version          string                 `json:"version"`
	LicenseKey       string                 `json:"license_key"`
	CustomerName     string                 `json:"customer_name"`
	DeploymentScope  string                 `json:"deployment_scope"`
	FeatureTier      string                 `json:"feature_tier"`
	EnabledFeatures  []string               `json:"enabled_features"`
	DisabledFeatures []string               `json:"disabled_features,omitempty"`
	MaxTenants       int                    `json:"max_tenants"`
	MaxNodes         int                    `json:"max_nodes"`
	MaxStorageGB     int                    `json:"max_storage_gb"`
	MaxArtifacts     int                    `json:"max_artifacts"`
	MaxUsers         int                    `json:"max_users"`
	MaxRepositories  int                    `json:"max_repositories"`
	IssuedAt         string                 `json:"issued_at"`
	ExpiresAt        string                 `json:"expires_at"`
	Checksum         string                 `json:"checksum"` // SHA256 of license_key for integrity
	Features         []OfflineFeatureDetail `json:"features"` // Embedded feature catalog
	OfflineSupported bool                   `json:"offline_supported"`
}

// OfflineFeatureDetail contains feature information for offline validation
type OfflineFeatureDetail struct {
	FeatureCode string `json:"feature_code"`
	FeatureName string `json:"feature_name"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Enabled     bool   `json:"enabled"`
}

// NewOfflineValidator creates a new offline license validator
func NewOfflineValidator(licenseFilePath string) *OfflineValidator {
	return &OfflineValidator{
		verifier:    NewVerifier(),
		licenseFile: licenseFilePath,
		gracePeriod: 7 * 24 * time.Hour, // 7-day grace period for database outages
	}
}

// LoadLicenseFile loads and validates a license file from disk
func (ov *OfflineValidator) LoadLicenseFile() (*OfflineLicenseFile, error) {
	ov.mu.Lock()
	defer ov.mu.Unlock()

	// Check if file exists
	info, err := os.Stat(ov.licenseFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("license file not found: %s", ov.licenseFile)
		}
		return nil, fmt.Errorf("failed to stat license file: %w", err)
	}
	if info.Size() > 1<<20 {
		return nil, fmt.Errorf("license file exceeds maximum size")
	}

	// Read file
	data, err := os.ReadFile(ov.licenseFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read license file: %w", err)
	}
	if len(data) > 1<<20 {
		return nil, fmt.Errorf("license file exceeds maximum size")
	}

	// Parse JSON
	var licenseFile OfflineLicenseFile
	if err := json.Unmarshal(data, &licenseFile); err != nil {
		return nil, fmt.Errorf("failed to parse license file: %w", err)
	}

	// Validate version
	if licenseFile.Version != "1.0" {
		return nil, fmt.Errorf("unsupported license file version: %s", licenseFile.Version)
	}

	// Verify checksum
	expectedChecksum := ov.calculateChecksum(licenseFile.LicenseKey)
	if licenseFile.Checksum != expectedChecksum {
		return nil, fmt.Errorf("license file integrity check failed")
	}

	// Verify license signature using cryptographic verifier
	license, err := ov.verifier.ParseLicenseKey(licenseFile.LicenseKey)
	if err != nil {
		return nil, fmt.Errorf("invalid license signature: %w", err)
	}

	// Verify license signature
	if err := ov.verifier.VerifyLicense(license); err != nil {
		return nil, fmt.Errorf("license signature verification failed: %w", err)
	}

	// Only the signed license key is trusted; plaintext fields must match it
	if err := ov.verifyFileMatchesSignedLicense(&licenseFile, license); err != nil {
		return nil, err
	}

	// Check expiry
	expiresAt := license.ExpiresAt
	now := time.Now()
	graceDays := license.GracePeriodDays
	if license.SignatureAlgorithm == "RSA-SHA256" {
		graceDays = 7
	}
	ov.gracePeriod = time.Duration(graceDays) * 24 * time.Hour
	if !now.Before(expiresAt) {
		// Check if within grace period
		if !now.Before(expiresAt.Add(ov.gracePeriod)) {
			return nil, fmt.Errorf("license expired on %s (grace period ended)", expiresAt.Format("2006-01-02"))
		}
		slog.Info("License expired but within grace period", "expires_at", expiresAt)
	}

	// Check offline support
	if !licenseFile.OfflineSupported {
		slog.Info("License does not explicitly support offline validation")
	}
	for i := range licenseFile.Features {
		licenseFile.Features[i].Enabled = ov.isFeatureEnabled(license, licenseFile.Features[i].FeatureCode)
	}

	// Cache the validated license
	ov.cachedLicense = license
	ov.lastValidated = time.Now()

	slog.Info("License file loaded successfully",
		"customer", licenseFile.CustomerName,
		"tier", licenseFile.FeatureTier,
		"scope", licenseFile.DeploymentScope,
		"features", len(licenseFile.Features),
	)

	return &licenseFile, nil
}

func (ov *OfflineValidator) verifyFileMatchesSignedLicense(f *OfflineLicenseFile, l *License) error {
	fileExpiry, err := time.Parse(time.RFC3339, f.ExpiresAt)
	if err != nil {
		return fmt.Errorf("invalid expiry date: %w", err)
	}
	fileIssued, err := time.Parse(time.RFC3339, f.IssuedAt)
	if err != nil {
		return fmt.Errorf("invalid issued date: %w", err)
	}

	mismatch := ""
	switch {
	case f.CustomerName != l.CustomerName:
		mismatch = "customer_name"
	case f.DeploymentScope != string(l.DeploymentScope):
		mismatch = "deployment_scope"
	case f.FeatureTier != string(l.FeatureTier):
		mismatch = "feature_tier"
	case !slices.Equal(f.EnabledFeatures, l.EnabledFeatures):
		mismatch = "enabled_features"
	case !slices.Equal(f.DisabledFeatures, l.DisabledFeatures):
		mismatch = "disabled_features"
	case !fileExpiry.Equal(l.ExpiresAt):
		mismatch = "expires_at"
	case !fileIssued.Equal(l.IssuedAt):
		mismatch = "issued_at"
	case f.MaxNodes != l.MaxNodes:
		mismatch = "max_nodes"
	case f.MaxTenants != derefInt(l.MaxTenants):
		mismatch = "max_tenants"
	case f.MaxStorageGB != int(derefInt64(l.MaxStorageGB)):
		mismatch = "max_storage_gb"
	case f.MaxArtifacts != int(derefInt64(l.MaxArtifacts)):
		mismatch = "max_artifacts"
	case f.MaxUsers != derefInt(l.MaxUsers):
		mismatch = "max_users"
	case f.MaxRepositories != derefInt(l.MaxRepositories):
		mismatch = "max_repositories"
	}
	if mismatch != "" {
		return fmt.Errorf("license file field %q does not match signed license", mismatch)
	}
	return nil
}

// SaveLicenseFile saves a license to disk for offline validation
func (ov *OfflineValidator) SaveLicenseFile(license *License, features []LicenseFeature) error {
	ov.mu.Lock()
	defer ov.mu.Unlock()

	data, err := ov.encode(license, features)
	if err != nil {
		return err
	}

	// Create directory if it doesn't exist
	dir := filepath.Dir(ov.licenseFile)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create license directory: %w", err)
	}

	if err := writeAtomicPrivateFile(ov.licenseFile, data); err != nil {
		return fmt.Errorf("failed to securely write license file: %w", err)
	}

	slog.Info("License file saved successfully", "path", ov.licenseFile)
	return nil
}

// encode returns the offline license file for a license.
func (ov *OfflineValidator) encode(license *License, features []LicenseFeature) ([]byte, error) {
	licenseFile := OfflineLicenseFile{
		Version:          "1.0",
		LicenseKey:       license.LicenseKey,
		CustomerName:     license.CustomerName,
		DeploymentScope:  string(license.DeploymentScope),
		FeatureTier:      string(license.FeatureTier),
		EnabledFeatures:  license.EnabledFeatures,
		DisabledFeatures: license.DisabledFeatures,
		MaxTenants:       derefInt(license.MaxTenants),
		MaxNodes:         license.MaxNodes,
		MaxStorageGB:     int(derefInt64(license.MaxStorageGB)),
		MaxArtifacts:     int(derefInt64(license.MaxArtifacts)),
		MaxUsers:         derefInt(license.MaxUsers),
		MaxRepositories:  derefInt(license.MaxRepositories),
		IssuedAt:         license.IssuedAt.Format(time.RFC3339),
		ExpiresAt:        license.ExpiresAt.Format(time.RFC3339),
		Checksum:         ov.calculateChecksum(license.LicenseKey),
		OfflineSupported: license.DeploymentScope == "air-gapped" || license.DeploymentScope == "self-hosted",
	}

	// Add feature details
	licenseFile.Features = make([]OfflineFeatureDetail, 0, len(features))
	for _, feature := range features {
		// Check if feature is enabled for this license
		enabled := ov.isFeatureEnabled(license, feature.FeatureCode)
		licenseFile.Features = append(licenseFile.Features, OfflineFeatureDetail{
			FeatureCode: feature.FeatureCode,
			FeatureName: feature.FeatureName,
			Description: feature.Description,
			Category:    feature.FeatureCategory,
			Enabled:     enabled,
		})
	}

	data, err := json.MarshalIndent(licenseFile, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal license file: %w", err)
	}
	return data, nil
}

func writeAtomicPrivateFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".license-*")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

// ValidateOffline validates a license without database connectivity
func (ov *OfflineValidator) ValidateOffline() (*OfflineLicenseFile, error) {
	// Load license file
	licenseFile, err := ov.LoadLicenseFile()
	if err != nil {
		return nil, err
	}

	// Additional validation checks
	if licenseFile.DeploymentScope != "air-gapped" && licenseFile.DeploymentScope != "self-hosted" {
		slog.Info("License deployment scope may not support full offline validation", "scope", licenseFile.DeploymentScope)
	}

	return licenseFile, nil
}

// HasFeatureOffline checks if a feature is enabled in offline mode
func (ov *OfflineValidator) HasFeatureOffline(featureCode string) (bool, error) {
	_, err := ov.LoadLicenseFile()
	if err != nil {
		return false, err
	}
	ov.mu.RLock()
	license := ov.cachedLicense
	ov.mu.RUnlock()
	if license == nil {
		return false, fmt.Errorf("offline license was not cached after validation")
	}
	return ov.isFeatureEnabled(license, featureCode), nil
}

// GetOfflineCapabilities returns license capabilities in offline mode
func (ov *OfflineValidator) GetOfflineCapabilities() (map[string]interface{}, error) {
	licenseFile, err := ov.LoadLicenseFile()
	if err != nil {
		return nil, err
	}

	// Calculate days until expiry
	expiresAt, err := time.Parse(time.RFC3339, licenseFile.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("invalid expiry date: %w", err)
	}
	now := time.Now()
	daysUntilExpiry := calendarDaysBetween(now, expiresAt)
	isExpired := !now.Before(expiresAt)

	// Build capabilities map
	capabilities := map[string]interface{}{
		"customer_name":     licenseFile.CustomerName,
		"feature_tier":      licenseFile.FeatureTier,
		"deployment_scope":  licenseFile.DeploymentScope,
		"is_active":         !isExpired,
		"days_until_expiry": daysUntilExpiry,
		"max_tenants":       licenseFile.MaxTenants,
		"max_nodes":         licenseFile.MaxNodes,
		"max_storage_gb":    licenseFile.MaxStorageGB,
		"max_artifacts":     licenseFile.MaxArtifacts,
		"max_users":         licenseFile.MaxUsers,
		"max_repositories":  licenseFile.MaxRepositories,
		"offline_mode":      true,
		"last_validated":    ov.lastValidated,
	}

	// Add available features
	features := make(map[string]bool, len(licenseFile.Features)+len(licenseFile.EnabledFeatures))
	for _, feature := range licenseFile.Features {
		if feature.Enabled {
			features[feature.FeatureCode] = true
		}
	}
	for _, feature := range licenseFile.EnabledFeatures {
		if !slices.Contains(licenseFile.DisabledFeatures, feature) {
			features[feature] = true
		}
	}
	capabilities["available_features"] = features

	// Add warnings
	warnings := []string{}
	if !isExpired && daysUntilExpiry <= 30 {
		warnings = append(warnings, fmt.Sprintf("License expires in %d days", daysUntilExpiry))
	} else if isExpired {
		graceDaysLeft := int(time.Until(expiresAt.Add(ov.gracePeriod)).Hours() / 24)
		if graceDaysLeft > 0 {
			warnings = append(warnings, fmt.Sprintf("License expired, %d days of grace period remaining", graceDaysLeft))
		} else {
			warnings = append(warnings, "License expired and grace period ended")
		}
	}
	if !licenseFile.OfflineSupported {
		warnings = append(warnings, "License may not fully support offline validation")
	}
	capabilities["warnings"] = warnings

	return capabilities, nil
}

// GetCachedLicense returns the cached license (useful when database is unavailable)
func (ov *OfflineValidator) GetCachedLicense() *License {
	ov.mu.RLock()
	defer ov.mu.RUnlock()
	return ov.cachedLicense
}

// IsWithinGracePeriod checks if an expired license is still within grace period
func (ov *OfflineValidator) IsWithinGracePeriod(expiresAt time.Time) bool {
	if time.Now().Before(expiresAt) {
		return true // Not expired yet
	}
	now := time.Now()
	return !now.Before(expiresAt) && now.Before(expiresAt.Add(ov.gracePeriod))
}

// calculateChecksum generates SHA256 checksum for integrity verification
func (ov *OfflineValidator) calculateChecksum(data string) string {
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

// isFeatureEnabled checks if a feature should be enabled based on license tier
func (ov *OfflineValidator) isFeatureEnabled(license *License, featureCode string) bool {
	if slices.Contains(license.DisabledFeatures, featureCode) {
		return false
	}
	// Check explicit enabled features list
	for _, code := range license.EnabledFeatures {
		if code == featureCode {
			return true
		}
	}

	// Paid features follow the same compiled-in tier table as online mode
	if minimum, paid := MinimumTier(featureCode); paid {
		return TierIncludes(license.FeatureTier, minimum)
	}
	return false
}

// ExportLicenseForOffline creates a portable license file for air-gapped deployment
func ExportLicenseForOffline(license *License, features []LicenseFeature, outputPath string) error {
	validator := NewOfflineValidator(outputPath)
	return validator.SaveLicenseFile(license, features)
}

// ImportLicenseFromOffline imports and validates an offline license file
func ImportLicenseFromOffline(licenseFilePath string) (*OfflineLicenseFile, error) {
	validator := NewOfflineValidator(licenseFilePath)
	return validator.ValidateOffline()
}

// Helper functions for pointer dereferencing
func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func derefInt64(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}
