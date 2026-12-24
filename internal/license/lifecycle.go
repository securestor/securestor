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
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
)

// CommunityKey marks the row of the free, unsigned community edition.
const CommunityKey = "COMMUNITY-LICENSE"

// IsCommunity reports whether this is the free edition.
func (l *License) IsCommunity() bool { return l != nil && l.LicenseKey == CommunityKey }

// Actor is who changed the license, for the audit trail.
type Actor struct {
	UserID    *uuid.UUID
	TenantID  *uuid.UUID
	IP        string
	UserAgent string
}

// MinReasonLength is how long the reason for removing a license must be.
const MinReasonLength = 10

var (
	errNoLicense = errors.New("no active license found")
	// errUnverified: the license in use cannot be verified (revoked, bound to
	// another installation, signed by a key this build does not trust).
	errUnverified = errors.New("the license in use cannot be verified")

	// ErrInvalidLicense: the key was refused; the message says why.
	ErrInvalidLicense = errors.New("license refused")
	// ErrNoLicenseToRemove: the installation already runs the community edition.
	ErrNoLicenseToRemove = errors.New("no license is active; this installation runs the community edition")
	// ErrRemovalReason: removing a license needs a reason.
	ErrRemovalReason = fmt.Errorf("give a reason of at least %d characters", MinReasonLength)
)

func refuse(format string, args ...interface{}) error {
	return fmt.Errorf("%w: %s", ErrInvalidLicense, fmt.Sprintf(format, args...))
}

// check parses and verifies a key someone wants to use.
func (m *Manager) check(key string) (*License, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, refuse("the license key is empty")
	}
	lic, err := m.verifier.ParseLicenseKey(key)
	if err != nil {
		return nil, refuse("this is not a SecureStor license key (%v)", err)
	}
	if err := m.verifier.VerifyLicense(lic); err != nil {
		return nil, refuse("%v", err)
	}
	if !time.Now().Before(lic.ExpiresAt) {
		return nil, refuse("the license expired on %s", lic.ExpiresAt.UTC().Format("2006-01-02"))
	}
	return lic, nil
}

// LimitChange compares one limit of the license in use with a new one.
type LimitChange struct {
	Resource string `json:"resource"`
	From     *int64 `json:"from"` // null: unlimited
	To       *int64 `json:"to"`
	Used     int64  `json:"used"`
	Exceeded bool   `json:"exceeded"` // what is in use now is more than the new limit
	Enforced bool   `json:"enforced"` // reaching it stops new ones being created
}

// Preview says what a license key contains and what activating it changes.
type Preview struct {
	License        *License      `json:"license"`
	CurrentTier    FeatureTier   `json:"current_tier"`
	AlreadyActive  bool          `json:"already_active"`
	FeaturesGained []string      `json:"features_gained"`
	FeaturesLost   []string      `json:"features_lost"`
	Limits         []LimitChange `json:"limits"`
	Warnings       []string      `json:"warnings"`
}

// Preview checks a key without activating it.
func (m *Manager) Preview(_ context.Context, key string) (*Preview, error) {
	next, err := m.check(key)
	if err != nil {
		return nil, err
	}
	p := &Preview{License: next, FeaturesGained: []string{}, FeaturesLost: []string{}, Limits: []LimitChange{}, Warnings: []string{}}
	current := m.GetCurrentLicense()
	if current == nil {
		current = m.createDefaultCommunityLicense()
	}
	p.CurrentTier = current.FeatureTier
	p.AlreadyActive = current.LicenseKey == next.LicenseKey

	for code, minimum := range featureMinimumTier {
		had, has := includes(current, code, minimum), includes(next, code, minimum)
		switch {
		case has && !had:
			p.FeaturesGained = append(p.FeaturesGained, code)
		case had && !has:
			p.FeaturesLost = append(p.FeaturesLost, code)
		}
	}
	slices.Sort(p.FeaturesGained)
	slices.Sort(p.FeaturesLost)

	usage := m.GetCapabilities().Usage
	from, to := limitsOf(current), limitsOf(next)
	for i, r := range resources {
		used := r.used(usage)
		c := LimitChange{Resource: r.name, From: from[i], To: to[i], Used: used, Enforced: r.enforced}
		c.Exceeded = c.To != nil && used > *c.To
		p.Limits = append(p.Limits, c)
	}

	if len(p.FeaturesLost) > 0 {
		p.Warnings = append(p.Warnings, "Some features in use today are not included in this license.")
	}
	for _, c := range p.Limits {
		if c.Exceeded {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%d %s are in use; this license allows %d.", c.Used, resourceLabel(c.Resource), *c.To))
		}
	}
	if days := calendarDaysBetween(time.Now(), next.ExpiresAt); days <= 30 {
		p.Warnings = append(p.Warnings, fmt.Sprintf("This license expires in %d days.", days))
	}
	if !current.IsCommunity() && next.ExpiresAt.Before(current.ExpiresAt) && !p.AlreadyActive {
		p.Warnings = append(p.Warnings, "This license expires before the one in use.")
	}
	return p, nil
}

// includes reports whether a license covers a paid feature.
func includes(l *License, code string, minimum FeatureTier) bool {
	return !slices.Contains(l.DisabledFeatures, code) &&
		(slices.Contains(l.EnabledFeatures, code) || TierIncludes(l.FeatureTier, minimum))
}

// ActivateLicense puts a license into use, replacing the current one.
func (m *Manager) ActivateLicense(ctx context.Context, licenseKey string, by Actor) (*License, error) {
	lic, err := m.check(licenseKey)
	if err != nil {
		return nil, err
	}
	current := m.GetCurrentLicense()
	if current != nil && current.LicenseKey == lic.LicenseKey && current.Status == StatusActive {
		return current, nil // nothing changes
	}

	markActivated(lic, by)
	if err := m.putInUse(ctx, lic); err != nil {
		return nil, err
	}
	m.afterChange(lic.LicenseID)

	old := map[string]interface{}(nil)
	if current != nil {
		old = map[string]interface{}{"license_id": current.LicenseID, "tier": current.FeatureTier, "expires_at": current.ExpiresAt}
	}
	m.logAuditEvent(ctx, lic.LicenseID, "activated", "lifecycle",
		fmt.Sprintf("%s license activated for %s", planTitle(lic.FeatureTier), lic.CustomerName), by, old,
		map[string]interface{}{"license_id": lic.LicenseID, "tier": lic.FeatureTier, "expires_at": lic.ExpiresAt})
	return lic, nil
}

// RemoveLicense goes back to the community edition. Nothing is deleted; paid
// features stop until a license is activated again.
func (m *Manager) RemoveLicense(ctx context.Context, reason string, by Actor) error {
	reason = strings.TrimSpace(reason)
	if len([]rune(reason)) < MinReasonLength {
		return ErrRemovalReason
	}
	current := m.GetCurrentLicense()
	if current == nil || current.IsCommunity() {
		return ErrNoLicenseToRemove
	}
	community := m.createDefaultCommunityLicense()
	markActivated(community, by)
	if err := m.putInUse(ctx, community); err != nil {
		return err
	}
	m.afterChange(community.LicenseID)
	m.logAuditEvent(ctx, current.LicenseID, "removed", "lifecycle",
		fmt.Sprintf("%s license of %s removed: %s", planTitle(current.FeatureTier), current.CustomerName, reason), by,
		map[string]interface{}{"license_id": current.LicenseID, "tier": current.FeatureTier}, nil)
	return nil
}

func planTitle(tier FeatureTier) string {
	if name := PlanName(tier); name != "" {
		return name
	}
	return string(tier)
}

func markActivated(l *License, by Actor) {
	now := time.Now().UTC()
	l.Status = StatusActive
	l.ActivatedAt, l.ActivatedBy = &now, by.UserID
	l.Verified, l.VerifiedAt = true, &now
}

// afterChange loads the license just stored and counts usage against it.
func (m *Manager) afterChange(licenseID uuid.UUID) {
	if err := m.meter.InitializeMetrics(licenseID); err != nil {
		slog.Error("Failed to count usage for the new license", "component", "license", "error", err)
	}
	if err := m.refresh(); err != nil {
		slog.Error("Failed to load the new license", "component", "license", "error", err)
	}
}

// putInUse stores a license as the one in use and retires the others, in one
// transaction. Replicas and requests that change the license at the same time
// take turns.
func (m *Manager) putInUse(ctx context.Context, lic *License) error {
	ctx = database.WithSystemScope(ctx)
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store license: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('securestor/license'))`); err != nil {
		return fmt.Errorf("store license: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE licenses SET status = 'inactive', superseded_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
		WHERE status IN ('active', 'expired') AND license_key <> $1`, lic.LicenseKey); err != nil {
		return fmt.Errorf("retire the previous license: %w", err)
	}
	enabled, _ := json.Marshal(append([]string{}, lic.EnabledFeatures...))
	disabled, _ := json.Marshal(append([]string{}, lic.DisabledFeatures...))
	metadata, _ := json.Marshal(lic.Metadata)
	// The row keeps its ID when the key was used before.
	err = tx.QueryRowContext(ctx, `
		INSERT INTO licenses (
			license_id, license_key, customer_name, customer_email, customer_organization,
			deployment_scope, feature_tier, enabled_features, disabled_features,
			max_tenants, max_nodes, max_storage_gb, max_artifacts, max_users, max_repositories,
			issued_at, activated_at, expires_at, grace_period_days, status,
			license_signature, signature_algorithm, public_key_fingerprint,
			verified, verified_at, issuer, license_type, metadata, notes,
			created_by, activated_by
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
			$16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $30
		)
		ON CONFLICT (license_key) DO UPDATE SET
			status = EXCLUDED.status,
			activated_at = EXCLUDED.activated_at,
			activated_by = EXCLUDED.activated_by,
			verified = EXCLUDED.verified,
			verified_at = EXCLUDED.verified_at,
			superseded_at = NULL,
			updated_at = CURRENT_TIMESTAMP
		RETURNING license_id`,
		lic.LicenseID, lic.LicenseKey, lic.CustomerName, lic.CustomerEmail, lic.CustomerOrganization,
		lic.DeploymentScope, lic.FeatureTier, enabled, disabled,
		lic.MaxTenants, lic.MaxNodes, lic.MaxStorageGB, lic.MaxArtifacts, lic.MaxUsers, lic.MaxRepositories,
		lic.IssuedAt.UTC(), lic.ActivatedAt, lic.ExpiresAt.UTC(), lic.GracePeriodDays, lic.Status,
		lic.LicenseSignature, lic.SignatureAlgorithm, lic.PublicKeyFingerprint,
		lic.Verified, lic.VerifiedAt, lic.Issuer, lic.LicenseType, metadata, lic.Notes,
		lic.ActivatedBy).Scan(&lic.LicenseID)
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" && pqErr.Constraint == "licenses_pkey" {
			return refuse("another key with the same license ID was already used here; ask the issuer for a key with its own ID")
		}
		return fmt.Errorf("store license: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store license: %w", err)
	}
	return nil
}

// bootstrapLicense returns the license in LICENSE_KEY when it should be put
// into use: the installation runs the community edition and this key was
// never used here. A key that was replaced or removed in the UI stays so.
func (m *Manager) bootstrapLicense(ctx context.Context) (*License, error) {
	lic, err := m.check(os.Getenv("LICENSE_KEY"))
	if err != nil {
		return nil, err
	}
	var used bool
	if err := m.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM licenses WHERE license_key = $1)`, lic.LicenseKey).Scan(&used); err != nil {
		return nil, err
	}
	if used {
		return nil, fmt.Errorf("the license in LICENSE_KEY was used before and then replaced or removed")
	}
	markActivated(lic, Actor{})
	return lic, nil
}

// watch follows license changes made on other replicas.
func (m *Manager) watch(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		var id uuid.UUID
		err := m.db.QueryRowContext(database.WithSystemScope(ctx),
			`SELECT license_id FROM licenses WHERE status IN ('active', 'expired') LIMIT 1`).Scan(&id)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) { // the database was unavailable at first start
				err = m.initialize()
			}
			if err != nil {
				slog.Warn("license change check failed", "component", "license", "error", err)
			}
			continue
		}
		m.mu.RLock()
		same := m.currentLicense != nil && m.currentLicense.LicenseID == id && !m.offlineMode
		m.mu.RUnlock()
		if same {
			continue
		}
		slog.Info("the license was changed on another replica; loading it", "component", "license")
		if err := m.refresh(); err != nil {
			slog.Error("License refresh failed", "component", "license", "error", err)
		}
	}
}
