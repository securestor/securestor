// Package products records the products a manufacturer places on the market,
// their releases and the artifacts each release is built from. The Cyber
// Resilience Act asks for a declared support period per product (Art. 13(8)),
// a product category that decides the conformity assessment route (Annex III
// and IV), and per-release technical documentation; this package holds the
// data those build on.
package products

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Errors returned by the store.
var (
	ErrInvalid   = errors.New("invalid")
	ErrNotFound  = errors.New("not found")
	ErrDuplicate = errors.New("duplicate")
)

func invalid(format string, args ...interface{}) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// CRA product categories.
const (
	CategoryDefault     = "default"
	CategoryImportantI  = "important_class_i"
	CategoryImportantII = "important_class_ii"
	CategoryCritical    = "critical"
)

var categories = map[string]string{
	CategoryDefault:     "Internal control (module A)",
	CategoryImportantI:  "Internal control (module A) when harmonised standards are applied in full; otherwise EU-type examination (modules B and C) or full quality assurance (module H)",
	CategoryImportantII: "EU-type examination (modules B and C) or full quality assurance (module H)",
	CategoryCritical:    "European cybersecurity certification (EUCC) at assurance level 'substantial', or the class II routes",
}

// ConformityRoute describes how a product of this category shows conformity.
func ConformityRoute(category string) string { return categories[category] }

// Release lifecycle statuses.
const (
	ReleasePlanned   = "planned"
	ReleaseReleased  = "released"
	ReleaseWithdrawn = "withdrawn"
)

// Support statuses, computed from support_until.
const (
	SupportActive = "supported"
	SupportEnded  = "end_of_support"
)

// MinSupportMonths is the CRA's default minimum support period (five years),
// which applies unless the product is expected to be in use for less time.
const MinSupportMonths = 60

// Limits.
const (
	maxName      = 200
	maxText      = 4000
	maxVersion   = 100
	maxShort     = 500
	maxArtifacts = 500

	minLiftReason = 10
)

// Product is something placed on the market.
type Product struct {
	ID                   uuid.UUID `json:"id"`
	TenantID             uuid.UUID `json:"tenant_id"`
	Name                 string    `json:"name"`
	Description          string    `json:"description,omitempty"`
	IntendedPurpose      string    `json:"intended_purpose,omitempty"`
	Category             string    `json:"category"`
	ConformityRoute      string    `json:"conformity_route"`
	Manufacturer         string    `json:"manufacturer,omitempty"`
	ManufacturerAddress  string    `json:"manufacturer_address,omitempty"`
	SecurityContact      string    `json:"security_contact,omitempty"`
	SupportPeriodMonths  int       `json:"support_period_months"`
	SupportJustification string    `json:"support_justification,omitempty"`
	MemberStates         []string  `json:"member_states"` // where it is sold: ISO codes
	CreatedBy            string    `json:"created_by,omitempty"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`

	// Summary fields filled by List and Get.
	ReleaseCount     int        `json:"release_count"`
	LatestVersion    string     `json:"latest_version,omitempty"`
	LatestReleasedAt *time.Time `json:"latest_released_at,omitempty"`
	SupportedCount   int        `json:"supported_release_count"`
}

// ProductInput creates or updates a product.
type ProductInput struct {
	Name                 string `json:"name"`
	Description          string `json:"description"`
	IntendedPurpose      string `json:"intended_purpose"`
	Category             string `json:"category"`
	Manufacturer         string `json:"manufacturer"`
	ManufacturerAddress  string `json:"manufacturer_address"`
	SecurityContact      string `json:"security_contact"`
	SupportPeriodMonths  int    `json:"support_period_months"`
	SupportJustification string `json:"support_justification"`
	// MemberStates are the EU countries where the product is available, as
	// two-letter codes. A CRA report has to name them (Art. 14(2)(a)).
	MemberStates []string `json:"member_states"`
}

// Normalize trims and checks the input, filling defaults.
func (in *ProductInput) Normalize() error {
	in.Name = strings.TrimSpace(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	in.IntendedPurpose = strings.TrimSpace(in.IntendedPurpose)
	in.Category = strings.TrimSpace(in.Category)
	in.Manufacturer = strings.TrimSpace(in.Manufacturer)
	in.ManufacturerAddress = strings.TrimSpace(in.ManufacturerAddress)
	in.SecurityContact = strings.TrimSpace(in.SecurityContact)
	in.SupportJustification = strings.TrimSpace(in.SupportJustification)
	if in.Name == "" || len(in.Name) > maxName {
		return invalid("name is required (at most %d characters)", maxName)
	}
	for field, v := range map[string]string{
		"description": in.Description, "intended_purpose": in.IntendedPurpose,
		"manufacturer_address": in.ManufacturerAddress, "support_justification": in.SupportJustification,
	} {
		if len(v) > maxText {
			return invalid("%s is too long (at most %d characters)", field, maxText)
		}
	}
	if len(in.Manufacturer) > maxShort || len(in.SecurityContact) > maxShort {
		return invalid("manufacturer and security_contact are at most %d characters", maxShort)
	}
	states, err := NormalizeMemberStates(in.MemberStates)
	if err != nil {
		return err
	}
	in.MemberStates = states
	if in.Category == "" {
		in.Category = CategoryDefault
	}
	if _, ok := categories[in.Category]; !ok {
		return invalid("category must be one of default, important_class_i, important_class_ii, critical")
	}
	if in.SecurityContact != "" && !validContact(in.SecurityContact) {
		return invalid("security_contact must be an email address or an https URL")
	}
	if in.SupportPeriodMonths == 0 {
		in.SupportPeriodMonths = MinSupportMonths
	}
	if in.SupportPeriodMonths < 1 || in.SupportPeriodMonths > 600 {
		return invalid("support_period_months must be between 1 and 600")
	}
	if in.SupportPeriodMonths < MinSupportMonths && in.SupportJustification == "" {
		return invalid("a support period under %d months needs a support_justification (the product's expected time in use)", MinSupportMonths)
	}
	return nil
}

func validContact(s string) bool {
	if strings.HasPrefix(s, "mailto:") {
		s = strings.TrimPrefix(s, "mailto:")
	}
	if a, err := mail.ParseAddress(s); err == nil && a.Address == s {
		return true
	}
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// Release is one version of a product.
type Release struct {
	ID            uuid.UUID  `json:"id"`
	TenantID      uuid.UUID  `json:"tenant_id"`
	ProductID     uuid.UUID  `json:"product_id"`
	ProductName   string     `json:"product_name,omitempty"`
	Version       string     `json:"version"`
	Status        string     `json:"status"`
	ReleasedAt    *time.Time `json:"released_at,omitempty"`
	SupportUntil  *time.Time `json:"support_until,omitempty"`
	SupportStatus string     `json:"support_status"`
	Notes         string     `json:"notes,omitempty"`
	CreatedBy     string     `json:"created_by,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	ArtifactCount int        `json:"artifact_count"`

	// KeepUntil is the last day the release has to stay available (Art. 13(9)):
	// ten years after the release, or the end of support if that is later.
	// Until then its artifacts are Protected, unless an administrator lifted it.
	KeepUntil            *time.Time `json:"keep_until,omitempty"`
	Protected            bool       `json:"protected"`
	ProtectionLiftedAt   *time.Time `json:"protection_lifted_at,omitempty"`
	ProtectionLiftedBy   string     `json:"protection_lifted_by,omitempty"`
	ProtectionLiftReason string     `json:"protection_lift_reason,omitempty"`

	Artifacts []ReleaseArtifact `json:"artifacts,omitempty"`
}

// ReleaseArtifact is an artifact a release is built from.
type ReleaseArtifact struct {
	ID             uuid.UUID `json:"id"`
	Name           string    `json:"name"`
	Version        string    `json:"version"`
	Type           string    `json:"type"`
	RepositoryID   uuid.UUID `json:"repository_id"`
	RepositoryName string    `json:"repository_name"`
	Checksum       string    `json:"checksum,omitempty"`
	Filename       string    `json:"filename,omitempty"` // as uploaded, if known
}

// ReleaseInput creates or updates a release. Dates are YYYY-MM-DD.
type ReleaseInput struct {
	Version      string      `json:"version"`
	Status       string      `json:"status"`
	ReleasedAt   string      `json:"released_at"`
	SupportUntil string      `json:"support_until"`
	Notes        string      `json:"notes"`
	ArtifactIDs  []uuid.UUID `json:"artifact_ids"`
}

// release is a validated ReleaseInput.
type release struct {
	Version      string
	Status       string
	ReleasedAt   *time.Time
	SupportUntil *time.Time
	Notes        string
}

const dateLayout = "2006-01-02"

func parseDate(field, s string) (*time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	t, err := time.Parse(dateLayout, s)
	if err != nil {
		if t2, err2 := time.Parse(time.RFC3339, s); err2 == nil {
			t = time.Date(t2.Year(), t2.Month(), t2.Day(), 0, 0, 0, 0, time.UTC)
		} else {
			return nil, invalid("%s must be a date (YYYY-MM-DD)", field)
		}
	}
	return &t, nil
}

// validate checks a release against its product, filling support_until from
// the product's support period when it is not given.
func (in *ReleaseInput) validate(p *Product) (*release, error) {
	r := &release{
		Version: strings.TrimSpace(in.Version),
		Status:  strings.TrimSpace(in.Status),
		Notes:   strings.TrimSpace(in.Notes),
	}
	if r.Version == "" || len(r.Version) > maxVersion {
		return nil, invalid("version is required (at most %d characters)", maxVersion)
	}
	if len(r.Notes) > maxText {
		return nil, invalid("notes are too long")
	}
	if r.Status == "" {
		r.Status = ReleaseReleased
	}
	switch r.Status {
	case ReleasePlanned, ReleaseReleased, ReleaseWithdrawn:
	default:
		return nil, invalid("status must be planned, released or withdrawn")
	}
	var err error
	if r.ReleasedAt, err = parseDate("released_at", in.ReleasedAt); err != nil {
		return nil, err
	}
	if r.SupportUntil, err = parseDate("support_until", in.SupportUntil); err != nil {
		return nil, err
	}
	if r.Status == ReleaseReleased && r.ReleasedAt == nil {
		now := time.Now().UTC()
		d := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		r.ReleasedAt = &d
	}
	if r.SupportUntil == nil && r.ReleasedAt != nil && p != nil {
		end := r.ReleasedAt.AddDate(0, p.SupportPeriodMonths, 0)
		r.SupportUntil = &end
	}
	if r.SupportUntil != nil && r.ReleasedAt != nil && r.SupportUntil.Before(*r.ReleasedAt) {
		return nil, invalid("support_until is before released_at")
	}
	if len(in.ArtifactIDs) > maxArtifacts {
		return nil, invalid("a release can list at most %d artifacts", maxArtifacts)
	}
	return r, nil
}

// SupportStatus says whether a release is still supported on day now.
func SupportStatus(supportUntil *time.Time, now time.Time) string {
	if supportUntil == nil {
		return SupportActive
	}
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	if supportUntil.Before(today) {
		return SupportEnded
	}
	return SupportActive
}

func uniqueIDs(ids []uuid.UUID) []uuid.UUID {
	seen := make(map[uuid.UUID]bool, len(ids))
	out := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if id != uuid.Nil && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
