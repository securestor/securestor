// Package findings turns per-scan vulnerability results into a tenant-wide
// view grouped by vulnerability (usually a CVE), and manages risk waivers:
// time-limited, justified decisions to accept a finding so that it no longer
// counts against the download policy.
package findings

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Scope says which artifacts a waiver covers.
type Scope string

const (
	ScopeArtifact   Scope = "artifact"   // one artifact version
	ScopeRepository Scope = "repository" // every artifact in a repository
	ScopeTenant     Scope = "tenant"     // every artifact of the tenant
)

// Waiver statuses, computed from revoked_at and expires_at.
const (
	StatusActive  = "active"
	StatusExpired = "expired"
	StatusRevoked = "revoked"
)

// Limits on waiver requests.
const (
	MinReasonLength = 10
	MaxReasonLength = 2000
	MaxWaiverTTL    = 365 * 24 * time.Hour
	maxVulnIDLength = 100
)

var vulnIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+-]*$`)

// Waiver accepts the risk of one vulnerability for some artifacts until it expires.
type Waiver struct {
	ID              uuid.UUID  `json:"id"`
	TenantID        uuid.UUID  `json:"tenant_id"`
	VulnerabilityID string     `json:"vulnerability_id"`
	Scope           Scope      `json:"scope"`
	ArtifactID      *uuid.UUID `json:"artifact_id,omitempty"`
	RepositoryID    *uuid.UUID `json:"repository_id,omitempty"`
	Reason          string     `json:"reason"`
	ExpiresAt       time.Time  `json:"expires_at"`
	CreatedBy       *uuid.UUID `json:"created_by,omitempty"`
	CreatedByName   string     `json:"created_by_name,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	RevokedBy       *uuid.UUID `json:"revoked_by,omitempty"`
	RevokedByName   string     `json:"revoked_by_name,omitempty"`
	RevokeReason    string     `json:"revoke_reason,omitempty"`
	Status          string     `json:"status"`

	// VEXJustification, when set, says the product is not affected and why,
	// using an OpenVEX / CSAF justification. Without one the waiver accepts
	// a risk that is there.
	VEXJustification string `json:"vex_justification,omitempty"`

	// Display names of the waiver's target, when it has one.
	ArtifactName    string `json:"artifact_name,omitempty"`
	ArtifactVersion string `json:"artifact_version,omitempty"`
	RepositoryName  string `json:"repository_name,omitempty"`
}

// StatusAt reports whether the waiver is active, expired or revoked at now.
func (w Waiver) StatusAt(now time.Time) string {
	switch {
	case w.RevokedAt != nil:
		return StatusRevoked
	case !w.ExpiresAt.After(now):
		return StatusExpired
	default:
		return StatusActive
	}
}

// Covers reports whether the waiver accepts the finding (identified by its
// CVE and scanner ID) in the given artifact at now.
func (w Waiver) Covers(cve, id string, artifactID, repositoryID uuid.UUID, now time.Time) bool {
	if w.StatusAt(now) != StatusActive {
		return false
	}
	key := NormalizeID(w.VulnerabilityID)
	if key == "" || (key != NormalizeID(cve) && key != NormalizeID(id)) {
		return false
	}
	switch w.Scope {
	case ScopeTenant:
		return true
	case ScopeRepository:
		return w.RepositoryID != nil && *w.RepositoryID == repositoryID
	case ScopeArtifact:
		return w.ArtifactID != nil && *w.ArtifactID == artifactID
	}
	return false
}

// NormalizeID makes vulnerability IDs comparable ("cve-2024-1" == "CVE-2024-1").
func NormalizeID(s string) string {
	return strings.ToUpper(strings.TrimSpace(s))
}

// FindingKey is the ID findings are grouped by: the CVE when the scanner
// reported one, otherwise the scanner's own ID (GHSA-…, OSV-…).
func FindingKey(cve, id string) string {
	if k := NormalizeID(cve); k != "" {
		return k
	}
	return NormalizeID(id)
}

// CreateRequest is the body of a new waiver.
type CreateRequest struct {
	VulnerabilityID string     `json:"vulnerability_id"`
	Scope           Scope      `json:"scope"`
	ArtifactID      *uuid.UUID `json:"artifact_id,omitempty"`
	RepositoryID    *uuid.UUID `json:"repository_id,omitempty"`
	Reason          string     `json:"reason"`
	ExpiresAt       *time.Time `json:"expires_at"`
	// VEXJustification is optional; see Waiver.
	VEXJustification string `json:"vex_justification,omitempty"`
}

// VEX justifications (OpenVEX; CSAF uses the same labels as flags) for
// "not affected" statements.
var VEXJustifications = []string{
	"component_not_present",
	"vulnerable_code_not_present",
	"vulnerable_code_cannot_be_controlled_by_adversary",
	"vulnerable_code_not_in_execute_path",
	"inline_mitigations_already_exist",
}

// ValidVEXJustification reports whether s is one of VEXJustifications.
func ValidVEXJustification(s string) bool {
	for _, j := range VEXJustifications {
		if s == j {
			return true
		}
	}
	return false
}

// ErrInvalid wraps every validation failure, so handlers can answer 400.
var ErrInvalid = errors.New("invalid waiver")

func invalid(format string, args ...interface{}) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Normalize trims the request and checks it. Waivers must say why, must
// expire, and may not last longer than MaxWaiverTTL: an accepted risk is
// reviewed again, not forgotten.
func (r *CreateRequest) Normalize(now time.Time) error {
	r.VulnerabilityID = NormalizeID(r.VulnerabilityID)
	r.Reason = strings.TrimSpace(r.Reason)
	r.VEXJustification = strings.TrimSpace(r.VEXJustification)
	if r.VEXJustification != "" && !ValidVEXJustification(r.VEXJustification) {
		return invalid("vex_justification must be one of %s", strings.Join(VEXJustifications, ", "))
	}

	if r.VulnerabilityID == "" {
		return invalid("vulnerability_id is required")
	}
	if len(r.VulnerabilityID) > maxVulnIDLength || !vulnIDPattern.MatchString(r.VulnerabilityID) {
		return invalid("vulnerability_id is not a valid vulnerability identifier")
	}

	switch r.Scope {
	case ScopeArtifact:
		if r.ArtifactID == nil || *r.ArtifactID == uuid.Nil {
			return invalid("artifact_id is required for an artifact waiver")
		}
		r.RepositoryID = nil
	case ScopeRepository:
		if r.RepositoryID == nil || *r.RepositoryID == uuid.Nil {
			return invalid("repository_id is required for a repository waiver")
		}
		r.ArtifactID = nil
	case ScopeTenant:
		r.ArtifactID, r.RepositoryID = nil, nil
	default:
		return invalid("scope must be artifact, repository or tenant")
	}

	if len(r.Reason) < MinReasonLength {
		return invalid("reason must be at least %d characters", MinReasonLength)
	}
	if len(r.Reason) > MaxReasonLength {
		return invalid("reason must be at most %d characters", MaxReasonLength)
	}

	if r.ExpiresAt == nil {
		return invalid("expires_at is required")
	}
	if !r.ExpiresAt.After(now) {
		return invalid("expires_at must be in the future")
	}
	if r.ExpiresAt.Sub(now) > MaxWaiverTTL {
		return invalid("a waiver may last at most %d days", int(MaxWaiverTTL.Hours()/24))
	}
	return nil
}
