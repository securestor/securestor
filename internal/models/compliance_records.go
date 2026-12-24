package models

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// LegalHoldRecord is a legal hold as listed to its tenant.
//
// A hold protects its scope from the moment it is placed until it is
// released. ReviewDate is when the hold should be looked at again; it never
// ends the hold. A release needs two people: one asks (ReleaseRequest), a
// different one confirms.
type LegalHoldRecord struct {
	HoldID         uuid.UUID  `json:"hold_id"`
	CaseNumber     string     `json:"case_number"`
	CaseName       string     `json:"case_name"`
	LegalAuthority string     `json:"legal_authority"`
	Reason         string     `json:"reason"`
	ScopeType      string     `json:"scope_type"`
	RepositoryID   *uuid.UUID `json:"repository_id,omitempty"`
	RepositoryName string     `json:"repository_name,omitempty"`
	ArtifactIDs    []string   `json:"artifact_ids,omitempty"`
	// ArtifactCount is how many artifacts the hold covers now.
	ArtifactCount  int64             `json:"artifact_count"`
	StartDate      *time.Time        `json:"start_date,omitempty"`
	ReviewDate     *time.Time        `json:"review_date,omitempty"`
	Status         string            `json:"status"`
	CreatedBy      *UserRef          `json:"created_by,omitempty"`
	ReleaseRequest *LegalHoldRelease `json:"release_request,omitempty"`
	Release        *LegalHoldRelease `json:"release,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// UserRef names a user.
type UserRef struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// LegalHoldRelease is a release asked for, or done: who, when and why.
type LegalHoldRelease struct {
	By     UserRef   `json:"by"`
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

// LegalHoldDetail is one hold with what it preserves and its audit trail.
type LegalHoldDetail struct {
	LegalHoldRecord
	// Artifacts are the artifacts the hold names, as they were when it was
	// placed (an artifact-scope hold only).
	Artifacts []LegalHoldArtifact   `json:"artifacts"`
	Audit     []LegalHoldAuditEntry `json:"audit"`
}

// LegalHoldArtifact is an artifact a hold names, recorded when it was placed.
type LegalHoldArtifact struct {
	ArtifactID   uuid.UUID  `json:"artifact_id"`
	RepositoryID *uuid.UUID `json:"repository_id,omitempty"`
	Name         string     `json:"name"`
	Version      string     `json:"version"`
	Checksum     string     `json:"checksum"`
	AddedAt      time.Time  `json:"added_at"`
}

// LegalHoldAuditEntry is one event in a hold's history.
type LegalHoldAuditEntry struct {
	Action  string          `json:"action"`
	Actor   string          `json:"actor"`
	At      time.Time       `json:"at"`
	Details json.RawMessage `json:"details,omitempty"`
}

// LegalHoldSummary is a hold that covers a given artifact.
type LegalHoldSummary struct {
	HoldID     uuid.UUID `json:"hold_id"`
	CaseNumber string    `json:"case_number"`
	Reason     string    `json:"reason"`
	ScopeType  string    `json:"scope_type"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
}

// ErasureRequest is a data erasure request as listed to its tenant. The
// ErasureRequest is a data erasure request (GDPR Art. 17, CCPA) as the
// compliance pages show it.
type ErasureRequest struct {
	RequestID        uuid.UUID  `json:"request_id"`
	RequestType      string     `json:"request_type"`
	DataSubjectID    string     `json:"data_subject_id,omitempty"`
	DataSubjectEmail string     `json:"data_subject_email,omitempty"`
	DataSubjectName  string     `json:"data_subject_name,omitempty"`
	ScopeType        string     `json:"scope_type"`
	UserID           *uuid.UUID `json:"user_id,omitempty"`
	UserName         string     `json:"user_name,omitempty"`
	IncludeUploads   bool       `json:"include_uploads"`
	ArtifactIDs      []string   `json:"artifact_ids,omitempty"`
	RepositoryID     *uuid.UUID `json:"repository_id,omitempty"`
	RepositoryName   string     `json:"repository_name,omitempty"`
	Reason           string     `json:"reason"`
	RequestSource    string     `json:"request_source,omitempty"`
	Priority         string     `json:"priority"`
	Status           string     `json:"status"`
	CreatedBy        *UserRef   `json:"created_by,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	// DueAt is when the answer is due (one month, GDPR Art. 12(3)); an
	// extension of up to two more months moves it, with a reason.
	DueAt              *time.Time          `json:"due_at,omitempty"`
	DeadlineExtension  *Extension          `json:"deadline_extension,omitempty"`
	Approval           *Decision           `json:"approval,omitempty"`
	Rejection          *Decision           `json:"rejection,omitempty"`
	Cancellation       *Decision           `json:"cancellation,omitempty"`
	ScheduledFor       *time.Time          `json:"scheduled_for,omitempty"`
	ExecutedAt         *time.Time          `json:"executed_at,omitempty"`
	ExecutedBy         string              `json:"executed_by,omitempty"`
	ArtifactsDeleted   int                 `json:"artifacts_deleted"`
	DataSizeDeleted    int64               `json:"data_size_deleted"`
	ManifestSHA256     string              `json:"manifest_sha256,omitempty"`
	ContentPurgedAt    *time.Time          `json:"content_purged_at,omitempty"`
	ContentPurgeFailed int                 `json:"content_purge_failures"`
	PersonalData       []string            `json:"personal_data_erased,omitempty"`
	Error              string              `json:"error,omitempty"`
	CertificateID      *uuid.UUID          `json:"certificate_id,omitempty"`
	Audit              []ErasureAuditEntry `json:"audit,omitempty"`
}

// Decision is who decided something about a request, when and why.
type Decision struct {
	By     UserRef   `json:"by"`
	At     time.Time `json:"at"`
	Reason string    `json:"reason,omitempty"`
}

// Extension is a deadline extension.
type Extension struct {
	By     UserRef   `json:"by"`
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

// ErasureAuditEntry is one event of a request's own trail.
type ErasureAuditEntry struct {
	Action  string          `json:"action"`
	Actor   string          `json:"actor"`
	At      time.Time       `json:"at"`
	Details json.RawMessage `json:"details,omitempty"`
}

// ErasureCertificate is the evidence issued when an erasure completes.
type ErasureCertificate struct {
	CertificateID     uuid.UUID `json:"certificate_id"`
	CertificateNumber string    `json:"certificate_number"`
	RequestID         uuid.UUID `json:"request_id"`
	IssuedAt          time.Time `json:"issued_at"`
	ArtifactsErased   int       `json:"artifacts_erased"`
	TotalSizeBytes    int64     `json:"total_size_bytes"`
	ErasureProofHash  string    `json:"erasure_proof_hash"`
	GDPRCompliant     bool      `json:"gdpr_compliant"`
	CCPACompliant     bool      `json:"ccpa_compliant"`
	CertificateData   string    `json:"certificate_data"`
}
