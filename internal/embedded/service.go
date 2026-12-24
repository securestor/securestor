package embedded

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/artifacttypes"
	"github.com/securestor/securestor/internal/attestation"
	"github.com/securestor/securestor/internal/models"
)

// Signature states stored in embedded_artifact_metadata.signature_status.
const (
	StatusUnsigned = "unsigned"
	StatusVerified = "verified"
	StatusInvalid  = "invalid"
	StatusError    = "error"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrInvalidInput = errors.New("invalid input")
)

// Service holds embedded-repository business logic: hardware metadata, Cosign trust
// policy, signature verification and OTA rollouts.
type Service struct {
	db         *sql.DB
	verifier   SignatureVerifier
	onVerified func(ctx context.Context, artifact *models.Artifact, o VerifyOutcome)
}

// VerifyOutcome is the result of checking an artifact's signature, as told to
// the OnVerified hook.
type VerifyOutcome struct {
	Status         string // unsigned, verified, invalid, error
	Method         string
	SignedBy       string
	Error          string
	Required       bool   // the repository's trust policy requires a signature
	MaterialDigest string // SHA-256 of the stored signature material; "" when none
}

// OnVerified registers a function called after every signature check that
// was recorded (for example to notify people of a failure).
func (s *Service) OnVerified(fn func(ctx context.Context, artifact *models.Artifact, o VerifyOutcome)) {
	s.onVerified = fn
}

// NewService creates a Service. verifier may be nil, in which case signatures cannot be verified.
func NewService(db *sql.DB, verifier SignatureVerifier) *Service {
	return &Service{db: db, verifier: verifier}
}

// Metadata is the hardware and signature information for one artifact.
type Metadata struct {
	ArtifactID        uuid.UUID              `json:"artifact_id"`
	ArtifactType      string                 `json:"artifact_type"`
	HWTarget          string                 `json:"hw_target,omitempty"`
	SoC               string                 `json:"soc,omitempty"`
	Board             string                 `json:"board,omitempty"`
	HWRevision        string                 `json:"hw_revision,omitempty"`
	MinVersion        string                 `json:"min_version,omitempty"`
	SBOMRef           string                 `json:"sbom_ref,omitempty"`
	SignatureStatus   string                 `json:"signature_status"`
	SignatureMethod   string                 `json:"signature_method,omitempty"`
	SignedBy          string                 `json:"signed_by,omitempty"`
	VerifiedAt        *time.Time             `json:"verified_at,omitempty"`
	VerificationError string                 `json:"verification_error,omitempty"`
	Extra             map[string]interface{} `json:"extra,omitempty"`
}

// MetadataInput is the writable subset of Metadata.
type MetadataInput struct {
	HWTarget   string                 `json:"hw_target"`
	SoC        string                 `json:"soc"`
	Board      string                 `json:"board"`
	HWRevision string                 `json:"hw_revision"`
	MinVersion string                 `json:"min_version"`
	SBOMRef    string                 `json:"sbom_ref"`
	Extra      map[string]interface{} `json:"extra"`
}

func (in *MetadataInput) validate() error {
	for name, v := range map[string]string{"hw_target": in.HWTarget, "soc": in.SoC, "board": in.Board, "hw_revision": in.HWRevision} {
		if len(v) > 100 {
			return fmt.Errorf("%w: %s exceeds 100 characters", ErrInvalidInput, name)
		}
	}
	if in.MinVersion != "" && !IsValidVersion(in.MinVersion) {
		return fmt.Errorf("%w: min_version is not a valid version", ErrInvalidInput)
	}
	if len(in.SBOMRef) > 2048 {
		return fmt.Errorf("%w: sbom_ref is too long", ErrInvalidInput)
	}
	return nil
}

// TrustPolicy is the per-repository signing and rollout policy.
type TrustPolicy struct {
	RepositoryID          uuid.UUID `json:"repository_id"`
	RequireSignature      bool      `json:"require_signature"`
	RequireSBOM           bool      `json:"require_sbom"`
	CosignPublicKey       string    `json:"cosign_public_key,omitempty"`
	CertificateIdentity   string    `json:"certificate_identity,omitempty"`
	CertificateOIDCIssuer string    `json:"certificate_oidc_issuer,omitempty"`
	IgnoreTlog            bool      `json:"ignore_tlog"`
	EnforceAntiDowngrade  bool      `json:"enforce_anti_downgrade"`
	AutoHaltFailurePct    int       `json:"auto_halt_failure_pct"`
	AutoHaltMinReports    int       `json:"auto_halt_min_reports"`

	// Who may sign build provenance for this repository's artifacts: a public
	// key, or a keyless signer identity with its OIDC issuer (for example a CI
	// workflow). With either set, only provenance that verifies counts.
	ProvenancePublicKey  string `json:"provenance_public_key,omitempty"`
	ProvenanceIdentity   string `json:"provenance_identity,omitempty"`
	ProvenanceOIDCIssuer string `json:"provenance_oidc_issuer,omitempty"`
	// ProvenancePQPublicKey is an ML-DSA-65 key. When set, provenance must
	// also carry a co-signature by it (hybrid, post-quantum).
	ProvenancePQPublicKey string `json:"provenance_pq_public_key,omitempty"`
}

// DefaultPolicy is used when a repository has no stored policy.
func DefaultPolicy(repositoryID uuid.UUID) *TrustPolicy {
	return &TrustPolicy{RepositoryID: repositoryID, EnforceAntiDowngrade: true, AutoHaltFailurePct: 10, AutoHaltMinReports: 5}
}

func (p *TrustPolicy) validate() error {
	if p.AutoHaltFailurePct < 1 || p.AutoHaltFailurePct > 100 {
		return fmt.Errorf("%w: auto_halt_failure_pct must be 1-100", ErrInvalidInput)
	}
	if p.AutoHaltMinReports < 1 {
		return fmt.Errorf("%w: auto_halt_min_reports must be at least 1", ErrInvalidInput)
	}
	keyed := strings.TrimSpace(p.CosignPublicKey) != ""
	keyless := p.CertificateIdentity != "" || p.CertificateOIDCIssuer != ""
	if keyless && (p.CertificateIdentity == "" || p.CertificateOIDCIssuer == "") {
		return fmt.Errorf("%w: certificate_identity and certificate_oidc_issuer must be set together", ErrInvalidInput)
	}
	if keyed && !strings.Contains(p.CosignPublicKey, "BEGIN PUBLIC KEY") {
		return fmt.Errorf("%w: cosign_public_key must be a PEM public key", ErrInvalidInput)
	}
	if p.RequireSignature && !keyed && !keyless {
		return fmt.Errorf("%w: require_signature needs a public key or a certificate identity and issuer", ErrInvalidInput)
	}
	if len(p.CosignPublicKey) > 16384 || len(p.CertificateIdentity) > 512 || len(p.CertificateOIDCIssuer) > 512 {
		return fmt.Errorf("%w: policy value too long", ErrInvalidInput)
	}
	p.ProvenancePublicKey = strings.TrimSpace(p.ProvenancePublicKey)
	p.ProvenanceIdentity = strings.TrimSpace(p.ProvenanceIdentity)
	p.ProvenanceOIDCIssuer = strings.TrimSpace(p.ProvenanceOIDCIssuer)
	p.ProvenancePQPublicKey = strings.TrimSpace(p.ProvenancePQPublicKey)
	if len(p.ProvenancePQPublicKey) > 16384 {
		return fmt.Errorf("%w: policy value too long", ErrInvalidInput)
	}
	if len(p.ProvenancePublicKey) > 16384 || len(p.ProvenanceIdentity) > 500 || len(p.ProvenanceOIDCIssuer) > 500 {
		return fmt.Errorf("%w: policy value too long", ErrInvalidInput)
	}
	if err := p.ProvenanceTrust().Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return nil
}

// ProvenanceTrust is the policy's trust settings for build provenance.
func (p *TrustPolicy) ProvenanceTrust() attestation.Trust {
	return attestation.Trust{
		PublicKey: p.ProvenancePublicKey, Identity: p.ProvenanceIdentity,
		OIDCIssuer: p.ProvenanceOIDCIssuer, IgnoreTlog: p.IgnoreTlog,
		PQPublicKey: p.ProvenancePQPublicKey,
	}
}

// GetPolicy returns the repository policy, or the default if none is stored.
func (s *Service) GetPolicy(ctx context.Context, tenantID, repositoryID uuid.UUID) (*TrustPolicy, error) {
	p := DefaultPolicy(repositoryID)
	var key, ident, issuer, provKey, provIdent, provIssuer, provPQ sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT require_signature, require_sbom, cosign_public_key, certificate_identity, certificate_oidc_issuer,
		       ignore_tlog, enforce_anti_downgrade, auto_halt_failure_pct, auto_halt_min_reports,
		       provenance_public_key, provenance_identity, provenance_oidc_issuer, provenance_pq_public_key
		FROM embedded_trust_policies WHERE repository_id = $1 AND tenant_id = $2`, repositoryID, tenantID).
		Scan(&p.RequireSignature, &p.RequireSBOM, &key, &ident, &issuer, &p.IgnoreTlog, &p.EnforceAntiDowngrade, &p.AutoHaltFailurePct, &p.AutoHaltMinReports,
			&provKey, &provIdent, &provIssuer, &provPQ)
	if err == sql.ErrNoRows {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	p.CosignPublicKey, p.CertificateIdentity, p.CertificateOIDCIssuer = key.String, ident.String, issuer.String
	p.ProvenancePublicKey, p.ProvenanceIdentity, p.ProvenanceOIDCIssuer = provKey.String, provIdent.String, provIssuer.String
	p.ProvenancePQPublicKey = provPQ.String
	return p, nil
}

// repositoryOwnedBy verifies the repository belongs to the tenant and returns its type.
func (s *Service) repositoryOwnedBy(ctx context.Context, tenantID, repositoryID uuid.UUID) (string, error) {
	var repoType string
	err := s.db.QueryRowContext(ctx, `SELECT type FROM repositories WHERE repository_id = $1 AND tenant_id = $2`, repositoryID, tenantID).Scan(&repoType)
	if err == sql.ErrNoRows {
		return "", ErrNotFound
	}
	return repoType, err
}

// UpsertPolicy stores the repository policy. The repository must be an embedded type.
func (s *Service) UpsertPolicy(ctx context.Context, tenantID uuid.UUID, p *TrustPolicy) error {
	if err := p.validate(); err != nil {
		return err
	}
	repoType, err := s.repositoryOwnedBy(ctx, tenantID, p.RepositoryID)
	if err != nil {
		return err
	}
	// Trust policies apply to every format. Container images carry their
	// signatures in the registry, so a blob signature cannot be required there.
	if p.RequireSignature && !artifacttypes.SignsBlob(repoType) {
		return fmt.Errorf("%w: repository type %q is signed in the registry; verify image signatures with cosign in the pipeline instead of require_signature", ErrInvalidInput, repoType)
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO embedded_trust_policies (repository_id, tenant_id, require_signature, require_sbom, cosign_public_key,
			certificate_identity, certificate_oidc_issuer, ignore_tlog, enforce_anti_downgrade,
			auto_halt_failure_pct, auto_halt_min_reports, provenance_public_key, provenance_identity, provenance_oidc_issuer,
			provenance_pq_public_key)
		VALUES ($1,$2,$3,$4,NULLIF($5,''),NULLIF($6,''),NULLIF($7,''),$8,$9,$10,$11,NULLIF($12,''),NULLIF($13,''),NULLIF($14,''),NULLIF($15,''))
		ON CONFLICT (repository_id) DO UPDATE SET
			provenance_public_key = EXCLUDED.provenance_public_key, provenance_identity = EXCLUDED.provenance_identity,
			provenance_oidc_issuer = EXCLUDED.provenance_oidc_issuer, provenance_pq_public_key = EXCLUDED.provenance_pq_public_key,
			require_signature = EXCLUDED.require_signature, require_sbom = EXCLUDED.require_sbom,
			cosign_public_key = EXCLUDED.cosign_public_key,
			certificate_identity = EXCLUDED.certificate_identity, certificate_oidc_issuer = EXCLUDED.certificate_oidc_issuer,
			ignore_tlog = EXCLUDED.ignore_tlog, enforce_anti_downgrade = EXCLUDED.enforce_anti_downgrade,
			auto_halt_failure_pct = EXCLUDED.auto_halt_failure_pct, auto_halt_min_reports = EXCLUDED.auto_halt_min_reports,
			updated_at = CURRENT_TIMESTAMP`,
		p.RepositoryID, tenantID, p.RequireSignature, p.RequireSBOM, p.CosignPublicKey, p.CertificateIdentity, p.CertificateOIDCIssuer,
		p.IgnoreTlog, p.EnforceAntiDowngrade, p.AutoHaltFailurePct, p.AutoHaltMinReports,
		p.ProvenancePublicKey, p.ProvenanceIdentity, p.ProvenanceOIDCIssuer, p.ProvenancePQPublicKey)
	return err
}

// GetMetadata returns hardware and signature metadata for an artifact in the tenant.
func (s *Service) GetMetadata(ctx context.Context, tenantID, artifactID uuid.UUID) (*Metadata, error) {
	m := &Metadata{ArtifactID: artifactID}
	var hw, soc, board, rev, minV, sbom, method, signer, verr sql.NullString
	var verifiedAt sql.NullTime
	var extra []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT artifact_type, hw_target, soc, board, hw_revision, min_version, sbom_ref, signature_status,
		       signature_method, signed_by, verified_at, verification_error, extra
		FROM embedded_artifact_metadata WHERE artifact_id = $1 AND tenant_id = $2`, artifactID, tenantID).
		Scan(&m.ArtifactType, &hw, &soc, &board, &rev, &minV, &sbom, &m.SignatureStatus, &method, &signer, &verifiedAt, &verr, &extra)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	m.HWTarget, m.SoC, m.Board, m.HWRevision = hw.String, soc.String, board.String, rev.String
	m.MinVersion, m.SBOMRef, m.SignatureMethod, m.SignedBy, m.VerificationError = minV.String, sbom.String, method.String, signer.String, verr.String
	if verifiedAt.Valid {
		m.VerifiedAt = &verifiedAt.Time
	}
	if len(extra) > 0 {
		_ = json.Unmarshal(extra, &m.Extra)
	}
	return m, nil
}

// artifactRef loads the minimal artifact facts needed here, scoped to the tenant.
func (s *Service) artifactRef(ctx context.Context, tenantID, artifactID uuid.UUID) (repoID uuid.UUID, artType, version string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT repository_id, type, version FROM artifacts WHERE artifact_id = $1 AND tenant_id = $2`,
		artifactID, tenantID).Scan(&repoID, &artType, &version)
	if err == sql.ErrNoRows {
		err = ErrNotFound
	}
	return
}

// UpsertMetadata creates or updates hardware metadata for an embedded artifact.
func (s *Service) UpsertMetadata(ctx context.Context, tenantID, artifactID uuid.UUID, in *MetadataInput) (*Metadata, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	repoID, artType, _, err := s.artifactRef(ctx, tenantID, artifactID)
	if err != nil {
		return nil, err
	}
	if !artifacttypes.IsEmbedded(artType) {
		return nil, fmt.Errorf("%w: artifact type %q is not an embedded type", ErrInvalidInput, artType)
	}
	extra, _ := json.Marshal(in.Extra)
	if in.Extra == nil {
		extra = []byte("{}")
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO embedded_artifact_metadata (artifact_id, tenant_id, repository_id, artifact_type, hw_target, soc, board,
			hw_revision, min_version, sbom_ref, extra)
		VALUES ($1,$2,$3,$4,NULLIF($5,''),NULLIF($6,''),NULLIF($7,''),NULLIF($8,''),NULLIF($9,''),NULLIF($10,''),$11)
		ON CONFLICT (artifact_id) DO UPDATE SET
			hw_target = EXCLUDED.hw_target, soc = EXCLUDED.soc, board = EXCLUDED.board, hw_revision = EXCLUDED.hw_revision,
			min_version = EXCLUDED.min_version, sbom_ref = EXCLUDED.sbom_ref, extra = EXCLUDED.extra, updated_at = CURRENT_TIMESTAMP`,
		artifactID, tenantID, repoID, artType, in.HWTarget, in.SoC, in.Board, in.HWRevision, in.MinVersion, in.SBOMRef, extra)
	if err != nil {
		return nil, err
	}
	return s.GetMetadata(ctx, tenantID, artifactID)
}

// StoreSignature saves the publisher's Cosign material for later verification. The status
// resets to unsigned until the artifact is verified.
func (s *Service) StoreSignature(ctx context.Context, tenantID, artifactID uuid.UUID, material *SignatureMaterial) error {
	if err := material.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	repoID, artType, _, err := s.artifactRef(ctx, tenantID, artifactID)
	if err != nil {
		return err
	}
	if !artifacttypes.SignsBlob(artType) {
		return fmt.Errorf("%w: artifact type %q does not support signatures", ErrInvalidInput, artType)
	}
	raw, _ := json.Marshal(material)
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO embedded_artifact_metadata (artifact_id, tenant_id, repository_id, artifact_type, signature_material)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (artifact_id) DO UPDATE SET signature_material = EXCLUDED.signature_material,
			signature_status = 'unsigned', signed_by = NULL, verified_at = NULL, verification_error = NULL,
			updated_at = CURRENT_TIMESTAMP`, artifactID, tenantID, repoID, artType, raw)
	return err
}

// VerifyFile verifies the artifact at path against its stored signature and records the result.
// It is called by the scan pipeline (which already holds the decrypted file) and by re-verification.
func (s *Service) VerifyFile(ctx context.Context, artifact *models.Artifact, path string) (*VerifyResult, error) {
	if !artifacttypes.SignsBlob(artifact.Type) {
		return nil, nil
	}
	policy, err := s.GetPolicy(ctx, artifact.TenantID, artifact.RepositoryID)
	if err != nil {
		return nil, err
	}

	var raw []byte
	err = s.db.QueryRowContext(ctx, `SELECT signature_material FROM embedded_artifact_metadata WHERE artifact_id = $1 AND tenant_id = $2`,
		artifact.ID, artifact.TenantID).Scan(&raw)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}

	result := &VerifyResult{Method: "none", Error: "no signature uploaded"}
	status := StatusUnsigned
	switch {
	case len(raw) == 0:
	case s.verifier == nil:
		result, status = &VerifyResult{Method: "cosign", Error: "no signature verifier configured"}, StatusError
	default:
		var material SignatureMaterial
		if err := json.Unmarshal(raw, &material); err != nil {
			result, status = &VerifyResult{Method: "cosign", Error: "stored signature is corrupt"}, StatusError
			break
		}
		result = s.verifier.Verify(ctx, path, &material, &VerifyPolicy{
			PublicKey: policy.CosignPublicKey, Identity: policy.CertificateIdentity,
			OIDCIssuer: policy.CertificateOIDCIssuer, IgnoreTlog: policy.IgnoreTlog,
		})
		switch {
		case result.Verified:
			status = StatusVerified
		case strings.Contains(result.Error, "binary not found") || strings.Contains(result.Error, "trust policy has neither"):
			status = StatusError
		default:
			status = StatusInvalid
		}
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO embedded_artifact_metadata (artifact_id, tenant_id, repository_id, artifact_type, signature_status,
			signature_method, signed_by, verified_at, verification_error)
		VALUES ($1,$2,$3,$4,$5,NULLIF($6,''),NULLIF($7,''),CURRENT_TIMESTAMP,NULLIF($8,''))
		ON CONFLICT (artifact_id) DO UPDATE SET signature_status = EXCLUDED.signature_status,
			signature_method = EXCLUDED.signature_method, signed_by = EXCLUDED.signed_by,
			verified_at = EXCLUDED.verified_at, verification_error = EXCLUDED.verification_error,
			updated_at = CURRENT_TIMESTAMP`,
		artifact.ID, artifact.TenantID, artifact.RepositoryID, artifact.Type, status, result.Method, result.SignedBy, result.Error)
	if err == nil && s.onVerified != nil {
		o := VerifyOutcome{Status: status, Method: result.Method, SignedBy: result.SignedBy, Error: result.Error, Required: policy.RequireSignature}
		if len(raw) > 0 {
			sum := sha256.Sum256(raw)
			o.MaterialDigest = hex.EncodeToString(sum[:])
		}
		s.onVerified(ctx, artifact, o)
	}
	return result, err
}

// CheckDownload enforces the repository trust policy: when a signature is required, only
// artifacts whose signature verified are served, and when an SBOM is required, only
// artifacts that have one.
func (s *Service) CheckDownload(ctx context.Context, artifact *models.Artifact) error {
	if artifact == nil {
		return nil
	}
	policy, err := s.GetPolicy(ctx, artifact.TenantID, artifact.RepositoryID)
	if err != nil {
		return fmt.Errorf("failed to evaluate trust policy: %w", err)
	}
	if err := s.requireVerified(ctx, artifact.TenantID, artifact.ID, policy); err != nil {
		return wrapPolicyError(err)
	}
	if err := s.requireSBOM(ctx, artifact.TenantID, artifact.ID, policy); err != nil {
		return wrapPolicyError(err)
	}
	return nil
}

// TrustStatus is what the repository trust policy requires of an artifact and
// what the artifact has.
type TrustStatus struct {
	RequireSignature bool   `json:"require_signature"`
	SignatureStatus  string `json:"signature_status"` // unsigned, verified, invalid, error
	SignatureMethod  string `json:"signature_method,omitempty"`
	SignedBy         string `json:"signed_by,omitempty"`
	RequireSBOM      bool   `json:"require_sbom"`
	HasSBOM          bool   `json:"has_sbom"`           // an uploaded or extracted SBOM
	HasGeneratedSBOM bool   `json:"has_generated_sbom"` // generated by SecureStor during a scan
}

// TrustStatus reports an artifact's signature and SBOM against its repository policy.
func (s *Service) TrustStatus(ctx context.Context, artifact *models.Artifact) (*TrustStatus, error) {
	policy, err := s.GetPolicy(ctx, artifact.TenantID, artifact.RepositoryID)
	if err != nil {
		return nil, err
	}
	st := &TrustStatus{RequireSignature: policy.RequireSignature, RequireSBOM: policy.RequireSBOM, SignatureStatus: StatusUnsigned}
	var method, by sql.NullString
	err = s.db.QueryRowContext(ctx, `SELECT signature_status, signature_method, signed_by FROM embedded_artifact_metadata
		WHERE artifact_id = $1 AND tenant_id = $2`, artifact.ID, artifact.TenantID).Scan(&st.SignatureStatus, &method, &by)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	st.SignatureMethod, st.SignedBy = method.String, by.String
	if st.HasSBOM, err = s.hasSBOM(ctx, artifact.TenantID, artifact.ID); err != nil {
		return nil, err
	}
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM artifact_sboms WHERE artifact_id = $1 AND tenant_id = $2 AND source = $3)`,
		artifact.ID, artifact.TenantID, SBOMSourceGenerated).Scan(&st.HasGeneratedSBOM)
	return st, err
}

// wrapPolicyError keeps policy violations intact and marks anything else as an evaluation failure.
func wrapPolicyError(err error) error {
	var pv *PolicyViolationError
	if errors.As(err, &pv) {
		return err
	}
	return fmt.Errorf("failed to evaluate trust policy: %w", err)
}

// PolicyViolationError is returned when a trust policy blocks an operation.
type PolicyViolationError struct{ Reason string }

func (e *PolicyViolationError) Error() string { return e.Reason }
