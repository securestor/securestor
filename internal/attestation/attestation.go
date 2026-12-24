// Package attestation stores build provenance for artifacts: in-toto
// statements, usually SLSA provenance produced by the CI system that built
// the artifact, either bare or wrapped in a DSSE envelope. An attestation is
// accepted only when one of its subjects has the artifact's SHA-256 digest,
// so it is evidence about this exact content.
//
// Signed attestations (a DSSE envelope, or a Sigstore bundle wrapping one)
// are verified against the repository's provenance trust settings: a public
// key, or a keyless signer identity and OIDC issuer. See verify.go.
package attestation

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

// MaxBytes bounds an uploaded attestation.
const MaxBytes = 1 << 20

// Errors.
var (
	ErrInvalid  = errors.New("invalid attestation")
	ErrNotFound = errors.New("not found")
	ErrMismatch = errors.New("no attestation subject matches the artifact digest")
)

const inTotoPayloadType = "application/vnd.in-toto+json"

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Statement is the part of an in-toto statement SecureStor reads.
type Statement struct {
	Type          string          `json:"_type"`
	Subject       []Subject       `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// Subject names an artifact by digest.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type envelope struct {
	PayloadType string            `json:"payloadType"`
	Payload     string            `json:"payload"`
	Signatures  []json.RawMessage `json:"signatures"`
}

// Document formats.
const (
	FormatStatement = "statement"       // a bare in-toto statement: unsigned
	FormatDSSE      = "dsse"            // a DSSE envelope
	FormatBundle    = "sigstore-bundle" // a Sigstore bundle with a DSSE envelope
)

// Parsed is a validated attestation.
type Parsed struct {
	Statement Statement
	Format    string
	Signed    bool   // it came in a DSSE envelope with at least one signature
	BuilderID string // SLSA builder, when the predicate is SLSA provenance
	SourceURI string // source repository, when stated
	BuildType string
}

// NormalizeDigest turns "sha256:ABC…" or "ABC…" into lower-case hex.
func NormalizeDigest(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.TrimPrefix(s, "sha256:")
}

// Parse reads a DSSE envelope or a bare in-toto statement.
func Parse(data []byte) (*Parsed, error) {
	if len(data) == 0 || len(data) > MaxBytes {
		return nil, fmt.Errorf("%w: size must be 1 byte to %d bytes", ErrInvalid, MaxBytes)
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("%w: not JSON", ErrInvalid)
	}
	p := &Parsed{Format: FormatStatement}
	payload := data
	envData := []byte(nil)
	if raw, ok := probe["dsseEnvelope"]; ok {
		var mediaType string
		_ = json.Unmarshal(probe["mediaType"], &mediaType)
		if !strings.HasPrefix(mediaType, "application/vnd.dev.sigstore.bundle") {
			return nil, fmt.Errorf("%w: a document with dsseEnvelope must be a Sigstore bundle", ErrInvalid)
		}
		p.Format, envData = FormatBundle, raw
	} else if _, ok := probe["payloadType"]; ok {
		p.Format, envData = FormatDSSE, data
	}
	if envData != nil {
		var env envelope
		if err := json.Unmarshal(envData, &env); err != nil {
			return nil, fmt.Errorf("%w: malformed DSSE envelope", ErrInvalid)
		}
		if env.PayloadType != inTotoPayloadType {
			return nil, fmt.Errorf("%w: DSSE payloadType must be %s", ErrInvalid, inTotoPayloadType)
		}
		raw, err := base64.StdEncoding.DecodeString(env.Payload)
		if err != nil {
			if raw, err = base64.RawURLEncoding.DecodeString(env.Payload); err != nil {
				return nil, fmt.Errorf("%w: DSSE payload is not base64", ErrInvalid)
			}
		}
		payload = raw
		p.Signed = len(env.Signatures) > 0
	}
	if err := json.Unmarshal(payload, &p.Statement); err != nil {
		return nil, fmt.Errorf("%w: malformed in-toto statement", ErrInvalid)
	}
	st := &p.Statement
	if !strings.HasPrefix(st.Type, "https://in-toto.io/Statement/") {
		return nil, fmt.Errorf("%w: _type must be an in-toto Statement", ErrInvalid)
	}
	if st.PredicateType == "" || len(st.PredicateType) > 255 {
		return nil, fmt.Errorf("%w: predicateType is required", ErrInvalid)
	}
	if len(st.Subject) == 0 {
		return nil, fmt.Errorf("%w: at least one subject is required", ErrInvalid)
	}
	p.BuilderID, p.SourceURI, p.BuildType = slsaDetails(st.Predicate)
	return p, nil
}

// Matches reports whether a subject has the given SHA-256 digest.
func (p *Parsed) Matches(digest string) bool {
	want := NormalizeDigest(digest)
	if !hexDigest.MatchString(want) {
		return false
	}
	for _, s := range p.Statement.Subject {
		if NormalizeDigest(s.Digest["sha256"]) == want {
			return true
		}
	}
	return false
}

// slsaDetails reads builder and source from SLSA provenance v0.2 or v1.
func slsaDetails(raw json.RawMessage) (builder, source, buildType string) {
	var pred struct {
		Builder    struct{ ID string } `json:"builder"`
		BuildType  string              `json:"buildType"`
		Invocation struct {
			ConfigSource struct {
				URI string `json:"uri"`
			} `json:"configSource"`
		} `json:"invocation"`
		BuildDefinition struct {
			BuildType            string                 `json:"buildType"`
			ExternalParameters   map[string]interface{} `json:"externalParameters"`
			ResolvedDependencies []struct {
				URI string `json:"uri"`
			} `json:"resolvedDependencies"`
		} `json:"buildDefinition"`
		RunDetails struct {
			Builder struct{ ID string } `json:"builder"`
		} `json:"runDetails"`
	}
	if json.Unmarshal(raw, &pred) != nil {
		return "", "", ""
	}
	builder = first(pred.RunDetails.Builder.ID, pred.Builder.ID)
	buildType = first(pred.BuildDefinition.BuildType, pred.BuildType)
	source = pred.Invocation.ConfigSource.URI
	if source == "" {
		if wf, ok := pred.BuildDefinition.ExternalParameters["workflow"].(map[string]interface{}); ok {
			if repo, ok := wf["repository"].(string); ok {
				source = repo
			}
		}
	}
	if source == "" && len(pred.BuildDefinition.ResolvedDependencies) > 0 {
		source = pred.BuildDefinition.ResolvedDependencies[0].URI
	}
	return clip(builder, 500), clip(source, 1000), clip(buildType, 500)
}

func first(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Attestation is a stored attestation.
type Attestation struct {
	ID            uuid.UUID `json:"attestation_id"`
	ArtifactID    uuid.UUID `json:"artifact_id"`
	PredicateType string    `json:"predicate_type"`
	BuilderID     string    `json:"builder_id,omitempty"`
	SourceURI     string    `json:"source_uri,omitempty"`
	BuildType     string    `json:"build_type,omitempty"`
	Signed        bool      `json:"signed"`
	Format        string    `json:"format"`
	Digest        string    `json:"subject_digest"`

	// Signature verification against the repository's provenance trust settings
	VerificationStatus string     `json:"verification_status"`
	VerificationMethod string     `json:"verification_method,omitempty"`
	VerifiedBy         string     `json:"verified_by,omitempty"`
	VerificationError  string     `json:"verification_error,omitempty"`
	VerifiedAt         *time.Time `json:"verified_at,omitempty"`

	CreatedBy string          `json:"created_by,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	Document  json.RawMessage `json:"document,omitempty"`
}

// ErrVerification is returned when a signed attestation does not verify
// against the repository's trust settings; it is not stored.
var ErrVerification = errors.New("attestation signature does not verify")

// TrustFunc returns the provenance trust settings of a repository.
type TrustFunc func(ctx context.Context, tenantID, repositoryID uuid.UUID) (Trust, error)

// Store keeps attestations per tenant.
type Store struct {
	db       *sql.DB
	verifier Verifier
	trustFor TrustFunc
}

// NewStore creates a Store. Without SetVerification, signed attestations are
// stored as unverified.
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

// SetVerification sets how signatures are checked.
func (s *Store) SetVerification(v Verifier, trustFor TrustFunc) {
	s.verifier, s.trustFor = v, trustFor
}

// TrustConfigured reports whether the artifact's repository has provenance
// trust settings, so that only verified attestations count.
func (s *Store) TrustConfigured(ctx context.Context, tenantID, repositoryID uuid.UUID) (bool, error) {
	if s.trustFor == nil {
		return false, nil
	}
	t, err := s.trustFor(ctx, tenantID, repositoryID)
	return err == nil && t.Configured(), err
}

func (s *Store) check(ctx context.Context, tenantID, repositoryID uuid.UUID, doc []byte, p *Parsed, digest string) (Verification, error) {
	var trust Trust
	if s.trustFor != nil {
		t, err := s.trustFor(ctx, tenantID, repositoryID)
		if err != nil {
			return Verification{}, fmt.Errorf("load trust policy: %w", err)
		}
		trust = t
	}
	return Check(ctx, s.verifier, doc, p, digest, trust), nil
}

// Add validates data against the artifact's digest and stores it. The same
// document uploaded twice is stored once.
func (s *Store) Add(ctx context.Context, tenantID, artifactID uuid.UUID, data []byte, createdBy string) (*Attestation, error) {
	var checksum string
	var repositoryID uuid.UUID
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(checksum, ''), repository_id FROM artifacts WHERE artifact_id = $1 AND tenant_id = $2`,
		artifactID, tenantID).Scan(&checksum, &repositoryID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if !p.Matches(checksum) {
		return nil, ErrMismatch
	}
	v, err := s.check(ctx, tenantID, repositoryID, data, p, checksum)
	if err != nil {
		return nil, err
	}
	if v.Status == StatusFailed {
		return nil, fmt.Errorf("%w: %s", ErrVerification, v.Error)
	}
	var id uuid.UUID
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO artifact_attestations (tenant_id, artifact_id, predicate_type, builder_id, source_uri, build_type,
			signed, subject_digest, document, document_sha256, created_by, format,
			verification_status, verification_method, verified_by, verification_error, verified_at)
		VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, ''), NULLIF($6, ''), $7, $8, $9, $10, NULLIF($11, ''), $12,
			$13, NULLIF($14, ''), NULLIF($15, ''), NULLIF($16, ''), NOW())
		ON CONFLICT (artifact_id, document_sha256) DO UPDATE SET
			verification_status = EXCLUDED.verification_status, verification_method = EXCLUDED.verification_method,
			verified_by = EXCLUDED.verified_by, verification_error = EXCLUDED.verification_error,
			verified_at = EXCLUDED.verified_at
		RETURNING attestation_id`,
		tenantID, artifactID, p.Statement.PredicateType, p.BuilderID, p.SourceURI, p.BuildType,
		p.Signed, NormalizeDigest(checksum), string(data), fmt.Sprintf("%x", sha256.Sum256(data)), clip(createdBy, 255), p.Format,
		v.Status, v.Method, clip(v.SignedBy, 500), clip(v.Error, 1000)).Scan(&id)
	if err != nil {
		return nil, fmt.Errorf("store attestation: %w", err)
	}
	return s.Get(ctx, tenantID, id, false)
}

// Verify checks a stored attestation again, for example after the
// repository's trust settings changed, and records the result. Unlike Add it
// keeps an attestation that fails, marked failed.
func (s *Store) Verify(ctx context.Context, tenantID, id uuid.UUID) (*Attestation, error) {
	var doc []byte
	var digest string
	var repositoryID uuid.UUID
	err := s.db.QueryRowContext(ctx, `SELECT a.document, a.subject_digest, ar.repository_id
		FROM artifact_attestations a JOIN artifacts ar ON ar.artifact_id = a.artifact_id AND ar.tenant_id = a.tenant_id
		WHERE a.tenant_id = $1 AND a.attestation_id = $2`, tenantID, id).Scan(&doc, &digest, &repositoryID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p, err := Parse(doc)
	if err != nil {
		return nil, err
	}
	v, err := s.check(ctx, tenantID, repositoryID, doc, p, digest)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE artifact_attestations SET format = $3, verification_status = $4,
			verification_method = NULLIF($5, ''), verified_by = NULLIF($6, ''), verification_error = NULLIF($7, ''), verified_at = NOW()
		WHERE tenant_id = $1 AND attestation_id = $2`,
		tenantID, id, p.Format, v.Status, v.Method, clip(v.SignedBy, 500), clip(v.Error, 1000)); err != nil {
		return nil, err
	}
	return s.Get(ctx, tenantID, id, false)
}

const columns = `attestation_id, artifact_id, predicate_type, COALESCE(builder_id, ''), COALESCE(source_uri, ''),
	COALESCE(build_type, ''), signed, subject_digest, COALESCE(created_by, ''), created_at,
	format, verification_status, COALESCE(verification_method, ''), COALESCE(verified_by, ''),
	COALESCE(verification_error, ''), verified_at`

func scan(sc interface{ Scan(...interface{}) error }, withDoc bool) (*Attestation, error) {
	a := &Attestation{}
	var verifiedAt sql.NullTime
	dest := []interface{}{&a.ID, &a.ArtifactID, &a.PredicateType, &a.BuilderID, &a.SourceURI, &a.BuildType,
		&a.Signed, &a.Digest, &a.CreatedBy, &a.CreatedAt,
		&a.Format, &a.VerificationStatus, &a.VerificationMethod, &a.VerifiedBy, &a.VerificationError, &verifiedAt}
	var doc []byte
	if withDoc {
		dest = append(dest, &doc)
	}
	if err := sc.Scan(dest...); err != nil {
		return nil, err
	}
	if withDoc {
		a.Document = doc
	}
	if verifiedAt.Valid {
		t := verifiedAt.Time
		a.VerifiedAt = &t
	}
	return a, nil
}

// Get returns one attestation, with its document when withDoc is set.
func (s *Store) Get(ctx context.Context, tenantID, id uuid.UUID, withDoc bool) (*Attestation, error) {
	q := `SELECT ` + columns
	if withDoc {
		q += `, document`
	}
	q += ` FROM artifact_attestations WHERE tenant_id = $1 AND attestation_id = $2`
	a, err := scan(s.db.QueryRowContext(ctx, q, tenantID, id), withDoc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

// List returns an artifact's attestations, newest first.
func (s *Store) List(ctx context.Context, tenantID, artifactID uuid.UUID, withDoc bool) ([]Attestation, error) {
	q := `SELECT ` + columns
	if withDoc {
		q += `, document`
	}
	q += ` FROM artifact_attestations WHERE tenant_id = $1 AND artifact_id = $2 ORDER BY created_at DESC`
	rows, err := s.db.QueryContext(ctx, q, tenantID, artifactID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Attestation{}
	for rows.Next() {
		a, err := scan(rows, withDoc)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// VerifyRepository checks the signed attestations of a repository's
// artifacts again, for example after its trust settings changed. It returns
// how many were checked.
func (s *Store) VerifyRepository(ctx context.Context, tenantID, repositoryID uuid.UUID) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.attestation_id FROM artifact_attestations a
		JOIN artifacts ar ON ar.artifact_id = a.artifact_id AND ar.tenant_id = a.tenant_id
		WHERE a.tenant_id = $1 AND ar.repository_id = $2 AND a.signed
		ORDER BY a.created_at DESC LIMIT 1000`, tenantID, repositoryID)
	if err != nil {
		return 0, err
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for i, id := range ids {
		if _, err := s.Verify(ctx, tenantID, id); err != nil {
			return i, err
		}
	}
	return len(ids), nil
}

// Counts are an artifact's attestations by verification status.
type Counts struct {
	Total    int
	Verified int
	Failed   int
}

// Count counts an artifact's attestations.
func (s *Store) Count(ctx context.Context, tenantID, artifactID uuid.UUID) (Counts, error) {
	var c Counts
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*),
			COUNT(*) FILTER (WHERE verification_status = 'verified'),
			COUNT(*) FILTER (WHERE verification_status = 'failed')
		FROM artifact_attestations WHERE tenant_id = $1 AND artifact_id = $2`,
		tenantID, artifactID).Scan(&c.Total, &c.Verified, &c.Failed)
	return c, err
}
