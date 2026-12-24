package embedded

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/artifacttypes"
	"github.com/securestor/securestor/internal/models"
)

// SignatureState is everything the artifact page shows about one artifact's
// signature.
type SignatureState struct {
	SignsBlob         bool       `json:"signs_blob"` // false: container images, signed in the registry
	RequireSignature  bool       `json:"require_signature"`
	TrustConfigured   bool       `json:"trust_configured"` // the policy names a key or a signer identity
	VerifierAvailable bool       `json:"verifier_available"`
	HasSignature      bool       `json:"has_signature"`
	SignatureKind     string     `json:"signature_kind,omitempty"` // bundle or signature
	Status            string     `json:"status"`                   // unsigned, pending, verified, invalid, error
	Method            string     `json:"method,omitempty"`
	SignedBy          string     `json:"signed_by,omitempty"`
	VerifiedAt        *time.Time `json:"verified_at,omitempty"`
	Error             string     `json:"error,omitempty"`
}

// StatusPending is shown, not stored: a signature is recorded and the scan
// that verifies it has not run yet.
const StatusPending = "pending"

func trustConfigured(p *TrustPolicy) bool {
	return strings.TrimSpace(p.CosignPublicKey) != "" ||
		(strings.TrimSpace(p.CertificateIdentity) != "" && strings.TrimSpace(p.CertificateOIDCIssuer) != "")
}

// SignatureState reports an artifact's signature against its repository's
// trust policy.
func (s *Service) SignatureState(ctx context.Context, artifact *models.Artifact) (*SignatureState, error) {
	st := &SignatureState{SignsBlob: artifacttypes.SignsBlob(artifact.Type), Status: StatusUnsigned}
	st.VerifierAvailable = s.verifier != nil && s.verifier.Available()
	policy, err := s.GetPolicy(ctx, artifact.TenantID, artifact.RepositoryID)
	if err != nil {
		return nil, err
	}
	st.RequireSignature, st.TrustConfigured = policy.RequireSignature, trustConfigured(policy)
	if !st.SignsBlob {
		return st, nil
	}
	var status string
	var method, by, verr sql.NullString
	var verified sql.NullTime
	var raw []byte
	err = s.db.QueryRowContext(ctx, `SELECT signature_status, signature_method, signed_by, verified_at, verification_error, signature_material
		FROM embedded_artifact_metadata WHERE artifact_id = $1 AND tenant_id = $2`, artifact.ID, artifact.TenantID).
		Scan(&status, &method, &by, &verified, &verr, &raw)
	if err == sql.ErrNoRows {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	st.Status, st.Method, st.SignedBy, st.Error = status, method.String, by.String, verr.String
	if verified.Valid {
		st.VerifiedAt = &verified.Time
	}
	if len(raw) > 0 && string(raw) != "null" {
		var m SignatureMaterial
		if json.Unmarshal(raw, &m) == nil {
			st.HasSignature = true
			st.SignatureKind = "signature"
			if len(m.Bundle) > 0 {
				st.SignatureKind = "bundle"
			}
		}
	}
	// Stored and not yet checked: StoreSignature resets the status.
	if st.HasSignature && st.Status == StatusUnsigned && st.VerifiedAt == nil {
		st.Status = StatusPending
	}
	if st.Status == StatusUnsigned {
		st.Method, st.Error = "", ""
	}
	return st, nil
}

// RepositorySigning is one repository's line in the signing overview.
type RepositorySigning struct {
	RepositoryID     uuid.UUID `json:"repository_id"`
	Name             string    `json:"name"`
	Type             string    `json:"type"`
	RequireSignature bool      `json:"require_signature"`
	TrustConfigured  bool      `json:"trust_configured"`
	Artifacts        int       `json:"artifacts"`
	Verified         int       `json:"verified"`
	Invalid          int       `json:"invalid"`
	Errors           int       `json:"errors"`
	Pending          int       `json:"pending"`
	Unsigned         int       `json:"unsigned"`
}

// SigningAttention is an artifact someone should look at.
type SigningAttention struct {
	ArtifactID     uuid.UUID  `json:"artifact_id"`
	Name           string     `json:"name"`
	Version        string     `json:"version"`
	RepositoryID   uuid.UUID  `json:"repository_id"`
	RepositoryName string     `json:"repository_name"`
	Status         string     `json:"status"`
	Error          string     `json:"error,omitempty"`
	Required       bool       `json:"required"`
	VerifiedAt     *time.Time `json:"verified_at,omitempty"`
	UploadedAt     time.Time  `json:"uploaded_at"`
}

// SigningOverview is the tenant-wide picture.
type SigningOverview struct {
	GeneratedAt       time.Time           `json:"generated_at"`
	VerifierAvailable bool                `json:"verifier_available"`
	Totals            RepositorySigning   `json:"totals"`
	Repositories      []RepositorySigning `json:"repositories"`
	Attention         []SigningAttention  `json:"attention"`
	AttentionLimit    int                 `json:"attention_limit"`
}

// SigningOverview counts, per repository of the tenant, how its file
// artifacts stand against the trust policy, and lists the newest artifacts
// that need attention: a signature that failed or could not be checked, or
// none where the repository requires one. Container images are left out:
// they carry their signatures in the registry.
func (s *Service) SigningOverview(ctx context.Context, tenantID uuid.UUID, attentionLimit int) (*SigningOverview, error) {
	if attentionLimit <= 0 || attentionLimit > 200 {
		attentionLimit = 50
	}
	out := &SigningOverview{GeneratedAt: time.Now().UTC(), AttentionLimit: attentionLimit,
		VerifierAvailable: s.verifier != nil && s.verifier.Available(),
		Repositories:      []RepositorySigning{}, Attention: []SigningAttention{}}

	rows, err := s.db.QueryContext(ctx, `
		SELECT r.repository_id, r.name, r.type,
		       COALESCE(p.require_signature, false),
		       COALESCE(NULLIF(btrim(p.cosign_public_key), ''), NULLIF(btrim(p.certificate_identity), '') || NULLIF(btrim(p.certificate_oidc_issuer), '')) IS NOT NULL,
		       count(a.artifact_id),
		       count(a.artifact_id) FILTER (WHERE m.signature_status = 'verified'),
		       count(a.artifact_id) FILTER (WHERE m.signature_status = 'invalid'),
		       count(a.artifact_id) FILTER (WHERE m.signature_status = 'error'),
		       count(a.artifact_id) FILTER (WHERE m.signature_status = 'unsigned' AND m.signature_material IS NOT NULL AND m.verified_at IS NULL),
		       count(a.artifact_id) FILTER (WHERE COALESCE(m.signature_status, 'unsigned') = 'unsigned'
		                                   AND NOT (m.signature_material IS NOT NULL AND m.verified_at IS NULL))
		FROM repositories r
		LEFT JOIN embedded_trust_policies p ON p.repository_id = r.repository_id AND p.tenant_id = r.tenant_id
		LEFT JOIN artifacts a ON a.repository_id = r.repository_id AND a.tenant_id = r.tenant_id AND a.type <> 'docker'
		LEFT JOIN embedded_artifact_metadata m ON m.artifact_id = a.artifact_id AND m.tenant_id = a.tenant_id
		WHERE r.tenant_id = $1 AND r.type <> 'docker'
		GROUP BY r.repository_id, r.name, r.type, p.require_signature, p.cosign_public_key, p.certificate_identity, p.certificate_oidc_issuer
		HAVING count(a.artifact_id) > 0 OR COALESCE(p.require_signature, false)
		ORDER BY r.name`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("signing overview: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var r RepositorySigning
		if err := rows.Scan(&r.RepositoryID, &r.Name, &r.Type, &r.RequireSignature, &r.TrustConfigured,
			&r.Artifacts, &r.Verified, &r.Invalid, &r.Errors, &r.Pending, &r.Unsigned); err != nil {
			return nil, err
		}
		out.Repositories = append(out.Repositories, r)
		t := &out.Totals
		t.Artifacts += r.Artifacts
		t.Verified += r.Verified
		t.Invalid += r.Invalid
		t.Errors += r.Errors
		t.Pending += r.Pending
		t.Unsigned += r.Unsigned
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = s.db.QueryContext(ctx, `
		SELECT a.artifact_id, a.name, a.version, r.repository_id, r.name,
		       COALESCE(m.signature_status, 'unsigned'), COALESCE(m.verification_error, ''),
		       COALESCE(p.require_signature, false), m.verified_at, COALESCE(a.uploaded_at, a.created_at)
		FROM artifacts a
		JOIN repositories r ON r.repository_id = a.repository_id AND r.tenant_id = a.tenant_id
		LEFT JOIN embedded_trust_policies p ON p.repository_id = a.repository_id AND p.tenant_id = a.tenant_id
		LEFT JOIN embedded_artifact_metadata m ON m.artifact_id = a.artifact_id AND m.tenant_id = a.tenant_id
		WHERE a.tenant_id = $1 AND a.type <> 'docker'
		  AND (m.signature_status IN ('invalid', 'error')
		       OR (COALESCE(p.require_signature, false) AND COALESCE(m.signature_status, 'unsigned') = 'unsigned'
		           AND NOT (m.signature_material IS NOT NULL AND m.verified_at IS NULL)))
		ORDER BY COALESCE(m.verified_at, a.uploaded_at, a.created_at) DESC
		LIMIT $2`, tenantID, attentionLimit)
	if err != nil {
		return nil, fmt.Errorf("signing attention: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var a SigningAttention
		var verified sql.NullTime
		if err := rows.Scan(&a.ArtifactID, &a.Name, &a.Version, &a.RepositoryID, &a.RepositoryName,
			&a.Status, &a.Error, &a.Required, &verified, &a.UploadedAt); err != nil {
			return nil, err
		}
		if verified.Valid {
			a.VerifiedAt = &verified.Time
		}
		out.Attention = append(out.Attention, a)
	}
	return out, rows.Err()
}
