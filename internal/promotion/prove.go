package promotion

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/promotion/proof"
)

// prove signs and stores the proof of a promotion that entered its stage, in the
// promotion's own transaction. The caller holds the project's lock, so the build's proofs form a chain.
func (e *Engine) prove(ctx context.Context, tx *sql.Tx, tenantID, pid uuid.UUID, st *Stage) error {
	if e.Signer == nil {
		return nil
	}
	p, err := scanPromotion(tx.QueryRowContext(ctx, `SELECT `+promotionColumns+promotionFrom+
		` WHERE p.tenant_id = $1 AND p.promotion_id = $2`, tenantID, pid))
	if err != nil {
		return fmt.Errorf("prove promotion: %w", err)
	}
	subjects, err := proofSubjects(ctx, tx, p.Build.ID)
	if err != nil {
		return err
	}
	if len(subjects) == 0 {
		slog.Warn("promotion has no proof: an artifact has no SHA-256 checksum, or none is left", "component", "promotion", "promotion_id", pid)
		return nil
	}
	approvals, err := loadApprovals(ctx, tx, []uuid.UUID{pid})
	if err != nil {
		return err
	}
	var previous sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT f.sha256 FROM promotions p JOIN promotion_proofs f ON f.promotion_id = p.promotion_id
		WHERE p.tenant_id = $1 AND p.build_id = $2 ORDER BY p.decided_at DESC LIMIT 1`, tenantID, p.Build.ID).Scan(&previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	in := proof.Promotion{ID: p.ID, TenantID: tenantID, Lifecycle: p.Lifecycle, Stage: p.Stage, Kind: p.Kind,
		Build:  proof.Build{Name: p.Build.Name, Number: p.Build.Number, Version: p.Build.Version},
		Checks: []proof.Check{}, Previous: previous.String}
	for _, c := range p.Checks {
		if c.Status == CheckRecorded { // no condition of the stage
			continue
		}
		in.Checks = append(in.Checks, proof.Check{Name: c.Name, Status: c.Status})
	}
	for _, a := range approvals[pid] {
		if a.Decision == "approve" {
			in.Approvals++
		}
	}
	doc, err := proof.Sign(e.Signer, in, proof.Gate{Upstream: st.Upstream, UpstreamMode: st.UpstreamMode, Requirements: st.Requirements,
		MinSoakSeconds: st.MinSoakSeconds, Approvals: st.Approvals, SeparateDuties: st.SeparateDuties}, subjects, *p.DecidedAt)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO promotion_proofs (promotion_id, tenant_id, document, sha256, key_id) VALUES ($1, $2, $3, $4, $5)`,
		pid, tenantID, string(doc), proof.Digest(doc), e.Signer.KeyID())
	return err
}

// proofSubjects lists the build's artifacts. None when one of them has no SHA-256
// checksum: a proof never leaves out part of a build without saying so.
func proofSubjects(ctx context.Context, q querier, buildID uuid.UUID) ([]proof.Subject, error) {
	rows, err := q.QueryContext(ctx, `SELECT a.name, COALESCE(a.version, ''), COALESCE(ba.checksum, a.checksum, '')
		FROM build_artifacts ba JOIN artifacts a ON a.artifact_id = ba.artifact_id
		WHERE ba.build_id = $1 ORDER BY a.name, a.version, a.artifact_id`, buildID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []proof.Subject
	for rows.Next() {
		var name, version, sum string
		if err := rows.Scan(&name, &version, &sum); err != nil {
			return nil, err
		}
		sum = strings.ToLower(strings.TrimPrefix(sum, "sha256:"))
		if raw, err := hex.DecodeString(sum); err != nil || len(raw) != 32 {
			return nil, nil
		}
		if version != "" {
			name += "@" + version
		}
		out = append(out, proof.Subject{Name: name, Digest: map[string]string{"sha256": sum}})
	}
	return out, rows.Err()
}

// ProofKeys are the public keys that verify proofs, the current one first.
func (e *Engine) ProofKeys() []ed25519.PublicKey {
	if e.Signer == nil {
		return nil
	}
	return append([]ed25519.PublicKey{e.Signer.PublicKey()}, e.EarlierKeys...)
}

// Proof returns the signed proof of a promotion.
func (s *Store) Proof(ctx context.Context, tenantID, pid uuid.UUID) ([]byte, error) {
	var doc string
	err := s.DB.QueryRowContext(ctx, `SELECT document FROM promotion_proofs WHERE tenant_id = $1 AND promotion_id = $2`, tenantID, pid).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: this promotion has no proof (only a build that entered a stage has one, from version 36 of the database on)", ErrNotFound)
	}
	return []byte(doc), err
}

// StageRecord is a stage a build is in, as the evidence shows it.
type StageRecord struct {
	Lifecycle   string     `json:"lifecycle"`
	Stage       string     `json:"stage"`
	EnteredAt   time.Time  `json:"entered_at"`
	Current     bool       `json:"current"` // the project's current build in the stage
	AtRiskSince *time.Time `json:"at_risk_since,omitempty"`
	Problems    []Check    `json:"problems,omitempty"`
	CheckedAt   *time.Time `json:"checked_at,omitempty"` // when its policy was last checked again
}

// BuildStages lists the stages a build is in now. A withdrawn build is in none of
// the stages it was withdrawn from.
func (s *Store) BuildStages(ctx context.Context, tenantID, buildID uuid.UUID) ([]StageRecord, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT l.name, st.name, bs.entered_at, c.build_id IS NOT NULL, k.at_risk_since, COALESCE(k.problems, '[]'), k.checked_at
		FROM build_stages bs
		JOIN lifecycle_stages st ON st.stage_id = bs.stage_id
		JOIN lifecycles l ON l.lifecycle_id = st.lifecycle_id
		LEFT JOIN stage_current_builds c ON c.stage_id = bs.stage_id AND c.build_id = bs.build_id
		LEFT JOIN stage_build_checks k ON k.stage_id = c.stage_id AND k.build_id = c.build_id
		WHERE bs.tenant_id = $1 AND bs.build_id = $2 ORDER BY st.position`, tenantID, buildID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StageRecord{}
	for rows.Next() {
		var r StageRecord
		if err := rows.Scan(&r.Lifecycle, &r.Stage, &r.EnteredAt, &r.Current, &r.AtRiskSince, checksJSON{&r.Problems}, &r.CheckedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
