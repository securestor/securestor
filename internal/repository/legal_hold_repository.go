package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/models"
)

// ErrNotFound means no row matched within the caller's tenant, or the row is
// not in a state the operation applies to.
var ErrNotFound = errors.New("not found")

// LegalHoldRepository stores legal holds and their audit trail. Every method
// is scoped to one tenant.
type LegalHoldRepository struct {
	db *sql.DB
}

func NewLegalHoldRepository(db *sql.DB) *LegalHoldRepository {
	return &LegalHoldRepository{db: db}
}

// Errors of the legal hold workflow, each with a message fit for the caller.
var (
	ErrHoldCaseExists     = errors.New("a legal hold with this case number already exists")
	ErrHoldScopeNotFound  = errors.New("the repository or artifacts to hold do not exist in this organization")
	ErrHoldReleasePending = errors.New("a release of this hold has already been requested")
	ErrHoldNoReleaseAsked = errors.New("nobody has asked to release this hold yet")
	ErrHoldSameReleaser   = errors.New("the release must be confirmed by someone other than the person who asked for it")
	ErrHoldNotActive      = errors.New("the hold is not active")
)

// NewLegalHold is a hold to place.
type NewLegalHold struct {
	TenantID       uuid.UUID
	CreatorID      uuid.UUID
	CaseNumber     string
	CaseName       string
	LegalAuthority string
	Reason         string
	ScopeType      string
	RepositoryID   *uuid.UUID
	ArtifactIDs    []uuid.UUID
	// ReviewDate is when the hold should be looked at again (optional).
	ReviewDate      *time.Time
	CreatorComments string
}

// Create places a hold. It protects its scope as soon as it is stored. The
// repository and artifacts must belong to the tenant; for an artifact hold
// the name, version and checksum of each artifact are recorded with it.
func (r *LegalHoldRepository) Create(ctx context.Context, h NewLegalHold) (uuid.UUID, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return uuid.Nil, err
	}
	defer tx.Rollback()

	switch h.ScopeType {
	case "repository":
		var ok bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM repositories WHERE repository_id = $1 AND tenant_id = $2)`,
			h.RepositoryID, h.TenantID).Scan(&ok); err != nil {
			return uuid.Nil, err
		}
		if !ok {
			return uuid.Nil, ErrHoldScopeNotFound
		}
	case "artifact":
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM artifacts WHERE tenant_id = $1 AND artifact_id = ANY($2)`,
			h.TenantID, pq.Array(h.ArtifactIDs)).Scan(&n); err != nil {
			return uuid.Nil, err
		}
		if n != len(uniqueUUIDs(h.ArtifactIDs)) {
			return uuid.Nil, ErrHoldScopeNotFound
		}
	}

	var artifacts interface{}
	if h.ScopeType == "artifact" {
		artifacts = pq.Array(uniqueUUIDs(h.ArtifactIDs))
	}
	var id uuid.UUID
	err = tx.QueryRowContext(ctx, `
		INSERT INTO legal_holds (
			tenant_id, case_number, case_name, legal_authority, reason,
			scope_type, repository_id, artifact_ids, end_date,
			creator_id, creator_comments, status, start_date
		) VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, $8, $9, $10, NULLIF($11, ''), 'active', NOW())
		RETURNING hold_id`,
		h.TenantID, h.CaseNumber, h.CaseName, h.LegalAuthority, h.Reason,
		h.ScopeType, h.RepositoryID, artifacts, h.ReviewDate,
		h.CreatorID, h.CreatorComments,
	).Scan(&id)
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" {
		return uuid.Nil, ErrHoldCaseExists
	}
	if err != nil {
		return uuid.Nil, err
	}
	if h.ScopeType == "artifact" {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO legal_hold_artifacts (hold_id, tenant_id, artifact_id, repository_id, artifact_name, artifact_version, artifact_checksum)
			SELECT $1, a.tenant_id, a.artifact_id, a.repository_id, a.name, a.version, a.checksum
			FROM artifacts a WHERE a.tenant_id = $2 AND a.artifact_id = ANY($3)
			ON CONFLICT (hold_id, artifact_id) DO NOTHING`,
			id, h.TenantID, pq.Array(h.ArtifactIDs)); err != nil {
			return uuid.Nil, err
		}
	}
	return id, tx.Commit()
}

func uniqueUUIDs(ids []uuid.UUID) []uuid.UUID {
	seen := make(map[uuid.UUID]bool, len(ids))
	out := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// holdState locks a hold of the tenant and returns its status and who asked
// for its release, if anyone.
func holdState(ctx context.Context, tx *sql.Tx, tenantID, holdID uuid.UUID) (status string, requester uuid.NullUUID, err error) {
	err = tx.QueryRowContext(ctx, `SELECT status, release_requested_by FROM legal_holds WHERE hold_id = $1 AND tenant_id = $2 FOR UPDATE`,
		holdID, tenantID).Scan(&status, &requester)
	if errors.Is(err, sql.ErrNoRows) {
		return "", requester, ErrNotFound
	}
	return status, requester, err
}

// RequestRelease asks for an active hold to be released. The hold keeps
// protecting its scope until someone else confirms (ConfirmRelease).
func (r *LegalHoldRepository) RequestRelease(ctx context.Context, tenantID, holdID, userID uuid.UUID, reason string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	status, requester, err := holdState(ctx, tx, tenantID, holdID)
	switch {
	case err != nil:
		return err
	case status != "active":
		return ErrHoldNotActive
	case requester.Valid:
		return ErrHoldReleasePending
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE legal_holds SET release_requested_by = $1, release_requested_at = NOW(), release_request_reason = $2, updated_at = NOW()
		WHERE hold_id = $3 AND tenant_id = $4`, userID, reason, holdID, tenantID); err != nil {
		return err
	}
	return tx.Commit()
}

// ConfirmRelease ends a hold whose release was asked for by someone else.
func (r *LegalHoldRepository) ConfirmRelease(ctx context.Context, tenantID, holdID, userID uuid.UUID) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	status, requester, err := holdState(ctx, tx, tenantID, holdID)
	switch {
	case err != nil:
		return err
	case status != "active":
		return ErrHoldNotActive
	case !requester.Valid:
		return ErrHoldNoReleaseAsked
	case requester.UUID == userID:
		return ErrHoldSameReleaser
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE legal_holds SET status = 'released', released_by = $1, released_at = NOW(),
		       release_reason = release_request_reason, updated_at = NOW()
		WHERE hold_id = $2 AND tenant_id = $3`, userID, holdID, tenantID); err != nil {
		return err
	}
	return tx.Commit()
}

// CancelRelease withdraws a release request; the hold stays in force.
func (r *LegalHoldRepository) CancelRelease(ctx context.Context, tenantID, holdID uuid.UUID) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	status, requester, err := holdState(ctx, tx, tenantID, holdID)
	switch {
	case err != nil:
		return err
	case status != "active":
		return ErrHoldNotActive
	case !requester.Valid:
		return ErrHoldNoReleaseAsked
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE legal_holds SET release_requested_by = NULL, release_requested_at = NULL, release_request_reason = NULL, updated_at = NOW()
		WHERE hold_id = $1 AND tenant_id = $2`, holdID, tenantID); err != nil {
		return err
	}
	return tx.Commit()
}

// LegalHoldChanges lists what may be edited on an active hold; nil or empty
// means unchanged. The scope never shrinks and nothing here ends the hold.
type LegalHoldChanges struct {
	ReviewDate      *time.Time
	ClearReviewDate bool
	Reason          string
}

// Empty reports whether no field would change.
func (c LegalHoldChanges) Empty() bool {
	return c.ReviewDate == nil && !c.ClearReviewDate && c.Reason == ""
}

// Update edits an active hold of the tenant.
func (r *LegalHoldRepository) Update(ctx context.Context, tenantID, holdID uuid.UUID, ch LegalHoldChanges) error {
	var sets []string
	var args []interface{}
	add := func(col string, v interface{}) {
		args = append(args, v)
		sets = append(sets, fmt.Sprintf("%s = $%d", col, len(args)))
	}
	switch {
	case ch.ClearReviewDate:
		sets = append(sets, "end_date = NULL")
	case ch.ReviewDate != nil:
		add("end_date", ch.ReviewDate)
	}
	if ch.Reason != "" {
		add("reason", ch.Reason)
	}
	if len(sets) == 0 {
		return nil
	}
	sets = append(sets, "updated_at = NOW()")
	args = append(args, holdID, tenantID)
	query := fmt.Sprintf("UPDATE legal_holds SET %s WHERE hold_id = $%d AND tenant_id = $%d AND status = 'active'",
		strings.Join(sets, ", "), len(args)-1, len(args))
	return expectRow(r.db.ExecContext(ctx, query, args...))
}

// DeleteRejected removes a hold that was rejected under the old approval
// workflow. Holds in force are never deleted; released ones are records.
func (r *LegalHoldRepository) DeleteRejected(ctx context.Context, tenantID, holdID uuid.UUID) error {
	return expectRow(r.db.ExecContext(ctx, `
		DELETE FROM legal_holds WHERE hold_id = $1 AND tenant_id = $2 AND status = 'rejected'`,
		holdID, tenantID))
}

// holdColumns are what List and Get read; scanHold reads them.
const holdColumns = `
	lh.hold_id, lh.case_number, lh.case_name, COALESCE(lh.legal_authority, ''), lh.reason,
	lh.scope_type, lh.repository_id, COALESCE(rp.name, ''), lh.artifact_ids,
	CASE lh.scope_type
		WHEN 'tenant' THEN (SELECT count(*) FROM artifacts a WHERE a.tenant_id = lh.tenant_id)
		WHEN 'repository' THEN (SELECT count(*) FROM artifacts a WHERE a.tenant_id = lh.tenant_id AND a.repository_id = lh.repository_id)
		ELSE (SELECT count(*) FROM artifacts a WHERE a.tenant_id = lh.tenant_id AND a.artifact_id = ANY(lh.artifact_ids))
	END,
	lh.start_date, lh.end_date, lh.status, lh.created_at, lh.updated_at,
	lh.creator_id, COALESCE(cu.username, ''),
	lh.release_requested_by, COALESCE(qu.username, ''), lh.release_requested_at, COALESCE(lh.release_request_reason, ''),
	lh.released_by, COALESCE(ru.username, ''), lh.released_at, COALESCE(lh.release_reason, '')`

const holdJoins = `
	FROM legal_holds lh
	LEFT JOIN repositories rp ON rp.repository_id = lh.repository_id
	LEFT JOIN users cu ON cu.user_id = lh.creator_id
	LEFT JOIN users qu ON qu.user_id = lh.release_requested_by
	LEFT JOIN users ru ON ru.user_id = lh.released_by`

type rowScanner interface {
	Scan(dest ...interface{}) error
}

func scanHold(row rowScanner) (models.LegalHoldRecord, error) {
	var h models.LegalHoldRecord
	var artifacts pq.StringArray
	var creator, requester, releaser uuid.NullUUID
	var creatorName, requesterName, releaserName, requestReason, releaseReason string
	var requestedAt, releasedAt *time.Time
	err := row.Scan(&h.HoldID, &h.CaseNumber, &h.CaseName, &h.LegalAuthority, &h.Reason,
		&h.ScopeType, &h.RepositoryID, &h.RepositoryName, &artifacts, &h.ArtifactCount,
		&h.StartDate, &h.ReviewDate, &h.Status, &h.CreatedAt, &h.UpdatedAt,
		&creator, &creatorName,
		&requester, &requesterName, &requestedAt, &requestReason,
		&releaser, &releaserName, &releasedAt, &releaseReason)
	if err != nil {
		return h, err
	}
	h.ArtifactIDs = artifacts
	if creator.Valid {
		h.CreatedBy = &models.UserRef{ID: creator.UUID, Name: creatorName}
	}
	if requester.Valid && requestedAt != nil {
		h.ReleaseRequest = &models.LegalHoldRelease{By: models.UserRef{ID: requester.UUID, Name: requesterName}, At: *requestedAt, Reason: requestReason}
	}
	if releaser.Valid && releasedAt != nil {
		h.Release = &models.LegalHoldRelease{By: models.UserRef{ID: releaser.UUID, Name: releaserName}, At: *releasedAt, Reason: releaseReason}
	}
	return h, nil
}

// List returns the tenant's holds, newest first, optionally filtered.
func (r *LegalHoldRepository) List(ctx context.Context, tenantID uuid.UUID, status, scopeType string) ([]models.LegalHoldRecord, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+holdColumns+holdJoins+`
		WHERE lh.tenant_id = $1
		  AND ($2 = '' OR lh.status = $2)
		  AND ($3 = '' OR lh.scope_type = $3)
		ORDER BY (lh.status = 'active') DESC, lh.created_at DESC`, tenantID, status, scopeType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	holds := []models.LegalHoldRecord{}
	for rows.Next() {
		h, err := scanHold(rows)
		if err != nil {
			return nil, err
		}
		holds = append(holds, h)
	}
	return holds, rows.Err()
}

// Get returns one hold of the tenant with the artifacts it names and its
// audit trail, oldest event first.
func (r *LegalHoldRepository) Get(ctx context.Context, tenantID, holdID uuid.UUID) (*models.LegalHoldDetail, error) {
	rec, err := scanHold(r.db.QueryRowContext(ctx, `SELECT `+holdColumns+holdJoins+`
		WHERE lh.tenant_id = $1 AND lh.hold_id = $2`, tenantID, holdID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d := &models.LegalHoldDetail{LegalHoldRecord: rec, Artifacts: []models.LegalHoldArtifact{}, Audit: []models.LegalHoldAuditEntry{}}

	rows, err := r.db.QueryContext(ctx, `
		SELECT artifact_id, repository_id, COALESCE(artifact_name, ''), COALESCE(artifact_version, ''), COALESCE(artifact_checksum, ''), added_at
		FROM legal_hold_artifacts WHERE hold_id = $1 AND tenant_id = $2 ORDER BY artifact_name, artifact_version`, holdID, tenantID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a models.LegalHoldArtifact
		if err := rows.Scan(&a.ArtifactID, &a.RepositoryID, &a.Name, &a.Version, &a.Checksum, &a.AddedAt); err != nil {
			rows.Close()
			return nil, err
		}
		d.Artifacts = append(d.Artifacts, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = r.db.QueryContext(ctx, `
		SELECT action, actor_name, timestamp, details FROM legal_hold_audit
		WHERE hold_id = $1 ORDER BY timestamp, audit_id`, holdID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e models.LegalHoldAuditEntry
		var details []byte
		if err := rows.Scan(&e.Action, &e.Actor, &e.At, &details); err != nil {
			return nil, err
		}
		if len(details) > 0 && string(details) != "null" {
			e.Details = details
		}
		d.Audit = append(d.Audit, e)
	}
	return d, rows.Err()
}

// OpenForArtifact returns the holds in force that cover an artifact:
// tenant-wide, on its repository, or naming it. They are the holds
// legal_hold_covers, which guards deletion, acts on. ErrNotFound: the tenant
// has no such artifact.
func (r *LegalHoldRepository) OpenForArtifact(ctx context.Context, tenantID, artifactID uuid.UUID) ([]models.LegalHoldSummary, error) {
	var repositoryID uuid.UUID
	err := r.db.QueryRowContext(ctx, `SELECT repository_id FROM artifacts WHERE tenant_id = $1 AND artifact_id = $2`,
		tenantID, artifactID).Scan(&repositoryID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT hold_id, case_number, reason, scope_type, status, created_at
		FROM legal_holds lh
		WHERE tenant_id = $1
		  AND status IN ('pending', 'active')
		  AND (
			  scope_type = 'tenant' OR
			  (scope_type = 'repository' AND repository_id = $2) OR
			  (scope_type = 'artifact' AND $3 = ANY(artifact_ids)) OR
			  EXISTS (SELECT 1 FROM legal_hold_artifacts lha WHERE lha.hold_id = lh.hold_id AND lha.artifact_id = $3)
		  )
		ORDER BY created_at DESC`, tenantID, repositoryID, artifactID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var holds []models.LegalHoldSummary
	for rows.Next() {
		var h models.LegalHoldSummary
		if err := rows.Scan(&h.HoldID, &h.CaseNumber, &h.Reason, &h.ScopeType, &h.Status, &h.CreatedAt); err != nil {
			return nil, err
		}
		holds = append(holds, h)
	}
	return holds, rows.Err()
}

// Audit appends to a hold's audit trail. details is JSON.
func (r *LegalHoldRepository) Audit(ctx context.Context, holdID uuid.UUID, action string, actorID uuid.UUID, ip, userAgent string, details []byte) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO legal_hold_audit (
			hold_id, action, actor_id, actor_name, timestamp, details, ip_address, user_agent
		) VALUES ($1, $2, $3, COALESCE((SELECT username FROM users WHERE user_id = $3), ''), NOW(), $4, $5, $6)`,
		holdID, action, actorID, details, ip, userAgent)
	return err
}

// expectRow turns an Exec result that touched no row into ErrNotFound.
func expectRow(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
