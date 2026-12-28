package repository

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/models"
)

// Data erasure requests (GDPR Art. 17, CCPA).
//
// A request names what to erase: artifacts, a repository, or a person (a
// user account of the tenant, optionally with the artifacts they uploaded).
// It needs the approval of someone other than its author; it can then run
// at once or at a scheduled time. Running it is one transaction: the scope
// is resolved, refused if a legal hold covers any of it, a manifest of what
// is erased is hashed, rows are deleted, and for a person their personal
// data is erased. After the commit the stored content no other version
// points at is removed, and a certificate is issued.
//
// A person's audit trail is kept: records of security and compliance
// events are retained under Art. 17(3)(b) and (e); their account is
// anonymised, so the trail no longer names them.

var (
	ErrErasureNotExecutable = errors.New("the request is not approved, scheduled or failed, or is already running")
	ErrErasureScope         = errors.New("the request has nothing to erase for its scope")
	ErrErasureSelfApproval  = errors.New("a request must be approved by someone other than the person who made it")
	ErrErasureNotOpen       = errors.New("the request is already closed")
	ErrErasureExtended      = errors.New("the deadline has already been extended once")
	ErrErasureTarget        = errors.New("the user, repository or artifacts to erase do not exist in this organization")
	ErrErasureSelf          = errors.New("you cannot erase your own account")
	ErrErasureDeadlineEarly = errors.New("the new deadline must be after the current one")
	ErrErasureDeadlineLate  = errors.New("the deadline can be extended to at most three months after the request was made")
)

// ErasureRepository stores and runs erasure requests. Every method is
// scoped to one tenant.
type ErasureRepository struct {
	db *sql.DB
}

func NewErasureRepository(db *sql.DB) *ErasureRepository {
	return &ErasureRepository{db: db}
}

// NewErasureRequest is a request as submitted.
type NewErasureRequest struct {
	TenantID         uuid.UUID
	CreatedBy        uuid.UUID
	RequestType      string
	DataSubjectID    string
	DataSubjectEmail string
	DataSubjectName  string
	ScopeType        string // artifact, repository, user
	UserID           *uuid.UUID
	IncludeUploads   bool
	ArtifactIDs      []uuid.UUID
	RepositoryID     *uuid.UUID
	Reason           string
	RequestSource    string
	Priority         string
}

// scopeWhere returns the condition on artifacts (aliased a) for a scope, and
// its argument as $2.
func scopeWhere(scope string, artifacts []uuid.UUID, repositoryID, userID *uuid.UUID, includeUploads bool) (string, interface{}, bool) {
	switch scope {
	case "artifact", "custom":
		if len(artifacts) == 0 {
			return "", nil, false
		}
		return "a.artifact_id = ANY($2)", pq.Array(artifacts), true
	case "repository":
		if repositoryID == nil {
			return "", nil, false
		}
		return "a.repository_id = $2", *repositoryID, true
	case "user":
		if userID == nil || !includeUploads {
			return "", nil, false
		}
		return "a.uploaded_by = $2", *userID, true
	}
	return "", nil, false
}

// checkTargets verifies that what a request names exists in the tenant.
func (r *ErasureRepository) checkTargets(ctx context.Context, req NewErasureRequest) error {
	var ok bool
	var err error
	switch req.ScopeType {
	case "artifact":
		var n int
		err = r.db.QueryRowContext(ctx, `SELECT count(*) FROM artifacts WHERE tenant_id = $1 AND artifact_id = ANY($2)`,
			req.TenantID, pq.Array(req.ArtifactIDs)).Scan(&n)
		ok = n == len(uniqueUUIDs(req.ArtifactIDs))
	case "repository":
		err = r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM repositories WHERE tenant_id = $1 AND repository_id = $2)`,
			req.TenantID, req.RepositoryID).Scan(&ok)
	case "user":
		if req.UserID != nil && *req.UserID == req.CreatedBy {
			return ErrErasureSelf
		}
		err = r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1 AND user_id = $2)`,
			req.TenantID, req.UserID).Scan(&ok)
	default:
		return ErrErasureScope
	}
	if err != nil {
		return err
	}
	if !ok {
		return ErrErasureTarget
	}
	return nil
}

// HeldInScope counts the artifacts in a scope that a legal hold covers.
func (r *ErasureRepository) HeldInScope(ctx context.Context, tenantID uuid.UUID, scope string, artifacts []uuid.UUID, repositoryID, userID *uuid.UUID, includeUploads bool) (int, error) {
	where, arg, ok := scopeWhere(scope, artifacts, repositoryID, userID, includeUploads)
	if !ok {
		return 0, nil
	}
	var n int
	err := r.db.QueryRowContext(ctx, `
		SELECT count(*) FROM artifacts a
		WHERE a.tenant_id = $1 AND `+where+` AND legal_hold_covers($1, a.repository_id, a.artifact_id)`,
		tenantID, arg).Scan(&n)
	return n, err
}

// Create stores a request awaiting approval and returns its ID.
func (r *ErasureRepository) Create(ctx context.Context, req NewErasureRequest) (uuid.UUID, error) {
	if err := r.checkTargets(ctx, req); err != nil {
		return uuid.Nil, err
	}
	meta, _ := json.Marshal(map[string]interface{}{"include_uploads": req.IncludeUploads})
	var artifacts interface{}
	if req.ScopeType == "artifact" {
		artifacts = pq.Array(uniqueUUIDs(req.ArtifactIDs))
	}
	var id uuid.UUID
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO data_erasure_requests (
			tenant_id, request_type, data_subject_id, data_subject_email, data_subject_name,
			scope_type, user_id, artifact_ids, repository_id,
			reason, request_source, priority, requires_approval, legal_hold_check_passed,
			created_by, status, metadata, due_at
		) VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''), NULLIF($5, ''), $6, $7, $8, $9, $10, $11, $12, true, true,
			$13, 'requires_approval', $14, CURRENT_TIMESTAMP + INTERVAL '1 month')
		RETURNING request_id`,
		req.TenantID, req.RequestType, req.DataSubjectID, req.DataSubjectEmail, req.DataSubjectName,
		req.ScopeType, req.UserID, artifacts, req.RepositoryID,
		req.Reason, req.RequestSource, req.Priority, req.CreatedBy, meta,
	).Scan(&id)
	return id, err
}

const erasureColumns = `
	e.request_id, e.request_type, COALESCE(e.data_subject_id, ''), COALESCE(e.data_subject_email, ''), COALESCE(e.data_subject_name, ''),
	e.scope_type, e.user_id, COALESCE(su.username, ''), COALESCE((e.metadata->>'include_uploads')::boolean, false),
	e.artifact_ids, e.repository_id, COALESCE(rp.name, ''),
	e.reason, COALESCE(e.request_source, ''), COALESCE(e.priority, 'normal'), e.status,
	e.created_by, COALESCE(cu.username, ''), e.created_at, e.due_at,
	e.deadline_extended_at, e.deadline_extended_by, COALESCE(xu.username, ''), COALESCE(e.deadline_extension_reason, ''),
	e.approver_id, COALESCE(au.username, ''), e.approved_at, COALESCE(e.approval_comments, ''),
	e.rejected_by, COALESCE(ju.username, ''), e.rejected_at, COALESCE(e.rejection_reason, ''),
	e.cancelled_by, COALESCE(ku.username, ''), e.cancelled_at, COALESCE(e.cancellation_reason, ''),
	e.scheduled_execution_date, e.executed_at, COALESCE(eu.username, ''),
	COALESCE(e.artifacts_deleted, 0), COALESCE(e.data_size_deleted, 0), COALESCE(e.pre_deletion_hash, ''),
	e.content_purged_at, e.content_purge_failures, COALESCE(e.metadata->'personal_data_erased', '[]'::jsonb),
	COALESCE(e.error_message, ''), e.erasure_certificate_id`

const erasureJoins = `
	FROM data_erasure_requests e
	LEFT JOIN users su ON su.user_id = e.user_id
	LEFT JOIN repositories rp ON rp.repository_id = e.repository_id
	LEFT JOIN users cu ON cu.user_id = e.created_by
	LEFT JOIN users xu ON xu.user_id = e.deadline_extended_by
	LEFT JOIN users au ON au.user_id = e.approver_id
	LEFT JOIN users ju ON ju.user_id = e.rejected_by
	LEFT JOIN users ku ON ku.user_id = e.cancelled_by
	LEFT JOIN users eu ON eu.user_id = e.executed_by`

func decision(id uuid.NullUUID, name string, at *time.Time, reason string) *models.Decision {
	if !id.Valid || at == nil {
		return nil
	}
	return &models.Decision{By: models.UserRef{ID: id.UUID, Name: name}, At: *at, Reason: reason}
}

func scanErasure(row rowScanner) (models.ErasureRequest, error) {
	var e models.ErasureRequest
	var artifacts pq.StringArray
	var createdBy, extBy, approver, rejecter, canceller uuid.NullUUID
	var createdByName, extByName, extReason, approverName, approveNote, rejecterName, rejectReason, cancellerName, cancelReason string
	var extAt, approvedAt, rejectedAt, cancelledAt *time.Time
	var personal []byte
	err := row.Scan(&e.RequestID, &e.RequestType, &e.DataSubjectID, &e.DataSubjectEmail, &e.DataSubjectName,
		&e.ScopeType, &e.UserID, &e.UserName, &e.IncludeUploads,
		&artifacts, &e.RepositoryID, &e.RepositoryName,
		&e.Reason, &e.RequestSource, &e.Priority, &e.Status,
		&createdBy, &createdByName, &e.CreatedAt, &e.DueAt,
		&extAt, &extBy, &extByName, &extReason,
		&approver, &approverName, &approvedAt, &approveNote,
		&rejecter, &rejecterName, &rejectedAt, &rejectReason,
		&canceller, &cancellerName, &cancelledAt, &cancelReason,
		&e.ScheduledFor, &e.ExecutedAt, &e.ExecutedBy,
		&e.ArtifactsDeleted, &e.DataSizeDeleted, &e.ManifestSHA256,
		&e.ContentPurgedAt, &e.ContentPurgeFailed, &personal,
		&e.Error, &e.CertificateID)
	if err != nil {
		return e, err
	}
	e.ArtifactIDs = artifacts
	if createdBy.Valid {
		e.CreatedBy = &models.UserRef{ID: createdBy.UUID, Name: createdByName}
	}
	if extBy.Valid && extAt != nil {
		e.DeadlineExtension = &models.Extension{By: models.UserRef{ID: extBy.UUID, Name: extByName}, At: *extAt, Reason: extReason}
	}
	e.Approval = decision(approver, approverName, approvedAt, approveNote)
	e.Rejection = decision(rejecter, rejecterName, rejectedAt, rejectReason)
	e.Cancellation = decision(canceller, cancellerName, cancelledAt, cancelReason)
	_ = json.Unmarshal(personal, &e.PersonalData)
	return e, nil
}

// ErasureFilter narrows List.
type ErasureFilter struct {
	Status      string // a status, or "open" for every request not yet closed
	RequestType string
	Limit       int
	Offset      int
}

const openStatuses = `('pending_evaluation', 'evaluating', 'requires_approval', 'approved', 'scheduled', 'executing', 'failed')`

// List returns the tenant's requests, newest first, and how many match.
func (r *ErasureRepository) List(ctx context.Context, tenantID uuid.UUID, f ErasureFilter) ([]models.ErasureRequest, int, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	cond := `e.tenant_id = $1 AND ($2 = '' OR e.request_type = $2)`
	args := []interface{}{tenantID, f.RequestType}
	switch f.Status {
	case "":
	case "open":
		cond += ` AND e.status IN ` + openStatuses
	default:
		args = append(args, f.Status)
		cond += ` AND e.status = $3`
	}
	var total int
	if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM data_erasure_requests e WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := r.db.QueryContext(ctx, `SELECT `+erasureColumns+erasureJoins+` WHERE `+cond+
		fmt.Sprintf(` ORDER BY e.created_at DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []models.ErasureRequest{}
	for rows.Next() {
		e, err := scanErasure(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// Get returns one request of the tenant with its audit trail, or ErrNotFound.
func (r *ErasureRepository) Get(ctx context.Context, tenantID, requestID uuid.UUID) (*models.ErasureRequest, error) {
	e, err := scanErasure(r.db.QueryRowContext(ctx, `SELECT `+erasureColumns+erasureJoins+` WHERE e.tenant_id = $1 AND e.request_id = $2`,
		tenantID, requestID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT action, actor_name, timestamp, details FROM erasure_audit
		WHERE tenant_id = $1 AND request_id = $2 ORDER BY timestamp, audit_id`, tenantID, requestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	e.Audit = []models.ErasureAuditEntry{}
	for rows.Next() {
		var a models.ErasureAuditEntry
		var details []byte
		if err := rows.Scan(&a.Action, &a.Actor, &a.At, &details); err != nil {
			return nil, err
		}
		if len(details) > 0 && string(details) != "null" {
			a.Details = details
		}
		e.Audit = append(e.Audit, a)
	}
	return &e, rows.Err()
}

// lockErasure locks a request of the tenant and returns its status and author.
func lockErasure(ctx context.Context, tx *sql.Tx, tenantID, requestID uuid.UUID) (status string, author uuid.UUID, err error) {
	err = tx.QueryRowContext(ctx, `SELECT status, created_by FROM data_erasure_requests WHERE request_id = $1 AND tenant_id = $2 FOR UPDATE`,
		requestID, tenantID).Scan(&status, &author)
	if errors.Is(err, sql.ErrNoRows) {
		return "", author, ErrNotFound
	}
	return status, author, err
}

// Approve approves a request awaiting approval. The approver must not be its
// author. With a time, the request is scheduled to run then.
func (r *ErasureRepository) Approve(ctx context.Context, tenantID, requestID, approverID uuid.UUID, comments string, scheduled *time.Time) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	status, author, err := lockErasure(ctx, tx, tenantID, requestID)
	switch {
	case err != nil:
		return err
	case status != "requires_approval" && status != "pending_evaluation":
		return ErrErasureNotOpen
	case author == approverID:
		return ErrErasureSelfApproval
	}
	newStatus := "approved"
	if scheduled != nil {
		newStatus = "scheduled"
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE data_erasure_requests
		SET status = $1, approver_id = $2, approved_at = NOW(), approval_comments = NULLIF($3, ''),
		    scheduled_execution_date = $4, updated_at = NOW()
		WHERE request_id = $5 AND tenant_id = $6`,
		newStatus, approverID, comments, scheduled, requestID, tenantID); err != nil {
		return err
	}
	return tx.Commit()
}

// Reject closes a request that has not been approved.
func (r *ErasureRepository) Reject(ctx context.Context, tenantID, requestID, userID uuid.UUID, reason string) error {
	err := expectRow(r.db.ExecContext(ctx, `
		UPDATE data_erasure_requests
		SET status = 'rejected', rejected_by = $1, rejected_at = NOW(), rejection_reason = $2, updated_at = NOW()
		WHERE request_id = $3 AND tenant_id = $4 AND status IN ('requires_approval', 'pending_evaluation')`,
		userID, reason, requestID, tenantID))
	return r.notOpenUnlessMissing(ctx, tenantID, requestID, err)
}

// Cancel withdraws a request that has not run, or whose run failed.
func (r *ErasureRepository) Cancel(ctx context.Context, tenantID, requestID, userID uuid.UUID, reason string) error {
	err := expectRow(r.db.ExecContext(ctx, `
		UPDATE data_erasure_requests
		SET status = 'cancelled', cancelled_by = $1, cancelled_at = NOW(), cancellation_reason = $2, updated_at = NOW()
		WHERE request_id = $3 AND tenant_id = $4
		  AND status IN ('pending_evaluation', 'requires_approval', 'approved', 'scheduled', 'failed')`,
		userID, reason, requestID, tenantID))
	return r.notOpenUnlessMissing(ctx, tenantID, requestID, err)
}

// ExtendDeadline extends an open request's deadline once, to at most three
// months after it was made (GDPR Art. 12(3)).
func (r *ErasureRepository) ExtendDeadline(ctx context.Context, tenantID, requestID, userID uuid.UUID, until time.Time, reason string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var status string
	var created time.Time
	var dueAt *time.Time
	var extended *time.Time
	err = tx.QueryRowContext(ctx, `
		SELECT status, created_at, due_at, deadline_extended_at FROM data_erasure_requests
		WHERE request_id = $1 AND tenant_id = $2 FOR UPDATE`, requestID, tenantID).Scan(&status, &created, &dueAt, &extended)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	switch {
	case !strings.Contains(openStatuses, "'"+status+"'"):
		return ErrErasureNotOpen
	case extended != nil:
		return ErrErasureExtended
	case dueAt != nil && !until.After(*dueAt):
		return ErrErasureDeadlineEarly
	case until.After(created.AddDate(0, 3, 1)):
		return ErrErasureDeadlineLate
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE data_erasure_requests SET due_at = $1, deadline_extended_at = NOW(), deadline_extended_by = $2,
			deadline_extension_reason = $3, updated_at = NOW()
		WHERE request_id = $4 AND tenant_id = $5`, until, userID, reason, requestID, tenantID); err != nil {
		return err
	}
	return tx.Commit()
}

// notOpenUnlessMissing turns ErrNotFound from a guarded UPDATE into
// ErrErasureNotOpen when the request exists (in another state).
func (r *ErasureRepository) notOpenUnlessMissing(ctx context.Context, tenantID, requestID uuid.UUID, err error) error {
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	var exists bool
	if qerr := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM data_erasure_requests WHERE request_id = $1 AND tenant_id = $2)`,
		requestID, tenantID).Scan(&exists); qerr == nil && exists {
		return ErrErasureNotOpen
	}
	return err
}

// ErasedArtifact is one artifact an execution removed.
type ErasedArtifact struct {
	ID       uuid.UUID `json:"artifact_id"`
	Name     string    `json:"name"`
	Version  string    `json:"version"`
	Checksum string    `json:"checksum"`
	Size     int64     `json:"size"`
}

// ErasureOutcome is what an execution removed.
type ErasureOutcome struct {
	ScopeType string
	Artifacts []ErasedArtifact
	Bytes     int64
	// ManifestSHA256 is the SHA-256 of the sorted list of erased artifacts
	// (id, name, version, checksum, size), one per line.
	ManifestSHA256 string
	// PersonalData lists the kinds of personal data erased for a person.
	PersonalData []string
	// Content is the stored content no remaining version points at, for
	// the caller to purge.
	Content    []StoredContent
	DurationMs int64
	// SubjectRef identifies the data subject on the certificate without
	// repeating personal data: their ID, or a hash of their address.
	SubjectRef string
}

// Manifest hashes a list of erased artifacts.
func Manifest(artifacts []ErasedArtifact) string {
	lines := make([]string, len(artifacts))
	for i, a := range artifacts {
		lines[i] = fmt.Sprintf("%s\t%s\t%s\t%s\t%d", a.ID, a.Name, a.Version, a.Checksum, a.Size)
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// Execute runs an approved, due-scheduled or failed request (see the package
// comment). On any error nothing is deleted and the request keeps its
// status; call MarkFailed to record the failure.
func (r *ErasureRepository) Execute(ctx context.Context, tenantID, requestID, actorID uuid.UUID, claimed func()) (*ErasureOutcome, error) {
	start := time.Now()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var out ErasureOutcome
	var listed []uuid.UUID
	var repositoryID, subjectUserID *uuid.UUID
	var includeUploads bool
	var subjectID, subjectEmail string
	err = tx.QueryRowContext(ctx, `
		UPDATE data_erasure_requests
		SET status = 'executing', executed_by = $1, executed_at = NOW(), error_message = NULL, updated_at = NOW()
		WHERE request_id = $2 AND tenant_id = $3
		  AND (status IN ('approved', 'failed') OR (status = 'scheduled' AND scheduled_execution_date <= NOW()))
		  AND approver_id IS NOT NULL
		RETURNING scope_type, artifact_ids, repository_id, user_id, COALESCE((metadata->>'include_uploads')::boolean, false),
		          COALESCE(data_subject_id, ''), COALESCE(data_subject_email, '')`,
		actorID, requestID, tenantID).Scan(&out.ScopeType, pq.Array(&listed), &repositoryID, &subjectUserID, &includeUploads,
		&subjectID, &subjectEmail)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrErasureNotExecutable
	}
	if err != nil {
		return nil, fmt.Errorf("claim request: %w", err)
	}
	if claimed != nil {
		claimed()
	}
	if out.ScopeType == "user" && subjectUserID == nil {
		return nil, ErrErasureScope
	}

	var ids []uuid.UUID
	if where, arg, ok := scopeWhere(out.ScopeType, listed, repositoryID, subjectUserID, includeUploads); ok {
		rows, err := tx.QueryContext(ctx, `
			SELECT a.artifact_id, a.name, a.version, COALESCE(a.checksum, ''), a.size, a.repository_id,
			       legal_hold_covers($1, a.repository_id, a.artifact_id)
			FROM artifacts a WHERE a.tenant_id = $1 AND `+where+` FOR UPDATE`, tenantID, arg)
		if err != nil {
			return nil, fmt.Errorf("resolve artifacts: %w", err)
		}
		held := false
		for rows.Next() {
			var a ErasedArtifact
			var repo uuid.UUID
			var h bool
			if err := rows.Scan(&a.ID, &a.Name, &a.Version, &a.Checksum, &a.Size, &repo, &h); err != nil {
				rows.Close()
				return nil, err
			}
			held = held || h
			out.Artifacts = append(out.Artifacts, a)
			out.Bytes += a.Size
			ids = append(ids, a.ID)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if held {
			return nil, ErrUnderLegalHold
		}
	} else if out.ScopeType != "user" {
		return nil, ErrErasureScope
	}
	out.ManifestSHA256 = Manifest(out.Artifacts)

	contents, err := storedContentOf(ctx, tx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	if len(ids) > 0 {
		// The law that asks for the erasure comes before keeping releases available.
		if _, err := tx.ExecContext(ctx, `SELECT set_config('securestor.release_protection', 'erasure', true)`); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM artifacts WHERE tenant_id = $1 AND artifact_id = ANY($2)`,
			tenantID, pq.Array(ids)); err != nil {
			if IsLegalHoldViolation(err) {
				return nil, ErrUnderLegalHold
			}
			return nil, fmt.Errorf("delete artifacts: %w", err)
		}
		// None may remain: the certificate says so.
		var left int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM artifacts WHERE tenant_id = $1 AND artifact_id = ANY($2)`,
			tenantID, pq.Array(ids)).Scan(&left); err != nil {
			return nil, err
		}
		if left != 0 {
			return nil, fmt.Errorf("%d artifacts remained after the delete", left)
		}
		// Their properties went with them; the history of those holds
		// the old values.
		if _, err := tx.ExecContext(ctx, `DELETE FROM property_audit_log WHERE tenant_id = $1 AND artifact_id = ANY($2::text[])`,
			tenantID, pq.Array(ids)); err != nil {
			return nil, fmt.Errorf("delete property history: %w", err)
		}
	}
	if out.Content, err = unreferenced(ctx, tx, contents); err != nil {
		return nil, err
	}
	if err := queueContent(ctx, tx, out.Content, requestID, ownRemoval); err != nil {
		return nil, err
	}

	var logins []string
	if out.ScopeType == "user" {
		if out.PersonalData, logins, err = erasePerson(ctx, tx, tenantID, *subjectUserID); err != nil {
			return nil, err
		}
	}

	// The request keeps no more of the subject than it needs to show what
	// was done: their address becomes a hash.
	out.SubjectRef = subjectID
	if subjectEmail != "" {
		sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(subjectEmail))))
		if out.SubjectRef == "" {
			out.SubjectRef = "sha256:" + hex.EncodeToString(sum[:])
		}
	}
	personal, _ := json.Marshal(out.PersonalData)
	if logins == nil {
		logins = []string{}
	}
	loginHashes, _ := json.Marshal(logins)
	out.DurationMs = time.Since(start).Milliseconds()
	if _, err := tx.ExecContext(ctx, `
		UPDATE data_erasure_requests
		SET status = 'completed', artifacts_deleted = $1, data_size_deleted = $2, execution_duration_ms = $3,
		    pre_deletion_hash = $4, post_deletion_hash = $4, execution_method = 'delete',
		    data_subject_email = NULL, data_subject_name = NULL,
		    metadata = COALESCE(metadata, '{}'::jsonb) || jsonb_build_object(
		        'personal_data_erased', $5::jsonb,
		        'subject_login_sha256', $10::jsonb,
		        'subject_email_sha256', CASE WHEN $6 = '' THEN NULL ELSE encode(sha256(convert_to(lower(trim($6)), 'UTF8')), 'hex') END),
		    content_purged_at = CASE WHEN $7 THEN NOW() ELSE NULL END,
		    updated_at = NOW()
		WHERE request_id = $8 AND tenant_id = $9`,
		len(out.Artifacts), out.Bytes, out.DurationMs, out.ManifestSHA256, string(personal), subjectEmail,
		len(out.Content) == 0, requestID, tenantID, string(loginHashes)); err != nil {
		return nil, fmt.Errorf("complete request: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &out, nil
}

// erasePerson erases a user's personal data in the tenant. The account is
// anonymised and disabled rather than deleted, so the records that must be
// kept (audit trails, who approved what) stay consistent. Optional steps run
// under savepoints: a table this installation lacks does not stop the rest.
// It also returns the hashes of the names the person signed in with, by which
// audit entries that hold only such a name are recognised (see
// database.VisibleAuditMetadata).
func erasePerson(ctx context.Context, tx *sql.Tx, tenantID, userID uuid.UUID) (done, logins []string, err error) {
	var email, username string
	err = tx.QueryRowContext(ctx, `SELECT email, username FROM users WHERE user_id = $1 AND tenant_id = $2 FOR UPDATE`, userID, tenantID).Scan(&email, &username)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrErasureTarget
	}
	if err != nil {
		return nil, nil, err
	}
	short := strings.ReplaceAll(userID.String(), "-", "")[:12]
	if _, err := tx.ExecContext(ctx, `
		UPDATE users SET username = $3, email = $4, first_name = NULL, last_name = NULL, display_name = NULL,
			password_hash = NULL, sub = NULL, is_active = false, last_login_at = NULL, updated_at = NOW()
		WHERE user_id = $1 AND tenant_id = $2`,
		userID, tenantID, "erased-"+short, "erased-"+short+"@erased.invalid"); err != nil {
		return nil, nil, fmt.Errorf("anonymise account: %w", err)
	}
	for _, name := range []string{username, email} {
		sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(name))))
		logins = append(logins, hex.EncodeToString(sum[:]))
	}
	done = []string{"account profile (name, email, username, password, identity-provider subject)"}

	steps := []struct {
		label string
		sql   string
		args  []interface{}
	}{
		{"external directory identifier", `UPDATE users SET external_id = NULL WHERE user_id = $1`, []interface{}{userID}},
		{"sessions", `DELETE FROM user_sessions WHERE user_id = $1`, []interface{}{userID}},
		{"API keys (revoked)", `UPDATE api_keys SET is_active = false, name = 'erased', description = NULL, last_used_ip = NULL WHERE user_id = $1 AND tenant_id = $2`, []interface{}{userID, tenantID}},
		{"multi-factor secrets", `DELETE FROM user_totp_secrets WHERE user_id = $1`, []interface{}{userID}},
		{"security keys", `DELETE FROM webauthn_credentials WHERE user_id = $1`, []interface{}{userID}},
		{"recovery codes", `DELETE FROM mfa_recovery_codes WHERE user_id = $1`, []interface{}{userID}},
		{"multi-factor settings", `DELETE FROM user_mfa_settings WHERE user_id = $1`, []interface{}{userID}},
		{"password reset tokens", `DELETE FROM password_reset_tokens WHERE user_id = $1`, []interface{}{userID}},
		{"single sign-on profile", `UPDATE sso_user_mappings SET idp_user_email = NULL, idp_username = NULL, idp_user_attributes = NULL,
			idp_groups = NULL, refresh_token = NULL, idp_user_id = 'erased-' || mapping_id::text WHERE user_id = $1 AND tenant_id = $2`, []interface{}{userID, tenantID}},
		{"in-app notifications", `DELETE FROM notifications WHERE user_id = $1`, []interface{}{userID}},
		{"notification preferences", `DELETE FROM notification_preferences WHERE user_id = $1`, []interface{}{userID}},
		{"queued and sent email", `DELETE FROM email_outbox WHERE tenant_id = $1 AND lower(recipient) = lower($2)`, []interface{}{tenantID, email}},
		{"invitations", `DELETE FROM user_invites_uuid WHERE tenant_id = $1 AND lower(email) = lower($2)`, []interface{}{tenantID, email}},
		{"group memberships", `DELETE FROM user_group_members WHERE user_id = $1 AND tenant_id = $2`, []interface{}{userID, tenantID}},
		{"name in legal hold and erasure trails", `WITH h AS (UPDATE legal_hold_audit SET actor_name = $2 WHERE actor_id = $1)
			UPDATE erasure_audit SET actor_name = $2 WHERE actor_id = $1`, []interface{}{userID, "erased-" + short}},
		{"role assignments", `DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2`, []interface{}{userID, tenantID}},
	}
	for i, st := range steps {
		sp := fmt.Sprintf("erase_step_%d", i)
		if _, err := tx.ExecContext(ctx, "SAVEPOINT "+sp); err != nil {
			return nil, nil, err
		}
		if _, err := tx.ExecContext(ctx, st.sql, st.args...); err != nil {
			if _, rbErr := tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT "+sp); rbErr != nil {
				return nil, nil, rbErr
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, "RELEASE SAVEPOINT "+sp); err != nil {
			return nil, nil, err
		}
		done = append(done, st.label)
	}
	return done, logins, nil
}

// MarkFailed records that an execution did not complete (it rolled back).
// reason is a fixed message for people; the cause goes to the log.
func (r *ErasureRepository) MarkFailed(ctx context.Context, tenantID, requestID uuid.UUID, reason string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE data_erasure_requests SET status = 'failed', error_message = $1, updated_at = NOW()
		WHERE request_id = $2 AND tenant_id = $3 AND status IN ('approved', 'scheduled', 'failed')`,
		reason, requestID, tenantID)
	return err
}

// MarkPurged records how much of a completed request's stored content is still
// to be removed. It counts the queue: what failed during the run may have been
// removed since. ContentDeletionRepository.Done records the end of it.
func (r *ErasureRepository) MarkPurged(ctx context.Context, tenantID, requestID uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE data_erasure_requests e
		SET content_purged_at = CASE WHEN q.n = 0 THEN NOW() ELSE NULL END, content_purge_failures = q.n, updated_at = NOW()
		FROM (SELECT count(*) AS n FROM content_deletions WHERE erasure_request_id = $1) q
		WHERE e.request_id = $1 AND e.tenant_id = $2`, requestID, tenantID)
	return err
}

// DueScheduled lists scheduled requests whose time has come, in every
// tenant, with the user who approved them (the run acts on their behalf).
// Call it with a system-scoped context.
func (r *ErasureRepository) DueScheduled(ctx context.Context) ([]DueErasure, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT tenant_id, request_id, approver_id FROM data_erasure_requests
		WHERE status = 'scheduled' AND scheduled_execution_date <= NOW() AND approver_id IS NOT NULL
		ORDER BY scheduled_execution_date LIMIT 50`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DueErasure
	for rows.Next() {
		var d DueErasure
		if err := rows.Scan(&d.TenantID, &d.RequestID, &d.ApproverID); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DueErasure is a scheduled request ready to run.
type DueErasure struct {
	TenantID, RequestID, ApproverID uuid.UUID
}

// CertificateBody is the signed content of an erasure certificate.
type CertificateBody struct {
	CertificateVersion int              `json:"certificate_version"`
	RequestID          uuid.UUID        `json:"request_id"`
	TenantID           uuid.UUID        `json:"tenant_id"`
	RequestType        string           `json:"request_type"`
	Scope              string           `json:"scope"`
	DataSubject        string           `json:"data_subject,omitempty"`
	ApprovedBy         string           `json:"approved_by"`
	ExecutedAt         time.Time        `json:"executed_at"`
	ArtifactsErased    int              `json:"artifacts_erased"`
	BytesErased        int64            `json:"bytes_erased"`
	ManifestSHA256     string           `json:"manifest_sha256"`
	Artifacts          []ErasedArtifact `json:"artifacts,omitempty"`
	PersonalData       []string         `json:"personal_data_erased,omitempty"`
	RetainedRecords    string           `json:"retained_records"`
	ContentRemoval     string           `json:"stored_content"`
	VerifiedAbsent     bool             `json:"verified_absent"`
}

// IssueCertificate stores a completed request's certificate with its
// signature (base64 Ed25519 over the JSON body, or "" when unsigned) and
// links it to the request.
func (r *ErasureRepository) IssueCertificate(ctx context.Context, tenantID, requestID, issuedBy uuid.UUID, body []byte, b CertificateBody, signature, keyID string) (uuid.UUID, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return uuid.Nil, err
	}
	defer tx.Rollback()
	data, err := json.Marshal(map[string]interface{}{"body": json.RawMessage(body), "signature": signature, "key_id": keyID, "algorithm": "Ed25519"})
	if err != nil {
		return uuid.Nil, err
	}
	var id uuid.UUID
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO erasure_certificates (
			request_id, tenant_id, issued_by, data_subject_identifier,
			artifacts_erased, total_size_bytes, erasure_proof_hash, pre_erasure_merkle_root,
			erasure_method, gdpr_compliant, ccpa_compliant, cra_compliant,
			digital_signature, certificate_data, signed_body
		) VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, $7, 'delete', true, true, false, NULLIF($8, ''), $9, $10)
		RETURNING certificate_id`,
		requestID, tenantID, issuedBy, b.DataSubject, b.ArtifactsErased, b.BytesErased, b.ManifestSHA256, signature, data, string(body)).Scan(&id); err != nil {
		return uuid.Nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE data_erasure_requests SET erasure_certificate_id = $1 WHERE request_id = $2 AND tenant_id = $3`,
		id, requestID, tenantID); err != nil {
		return uuid.Nil, err
	}
	return id, tx.Commit()
}

// certificateDocument is a certificate as it is handed out. signed_payload is
// the exact text the signature covers, base64-encoded: JSON tools reorder and
// reformat "body", which is there to be read.
func certificateDocument(data, signedBody []byte) ([]byte, error) {
	var doc struct {
		Body          json.RawMessage `json:"body"`
		Algorithm     string          `json:"algorithm"`
		KeyID         string          `json:"key_id"`
		Signature     string          `json:"signature"`
		SignedPayload []byte          `json:"signed_payload"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(signedBody) == 0 {
		// Issued before the signed text was kept. The body was signed as
		// CertificateBody marshals; the database only reordered its fields.
		var b CertificateBody
		if err := json.Unmarshal(doc.Body, &b); err != nil {
			return nil, err
		}
		var err error
		if signedBody, err = json.Marshal(b); err != nil {
			return nil, err
		}
	}
	doc.Body, doc.SignedPayload = signedBody, signedBody
	return json.Marshal(doc)
}

// Certificate returns one of the tenant's certificates, or ErrNotFound.
func (r *ErasureRepository) Certificate(ctx context.Context, tenantID, certificateID uuid.UUID) (*models.ErasureCertificate, error) {
	var c models.ErasureCertificate
	var data, signedBody []byte
	err := r.db.QueryRowContext(ctx, `
		SELECT certificate_id, certificate_number, request_id, issued_at,
		       artifacts_erased, total_size_bytes, erasure_proof_hash,
		       gdpr_compliant, ccpa_compliant, certificate_data, signed_body
		FROM erasure_certificates
		WHERE certificate_id = $1 AND tenant_id = $2`, certificateID, tenantID).Scan(
		&c.CertificateID, &c.CertificateNumber, &c.RequestID, &c.IssuedAt,
		&c.ArtifactsErased, &c.TotalSizeBytes, &c.ErasureProofHash,
		&c.GDPRCompliant, &c.CCPACompliant, &data, &signedBody)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	doc, err := certificateDocument(data, signedBody)
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	c.CertificateData = string(doc)
	return &c, nil
}

// Audit appends to a request's audit trail. details is JSON.
func (r *ErasureRepository) Audit(ctx context.Context, tenantID, requestID uuid.UUID, action string, actorID uuid.UUID, ip, userAgent string, details []byte) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO erasure_audit (
			request_id, tenant_id, action, actor_id, actor_name, timestamp, details, ip_address, user_agent
		) VALUES ($1, $2, $3, $4, COALESCE((SELECT username FROM users WHERE user_id = $4), ''), NOW(), $5, $6, $7)`,
		requestID, tenantID, action, actorID, details, ip, userAgent)
	return err
}
