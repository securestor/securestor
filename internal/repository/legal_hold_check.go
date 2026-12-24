package repository

import (
	"context"
	"database/sql"
	"errors"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// ErrUnderLegalHold is returned when content under an active legal hold would
// be deleted. Nothing covered by a hold may be removed until it is released.
var ErrUnderLegalHold = errors.New("content is under an active legal hold")

// rowQuerier is what the hold check needs: a *sql.DB or a *sql.Tx.
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...interface{}) *sql.Row
}

// IsLegalHoldViolation reports whether the database refused a statement
// because it would delete or overwrite content under a legal hold (or end a
// hold other than by a release). The guard triggers raise SQLSTATE LH001.
func IsLegalHoldViolation(err error) bool {
	if errors.Is(err, ErrUnderLegalHold) {
		return true
	}
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "LH001"
}

// underLegalHold reports whether a hold in force covers the
// repository, or the artifact when artifactID is not nil: a hold on the whole
// tenant, on the repository, or one that lists the artifact (or, for a
// repository, any of its artifacts). Holds list artifacts in
// legal_holds.artifact_ids; legal_hold_artifacts is read too for older rows.
func underLegalHold(db *sql.DB, tenantID, repositoryID uuid.UUID, artifactID *uuid.UUID) (bool, error) {
	return underLegalHoldCtx(context.Background(), db, tenantID, repositoryID, artifactID)
}

func underLegalHoldCtx(ctx context.Context, q rowQuerier, tenantID, repositoryID uuid.UUID, artifactID *uuid.UUID) (bool, error) {
	var held bool
	err := q.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM legal_holds lh
			WHERE lh.tenant_id = $1 AND lh.status IN ('active', 'pending')
			  AND (
			    lh.scope_type = 'tenant'
			    OR (lh.scope_type = 'repository' AND lh.repository_id = $2)
			    OR (lh.scope_type = 'artifact' AND (
			      $3::uuid = ANY(lh.artifact_ids)
			      OR ($3::uuid IS NULL AND EXISTS (
			        SELECT 1 FROM artifacts a
			        WHERE a.repository_id = $2 AND a.artifact_id = ANY(lh.artifact_ids)))
			    ))
			    OR EXISTS (
			      SELECT 1 FROM legal_hold_artifacts lha
			      WHERE lha.hold_id = lh.hold_id
			        AND ($3::uuid IS NULL AND lha.repository_id = $2 OR lha.artifact_id = $3::uuid)
			    )
			  )
		)`, tenantID, repositoryID, artifactID).Scan(&held)
	return held, err
}
