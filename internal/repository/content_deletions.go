package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// ContentDeletion is a stored file, or with an empty StorageID everything of a
// repository, that is still to be removed from storage.
type ContentDeletion struct {
	ID int64
	StoredContent
	ErasureRequestID uuid.UUID // the erasure request that waits for it, if any
	Attempts         int
	CreatedAt        time.Time
	LeaseUntil       time.Time // identifies the claim
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...interface{}) (sql.Result, error)
}

// queueContent notes content for removal. Run it in the transaction that
// deletes the rows pointing at the content, so neither happens without the
// other. wait leaves time for the caller to remove it right after the commit.
func queueContent(ctx context.Context, tx execer, contents []StoredContent, erasureRequest uuid.UUID, wait time.Duration) error {
	for _, c := range contents {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO content_deletions (tenant_id, repository_id, storage_id, artifact_id, erasure_request_id, next_attempt_at)
			VALUES ($1, $2, $3, NULLIF($4, $6::uuid), NULLIF($5, $6::uuid), NOW() + $7 * INTERVAL '1 second')
			ON CONFLICT (tenant_id, repository_id, storage_id) DO UPDATE SET
				erasure_request_id = COALESCE(EXCLUDED.erasure_request_id, content_deletions.erasure_request_id),
				artifact_id = COALESCE(EXCLUDED.artifact_id, content_deletions.artifact_id),
				next_attempt_at = EXCLUDED.next_attempt_at, created_at = NOW()`,
			c.TenantID, c.RepositoryID, c.StorageID, c.ArtifactID, erasureRequest, uuid.Nil, int(wait.Seconds())); err != nil {
			return fmt.Errorf("queue stored content for removal: %w", err)
		}
	}
	return nil
}

// ownRemoval is how long the job leaves content to the caller that queued it
// and removes it itself (erasure and retention, which report the outcome).
const ownRemoval = 10 * time.Minute

// ContentDeletionRepository is the queue of stored files to remove.
type ContentDeletionRepository struct{ db *sql.DB }

// NewContentDeletionRepository returns the queue in db.
func NewContentDeletionRepository(db *sql.DB) *ContentDeletionRepository {
	return &ContentDeletionRepository{db: db}
}

const claimColumns = `id, tenant_id, repository_id, storage_id, COALESCE(artifact_id, '00000000-0000-0000-0000-000000000000'),
	COALESCE(erasure_request_id, '00000000-0000-0000-0000-000000000000'), attempts, created_at, next_attempt_at`

// Claim takes up to limit entries that are due, of every tenant, and hides them
// from other replicas for lease. Call it with a system-scoped context.
func (r *ContentDeletionRepository) Claim(ctx context.Context, limit int, lease time.Duration) ([]ContentDeletion, error) {
	return r.claim(ctx, `
		UPDATE content_deletions SET attempts = attempts + 1, next_attempt_at = NOW() + $1 * INTERVAL '1 second'
		WHERE id IN (SELECT id FROM content_deletions WHERE next_attempt_at <= NOW()
		             ORDER BY next_attempt_at LIMIT $2 FOR UPDATE SKIP LOCKED)
		RETURNING `+claimColumns, int(lease.Seconds()), limit)
}

// ClaimContent takes the entry of one stored file, due or not.
func (r *ContentDeletionRepository) ClaimContent(ctx context.Context, c StoredContent, lease time.Duration) (*ContentDeletion, error) {
	got, err := r.claim(ctx, `
		UPDATE content_deletions SET attempts = attempts + 1, next_attempt_at = NOW() + $1 * INTERVAL '1 second'
		WHERE tenant_id = $2 AND repository_id = $3 AND storage_id = $4
		RETURNING `+claimColumns, int(lease.Seconds()), c.TenantID, c.RepositoryID, c.StorageID)
	if err != nil {
		return nil, err
	}
	if len(got) == 0 {
		return nil, ErrNotFound
	}
	return &got[0], nil
}

func (r *ContentDeletionRepository) claim(ctx context.Context, query string, args ...interface{}) ([]ContentDeletion, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("claim stored content for removal: %w", err)
	}
	defer rows.Close()
	var out []ContentDeletion
	for rows.Next() {
		var d ContentDeletion
		if err := rows.Scan(&d.ID, &d.TenantID, &d.RepositoryID, &d.StorageID, &d.ArtifactID, &d.ErasureRequestID, &d.Attempts, &d.CreatedAt, &d.LeaseUntil); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ErrRemovalPostponed means that an entry was changed since it was claimed: a
// push is about to use the content again (Hold), or it was queued anew.
var ErrRemovalPostponed = errors.New("removal postponed: the content is being used again")

// RemoveUnused calls remove unless an artifact points at the content (again).
// Until remove returns, Hold waits. ErrRemovalPostponed: it was not called.
func (r *ContentDeletionRepository) RemoveUnused(ctx context.Context, d ContentDeletion, remove func(context.Context) error) (used bool, err error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var one int
	err = tx.QueryRowContext(ctx, `
		SELECT 1 FROM content_deletions WHERE id = $1 AND created_at = $2 AND next_attempt_at = $3 FOR UPDATE`,
		d.ID, d.CreatedAt, d.LeaseUntil).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrRemovalPostponed
	}
	if err != nil {
		return false, err
	}
	free, err := unreferenced(ctx, tx, []StoredContent{d.StoredContent})
	if err != nil {
		return false, err
	}
	if len(free) == 0 {
		return true, nil
	}
	if err := remove(ctx); err != nil {
		return false, err
	}
	return false, tx.Commit()
}

// holdTime is how long a push has from finding a layer in the registry to
// recording the image that uses it.
const holdTime = time.Hour

// Hold postpones the queued removal of content a push wants to use, waiting
// for one that is under way, and returns the storage IDs it postponed. Look
// afterwards whether the content is there. Content of an erasure request is
// only postponed with erasures set.
func (r *ContentDeletionRepository) Hold(ctx context.Context, tenantID, repositoryID uuid.UUID, storageIDs []string, erasures bool) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `
		UPDATE content_deletions SET next_attempt_at = NOW() + $4 * INTERVAL '1 second'
		WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = ANY($3) AND ($5 OR erasure_request_id IS NULL)
		RETURNING storage_id`, tenantID, repositoryID, pq.Array(storageIDs), int(holdTime.Seconds()), erasures)
	if err != nil {
		return nil, fmt.Errorf("postpone removal of stored content: %w", err)
	}
	defer rows.Close()
	var held []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		held = append(held, id)
	}
	return held, rows.Err()
}

// Done removes an entry whose content is gone. It reports true when that was
// the last content an erasure request waited for.
func (r *ContentDeletionRepository) Done(ctx context.Context, d ContentDeletion) (erasureComplete bool, err error) {
	// Queued again meanwhile (created_at changed): that entry stays
	if _, err := r.db.ExecContext(ctx, `DELETE FROM content_deletions WHERE id = $1 AND created_at = $2`, d.ID, d.CreatedAt); err != nil {
		return false, err
	}
	if d.ErasureRequestID == uuid.Nil {
		return false, nil
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE data_erasure_requests e SET content_purged_at = NOW(), content_purge_failures = 0, updated_at = NOW()
		WHERE e.request_id = $1 AND e.tenant_id = $2 AND e.content_purged_at IS NULL AND e.content_purge_failures > 0
		  AND NOT EXISTS (SELECT 1 FROM content_deletions c WHERE c.erasure_request_id = e.request_id)`,
		d.ErasureRequestID, d.TenantID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// Retry keeps an entry for another attempt after wait.
func (r *ContentDeletionRepository) Retry(ctx context.Context, d ContentDeletion, cause error, wait time.Duration) error {
	msg := cause.Error()
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	_, err := r.db.ExecContext(ctx, `
		UPDATE content_deletions SET last_error = $2, next_attempt_at = NOW() + $3 * INTERVAL '1 second'
		WHERE id = $1 AND next_attempt_at = $4`, d.ID, msg, int(wait.Seconds()), d.LeaseUntil)
	return err
}

// TenantContentRepositories lists the tenant's repositories and those deleted
// ones whose content is still to be removed.
func TenantContentRepositories(ctx context.Context, q queryer, tenantID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT repository_id FROM repositories WHERE tenant_id = $1
		UNION SELECT repository_id FROM content_deletions WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list repositories: %w", err)
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("list repositories: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
