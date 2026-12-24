package repository

import (
	"context"
	"database/sql"
	"strings"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// StoredContent is where a deleted artifact's bytes live in blob storage.
type StoredContent struct {
	TenantID     uuid.UUID
	RepositoryID uuid.UUID
	ArtifactID   uuid.UUID
	StorageID    string
}

// ContentPurger removes stored bytes and their copies. It is called after the
// rows that pointed at them are gone. The delete also queued them
// (queueContent), so what fails here is tried again later.
type ContentPurger func(ctx context.Context, c StoredContent) error

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error)
}

// Docker layers and image configs are stored once per repository under their
// digest (registry.blobID); each image's record lists its own in layer_digests.
const dockerBlobPrefix = "docker-blob-"

// storedContentOf returns where the given artifacts' bytes are stored; for a
// Docker image that is its manifest, layers and config. Artifacts recorded
// without a storage ID (very old uploads) are left out: their location cannot
// be told reliably, so their bytes are not touched.
//
// Run it before the delete, in the same transaction. It keeps deletes in one
// repository apart until they commit: of two images sharing a layer, deleted
// at once, each would otherwise leave the layer to the other.
func storedContentOf(ctx context.Context, tx *sql.Tx, tenantID uuid.UUID, ids []uuid.UUID) ([]StoredContent, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	// The rows first, as erasure does, so that two deletes cannot block each other
	if _, err := tx.ExecContext(ctx, `
		SELECT 1 FROM artifacts WHERE tenant_id = $1 AND artifact_id = ANY($2) ORDER BY artifact_id FOR UPDATE`,
		tenantID, pq.Array(ids)); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
		SELECT pg_advisory_xact_lock(hashtextextended('content:' || repository_id::text, 0))
		FROM (SELECT DISTINCT repository_id FROM artifacts WHERE tenant_id = $1 AND artifact_id = ANY($2) ORDER BY repository_id) r`,
		tenantID, pq.Array(ids)); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT artifact_id, repository_id, metadata->>'storage_id'
		FROM artifacts
		WHERE tenant_id = $1 AND artifact_id = ANY($2) AND COALESCE(metadata->>'storage_id', '') <> ''
		UNION ALL
		SELECT DISTINCT $3::uuid, repository_id, $4 || substr(digest, 8)
		FROM artifacts, jsonb_array_elements_text(
			CASE WHEN jsonb_typeof(metadata->'layer_digests') = 'array' THEN metadata->'layer_digests' ELSE '[]' END) AS digest
		WHERE tenant_id = $1 AND artifact_id = ANY($2) AND metadata->>'storage_id' LIKE 'docker-manifest-%'
		  AND digest ~ '^sha256:[0-9a-f]{64}$'`,
		tenantID, pq.Array(ids), uuid.Nil, dockerBlobPrefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredContent
	for rows.Next() {
		c := StoredContent{TenantID: tenantID}
		if err := rows.Scan(&c.ArtifactID, &c.RepositoryID, &c.StorageID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// unreferenced keeps the content that no remaining artifact row points at.
// Run it after the delete, in the same transaction: content shared by
// another version (the same bytes pushed under two tags, a base layer) stays.
func unreferenced(ctx context.Context, q queryer, contents []StoredContent) ([]StoredContent, error) {
	exists := func(query string, args ...interface{}) (bool, error) {
		rows, err := q.QueryContext(ctx, query, args...)
		if err != nil {
			return false, err
		}
		defer rows.Close()
		found := rows.Next()
		return found, rows.Err()
	}
	// Images pushed before their layers were recorded may use any layer
	unknownLayers := map[uuid.UUID]bool{}
	var out []StoredContent
	for _, c := range contents {
		var used bool
		var err error
		if hash, layer := strings.CutPrefix(c.StorageID, dockerBlobPrefix); layer {
			unknown, checked := unknownLayers[c.RepositoryID]
			if !checked {
				if unknown, err = exists(`
					SELECT 1 FROM artifacts WHERE tenant_id = $1 AND repository_id = $2
					  AND metadata->>'storage_id' LIKE 'docker-manifest-%' AND NOT metadata ? 'layer_digests' LIMIT 1`,
					c.TenantID, c.RepositoryID); err != nil {
					return nil, err
				}
				unknownLayers[c.RepositoryID] = unknown
			}
			if used = unknown; !used {
				used, err = exists(`
					SELECT 1 FROM artifacts WHERE tenant_id = $1 AND repository_id = $2
					  AND metadata @> jsonb_build_object('layer_digests', jsonb_build_array($3::text)) LIMIT 1`,
					c.TenantID, c.RepositoryID, "sha256:"+hash)
			}
		} else {
			used, err = exists(`
				SELECT 1 FROM artifacts
				WHERE tenant_id = $1 AND repository_id = $2 AND metadata->>'storage_id' = $3 LIMIT 1`,
				c.TenantID, c.RepositoryID, c.StorageID)
		}
		if err != nil {
			return nil, err
		}
		if !used {
			out = append(out, c)
		}
	}
	return out, nil
}

// PurgeContent removes each object with purge and reports how many could not
// be removed. A nil purge removes nothing and reports none failed.
func PurgeContent(ctx context.Context, purge ContentPurger, contents []StoredContent) (removed, failed int) {
	if purge == nil {
		return 0, 0
	}
	for _, c := range contents {
		if err := purge(ctx, c); err != nil {
			failed++
			continue
		}
		removed++
	}
	return removed, failed
}
