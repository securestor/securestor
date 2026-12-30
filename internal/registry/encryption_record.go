package registry

import (
	"context"
	"log/slog"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/models"
)

// contentEncrypted is the metadata field that says whether pushed content is
// sealed. The key is in the stored content itself, not on the artifact.
const contentEncrypted = "content_encrypted"

// RecordEncryption sets contentEncrypted on the artifacts pushed before it
// existed, from the first bytes of their stored content, and returns how many
// it set. Content that cannot be read is left as it is.
func (s *Service) RecordEncryption(ctx context.Context) (int, error) {
	b, ok := s.sqlBackend()
	if !ok {
		return 0, errNoSQLBackend
	}
	const batch = 200
	recorded, after := 0, uuid.Nil
	for {
		type item struct {
			id, tenant, repo uuid.UUID
			storageID        string
		}
		var items []item
		rows, err := b.DB.QueryContext(ctx, `SELECT artifact_id, tenant_id, repository_id, metadata->>'storage_id' FROM artifacts
			WHERE metadata->>'registry' = 'native' AND NOT metadata ? 'content_encrypted' AND metadata->>'storage_id' <> '' AND artifact_id > $1
			ORDER BY artifact_id LIMIT $2`, after, batch)
		if err != nil {
			return recorded, err
		}
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.tenant, &it.repo, &it.storageID); err != nil {
				rows.Close()
				return recorded, err
			}
			items = append(items, it)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return recorded, err
		}
		for _, it := range items {
			after = it.id
			sealed, err := s.storedSealed(ctx, &models.Repository{ID: it.repo, TenantID: it.tenant}, it.storageID)
			if err != nil {
				if ctx.Err() != nil {
					return recorded, ctx.Err()
				}
				slog.WarnContext(ctx, "stored content could not be read", "component", "registry", "artifact_id", it.id, "error", err)
				continue
			}
			if _, err := b.DB.ExecContext(ctx, `UPDATE artifacts SET metadata = jsonb_set(metadata, '{content_encrypted}', to_jsonb($2::boolean))
				WHERE artifact_id = $1 AND metadata->>'storage_id' = $3`, it.id, sealed, it.storageID); err != nil {
				return recorded, err
			}
			recorded++
		}
		if len(items) < batch {
			return recorded, nil
		}
	}
}

func (s *Service) storedSealed(ctx context.Context, repo *models.Repository, id string) (bool, error) {
	blob, err := s.Backend.OpenBlob(ctx, repo, id)
	if err != nil {
		return false, err
	}
	defer blob.Close()
	magic, _, err := readSealHeader(blob)
	return magic != "", err
}
