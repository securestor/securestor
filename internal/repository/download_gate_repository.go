package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/models"
)

// DownloadGateRepository answers the lookups the download gate makes for
// proxied downloads. Every method is scoped to one tenant.
type DownloadGateRepository struct {
	db *sql.DB
}

func NewDownloadGateRepository(db *sql.DB) *DownloadGateRepository {
	return &DownloadGateRepository{db: db}
}

// FindHostedDockerImage returns the tenant's most recently uploaded hosted
// Docker manifest with this digest, or ErrNotFound.
func (r *DownloadGateRepository) FindHostedDockerImage(ctx context.Context, tenantID uuid.UUID, digest string) (*models.Artifact, error) {
	var a models.Artifact
	var meta []byte
	err := r.db.QueryRowContext(ctx, `
		SELECT artifact_id, tenant_id, name, version, type, COALESCE(metadata, '{}'::jsonb)
		FROM artifacts
		WHERE tenant_id = $1 AND type = 'docker' AND checksum = $2
		ORDER BY uploaded_at DESC
		LIMIT 1`, tenantID, digest).Scan(&a.ID, &a.TenantID, &a.Name, &a.Version, &a.Type, &meta)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("find hosted docker image: %w", err)
	}
	if err := json.Unmarshal(meta, &a.Metadata); err != nil {
		a.Metadata = map[string]interface{}{}
	}
	a.Checksum = digest
	return &a, nil
}
