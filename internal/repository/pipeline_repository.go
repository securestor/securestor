package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// PipelineRepository answers the lookups the CI/CD pipeline endpoints need
// beyond the artifact repository. Every method is scoped to one tenant.
type PipelineRepository struct {
	db *sql.DB
}

func NewPipelineRepository(db *sql.DB) *PipelineRepository {
	return &PipelineRepository{db: db}
}

// RepositoryIDByName returns the ID of the tenant's repository with this
// name, or ErrNotFound.
func (r *PipelineRepository) RepositoryIDByName(ctx context.Context, tenantID uuid.UUID, name string) (uuid.UUID, error) {
	var id uuid.UUID
	err := r.db.QueryRowContext(ctx,
		`SELECT repository_id FROM repositories WHERE tenant_id = $1 AND name = $2`, tenantID, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, ErrNotFound
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("find repository by name: %w", err)
	}
	return id, nil
}
