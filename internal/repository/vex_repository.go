package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// VEXRepository reads what VEX documents, CSAF advisories and the CRA
// technical file need beyond products and findings.
type VEXRepository struct {
	db *sql.DB
}

func NewVEXRepository(db *sql.DB) *VEXRepository {
	return &VEXRepository{db: db}
}

// TenantName returns the tenant's display name, used as the document author.
func (r *VEXRepository) TenantName(ctx context.Context, tenantID uuid.UUID) (string, error) {
	var name string
	err := r.db.QueryRowContext(ctx, `SELECT name FROM tenants WHERE tenant_id = $1`, tenantID).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("load tenant name: %w", err)
	}
	return name, nil
}
