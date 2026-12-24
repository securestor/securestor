package repository

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/securestor/securestor/internal/database"
)

// ServerMaintenanceRepository answers installation-wide questions the server
// itself asks, such as how much of a licensed resource is in use.
type ServerMaintenanceRepository struct {
	db *sql.DB
}

func NewServerMaintenanceRepository(db *sql.DB) *ServerMaintenanceRepository {
	return &ServerMaintenanceRepository{db: db}
}

// CountLicensedResource counts an installation-wide resource a license can
// limit ("tenants" or "repositories"). The count is platform-wide, so it runs
// with system scope: a request's tenant scope must not shrink it to one
// tenant's rows.
func (r *ServerMaintenanceRepository) CountLicensedResource(ctx context.Context, resource string) (int64, error) {
	var query string
	switch resource {
	case "tenants":
		query = `SELECT COUNT(*) FROM tenants WHERE is_active = true`
	case "repositories":
		query = `SELECT COUNT(*) FROM repositories`
	default:
		return 0, fmt.Errorf("unknown licensed resource %q", resource)
	}
	var n int64
	if err := r.db.QueryRowContext(database.WithSystemScope(ctx), query).Scan(&n); err != nil {
		return 0, fmt.Errorf("count licensed %s: %w", resource, err)
	}
	return n, nil
}
