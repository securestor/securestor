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

// PropertyRepository handles database operations for artifact properties
type PropertyRepository struct {
	db *sql.DB
}

// NewPropertyRepository creates a new property repository
func NewPropertyRepository(db *sql.DB) *PropertyRepository {
	return &PropertyRepository{db: db}
}

var (
	ErrPropertyNotFound = errors.New("property not found")
	ErrPropertyExists   = errors.New("the artifact already has a property with this key")
	ErrPropertyConflict = errors.New("the property was changed meanwhile")
	ErrPropertyArtifact = errors.New("artifact not found")
)

// Create adds a property to an artifact of the tenant and records the
// artifact's repository on it. ErrPropertyArtifact when there is no such
// artifact, ErrPropertyExists when a single-value property's key is taken.
func (r *PropertyRepository) Create(ctx context.Context, property *models.ArtifactProperty) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The lock keeps the artifact until the property is in, so a delete at
	// the same moment takes the property along.
	err = tx.QueryRowContext(ctx, `SELECT repository_id::text FROM artifacts WHERE tenant_id = $1 AND artifact_id = $2::uuid FOR KEY SHARE`,
		property.TenantID, property.ArtifactID).Scan(&property.RepositoryID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPropertyArtifact
	}
	if err != nil {
		return fmt.Errorf("find artifact: %w", err)
	}
	if !property.IsMultiValue {
		// Two requests with the same key must not both find it free
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('property:' || $1 || ':' || $2, 0))`,
			property.ArtifactID, property.Key); err != nil {
			return fmt.Errorf("lock property key: %w", err)
		}
		var taken bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM artifact_properties WHERE tenant_id = $1 AND artifact_id = $2 AND key = $3)`,
			property.TenantID, property.ArtifactID, property.Key).Scan(&taken); err != nil {
			return fmt.Errorf("check property key: %w", err)
		}
		if taken {
			return ErrPropertyExists
		}
	}

	query := `
		INSERT INTO artifact_properties (
			id, tenant_id, repository_id, artifact_id, key, value, value_type,
			is_sensitive, is_system, is_multi_value,
			encrypted_value, encryption_key_id, encryption_algorithm, nonce,
			created_by, created_at, updated_by, updated_at, version, tags, description
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
			$15, $16, $17, $18, $19, $20, $21
		)
		RETURNING id, created_at, updated_at
	`

	if property.ID == uuid.Nil {
		property.ID = uuid.New()
	}
	if property.CreatedAt.IsZero() {
		property.CreatedAt = time.Now()
	}
	if property.UpdatedAt.IsZero() {
		property.UpdatedAt = time.Now()
	}
	if property.Version == 0 {
		property.Version = 1
	}

	err = tx.QueryRowContext(ctx, query,
		property.ID, property.TenantID, property.RepositoryID, property.ArtifactID,
		property.Key, property.Value, property.ValueType,
		property.IsSensitive, property.IsSystem, property.IsMultiValue,
		property.EncryptedValue, property.EncryptionKeyID, property.EncryptionAlgorithm, property.Nonce,
		property.CreatedBy, property.CreatedAt, property.UpdatedBy, property.UpdatedAt,
		property.Version, property.Tags, property.Description,
	).Scan(&property.ID, &property.CreatedAt, &property.UpdatedAt)

	if err != nil {
		return fmt.Errorf("failed to create property: %w", err)
	}
	return tx.Commit()
}

// PlaintextSensitive lists properties marked sensitive whose value is not
// encrypted, in every tenant. Call it with a system-scoped context.
func (r *PropertyRepository) PlaintextSensitive(ctx context.Context) ([]*models.ArtifactProperty, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id, tenant_id FROM artifact_properties
		WHERE is_sensitive AND value <> '' LIMIT 10000`)
	if err != nil {
		return nil, fmt.Errorf("find unencrypted sensitive properties: %w", err)
	}
	type ref struct{ id, tenant uuid.UUID }
	var refs []ref
	for rows.Next() {
		var x ref
		if err := rows.Scan(&x.id, &x.tenant); err != nil {
			rows.Close()
			return nil, err
		}
		refs = append(refs, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []*models.ArtifactProperty
	for _, x := range refs {
		p, err := r.Get(ctx, x.tenant, x.id)
		if err != nil {
			continue // deleted meanwhile
		}
		out = append(out, p)
	}
	return out, nil
}

// Get retrieves a property by ID
func (r *PropertyRepository) Get(ctx context.Context, tenantID, propertyID uuid.UUID) (*models.ArtifactProperty, error) {
	query := `
		SELECT id, tenant_id, repository_id, artifact_id, key, value, value_type,
			   is_sensitive, is_system, is_multi_value,
			   encrypted_value, encryption_key_id, encryption_algorithm, nonce,
			   created_by, created_at, updated_by, updated_at, version, tags, description
		FROM artifact_properties
		WHERE id = $1 AND tenant_id = $2
	`

	property := &models.ArtifactProperty{}
	err := r.db.QueryRowContext(ctx, query, propertyID, tenantID).Scan(
		&property.ID, &property.TenantID, &property.RepositoryID, &property.ArtifactID,
		&property.Key, &property.Value, &property.ValueType,
		&property.IsSensitive, &property.IsSystem, &property.IsMultiValue,
		&property.EncryptedValue, &property.EncryptionKeyID, &property.EncryptionAlgorithm, &property.Nonce,
		&property.CreatedBy, &property.CreatedAt, &property.UpdatedBy, &property.UpdatedAt,
		&property.Version, &property.Tags, &property.Description,
	)

	if err == sql.ErrNoRows {
		return nil, ErrPropertyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get property: %w", err)
	}

	return property, nil
}

// GetByArtifact retrieves all properties for an artifact
func (r *PropertyRepository) GetByArtifact(ctx context.Context, tenantID uuid.UUID, artifactID uuid.UUID, limit, offset int) ([]*models.ArtifactProperty, int, error) {
	if limit <= 0 {
		limit = models.DefaultLimit
	}
	if limit > models.MaxLimit {
		limit = models.MaxLimit
	}
	if offset < 0 {
		offset = 0
	}

	var total int
	err := r.db.QueryRowContext(ctx, `
		SELECT (SELECT COUNT(*) FROM artifact_properties p WHERE p.tenant_id = a.tenant_id AND p.artifact_id = a.artifact_id::text)
		FROM artifacts a WHERE a.tenant_id = $1 AND a.artifact_id = $2`, tenantID, artifactID).Scan(&total)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, ErrPropertyArtifact
	}
	if err != nil {
		return nil, 0, fmt.Errorf("failed to count properties: %w", err)
	}

	// Get properties
	query := `
		SELECT id, tenant_id, repository_id, artifact_id, key, value, value_type,
			   is_sensitive, is_system, is_multi_value,
			   encrypted_value, encryption_key_id, encryption_algorithm, nonce,
			   created_by, created_at, updated_by, updated_at, version, tags, description
		FROM artifact_properties
		WHERE tenant_id = $1 AND artifact_id = $2
		ORDER BY created_at DESC, id
		LIMIT $3 OFFSET $4
	`

	rows, err := r.db.QueryContext(ctx, query, tenantID, artifactID.String(), limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to query properties: %w", err)
	}
	defer rows.Close()

	var properties []*models.ArtifactProperty
	for rows.Next() {
		property := &models.ArtifactProperty{}
		err := rows.Scan(
			&property.ID, &property.TenantID, &property.RepositoryID, &property.ArtifactID,
			&property.Key, &property.Value, &property.ValueType,
			&property.IsSensitive, &property.IsSystem, &property.IsMultiValue,
			&property.EncryptedValue, &property.EncryptionKeyID, &property.EncryptionAlgorithm, &property.Nonce,
			&property.CreatedBy, &property.CreatedAt, &property.UpdatedBy, &property.UpdatedAt,
			&property.Version, &property.Tags, &property.Description,
		)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to scan property: %w", err)
		}
		properties = append(properties, property)
	}

	return properties, total, nil
}

// Update updates a property
func (r *PropertyRepository) Update(ctx context.Context, property *models.ArtifactProperty) error {
	// Optimistic locking: increment version
	query := `
		UPDATE artifact_properties
		SET value = $1, value_type = $2, is_sensitive = $3, is_multi_value = $4,
			encrypted_value = $5, encryption_key_id = $6, encryption_algorithm = $7, nonce = $8,
			updated_by = $9, updated_at = $10, version = version + 1,
			tags = $11, description = $12
		WHERE id = $13 AND tenant_id = $14 AND version = $15
		RETURNING version, updated_at
	`

	property.UpdatedAt = time.Now()

	err := r.db.QueryRowContext(ctx, query,
		property.Value, property.ValueType, property.IsSensitive, property.IsMultiValue,
		property.EncryptedValue, property.EncryptionKeyID, property.EncryptionAlgorithm, property.Nonce,
		property.UpdatedBy, property.UpdatedAt,
		property.Tags, property.Description,
		property.ID, property.TenantID, property.Version,
	).Scan(&property.Version, &property.UpdatedAt)

	if err == sql.ErrNoRows {
		return ErrPropertyConflict
	}
	if err != nil {
		return fmt.Errorf("failed to update property: %w", err)
	}

	return nil
}

// Delete deletes a property
func (r *PropertyRepository) Delete(ctx context.Context, tenantID, propertyID uuid.UUID) error {
	query := `DELETE FROM artifact_properties WHERE id = $1 AND tenant_id = $2`

	result, err := r.db.ExecContext(ctx, query, propertyID, tenantID)
	if err != nil {
		return fmt.Errorf("failed to delete property: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rows == 0 {
		return ErrPropertyNotFound
	}

	return nil
}

// Search finds the tenant's properties by the request's criteria, outside the
// hidden repositories.
func (r *PropertyRepository) Search(ctx context.Context, tenantID uuid.UUID, req *models.SearchPropertiesRequest, hidden []string) ([]*models.PropertySearchResult, int, error) {
	if req.Limit <= 0 {
		req.Limit = models.DefaultLimit
	}
	if req.Limit > models.MaxLimit {
		req.Limit = models.MaxLimit
	}
	if req.Offset < 0 {
		req.Offset = 0
	}

	// Build query dynamically based on search criteria
	var conditions []string
	var args []interface{}
	argIndex := 1

	conditions = append(conditions, fmt.Sprintf("tenant_id = $%d", argIndex))
	args = append(args, tenantID)
	argIndex++

	if req.Key != nil {
		conditions = append(conditions, fmt.Sprintf("key = $%d", argIndex))
		args = append(args, *req.Key)
		argIndex++
	}

	if req.Value != nil {
		conditions = append(conditions, fmt.Sprintf("value = $%d", argIndex))
		args = append(args, *req.Value)
		argIndex++
	}

	if req.KeyPattern != nil {
		conditions = append(conditions, fmt.Sprintf("key LIKE $%d", argIndex))
		args = append(args, *req.KeyPattern)
		argIndex++
	}

	if req.ValuePattern != nil {
		conditions = append(conditions, fmt.Sprintf("value LIKE $%d", argIndex))
		args = append(args, *req.ValuePattern)
		argIndex++
	}

	if len(req.Keys) > 0 {
		placeholders := make([]string, len(req.Keys))
		for i, key := range req.Keys {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, key)
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("key IN (%s)", strings.Join(placeholders, ",")))
	}

	if req.ValueType != nil {
		conditions = append(conditions, fmt.Sprintf("value_type = $%d", argIndex))
		args = append(args, *req.ValueType)
		argIndex++
	}

	if req.IsSensitive != nil {
		conditions = append(conditions, fmt.Sprintf("is_sensitive = $%d", argIndex))
		args = append(args, *req.IsSensitive)
		argIndex++
	}

	if req.IsSystem != nil {
		conditions = append(conditions, fmt.Sprintf("is_system = $%d", argIndex))
		args = append(args, *req.IsSystem)
		argIndex++
	}

	if req.IsMultiValue != nil {
		conditions = append(conditions, fmt.Sprintf("is_multi_value = $%d", argIndex))
		args = append(args, *req.IsMultiValue)
		argIndex++
	}

	if req.RepositoryID != nil {
		conditions = append(conditions, fmt.Sprintf("repository_id = $%d", argIndex))
		args = append(args, *req.RepositoryID)
		argIndex++
	}

	if req.ArtifactID != nil {
		conditions = append(conditions, fmt.Sprintf("artifact_id = $%d", argIndex))
		args = append(args, *req.ArtifactID)
		argIndex++
	}

	if req.CreatedAfter != nil {
		conditions = append(conditions, fmt.Sprintf("created_at >= $%d", argIndex))
		args = append(args, *req.CreatedAfter)
		argIndex++
	}

	if req.CreatedBefore != nil {
		conditions = append(conditions, fmt.Sprintf("created_at <= $%d", argIndex))
		args = append(args, *req.CreatedBefore)
		argIndex++
	}

	if len(req.Tags) > 0 {
		conditions = append(conditions, fmt.Sprintf("tags @> $%d", argIndex))
		args = append(args, pq.Array(req.Tags))
		argIndex++
	}

	if len(hidden) > 0 {
		conditions = append(conditions, fmt.Sprintf("repository_id <> ALL($%d)", argIndex))
		args = append(args, pq.Array(hidden))
		argIndex++
	}

	// Full-text search
	if req.FullText != nil {
		conditions = append(conditions, fmt.Sprintf("to_tsvector('english', key || ' ' || value) @@ plainto_tsquery('english', $%d)", argIndex))
		args = append(args, *req.FullText)
		argIndex++
	}

	whereClause := strings.Join(conditions, " AND ")

	// Count total
	var total int
	countQuery := fmt.Sprintf("SELECT COUNT(*) FROM artifact_properties WHERE %s", whereClause)
	err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to count search results: %w", err)
	}

	// Query results
	query := fmt.Sprintf(`
		SELECT id, tenant_id, repository_id, artifact_id, key, value, value_type,
			   is_sensitive, is_system, created_at, updated_at
		FROM artifact_properties
		WHERE %s
		ORDER BY created_at DESC, id
		LIMIT $%d OFFSET $%d
	`, whereClause, argIndex, argIndex+1)

	args = append(args, req.Limit, req.Offset)

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to search properties: %w", err)
	}
	defer rows.Close()

	var results []*models.PropertySearchResult
	for rows.Next() {
		result := &models.PropertySearchResult{}
		err := rows.Scan(
			&result.ID, &result.TenantID, &result.RepositoryID, &result.ArtifactID,
			&result.Key, &result.Value, &result.ValueType,
			&result.IsSensitive, &result.IsSystem, &result.CreatedAt, &result.UpdatedAt,
		)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to scan search result: %w", err)
		}
		results = append(results, result)
	}

	return results, total, nil
}

// GetStatistics returns property statistics for a tenant, without the hidden
// repositories.
func (r *PropertyRepository) GetStatistics(ctx context.Context, tenantID uuid.UUID, hidden []string) (*models.PropertyStatistics, error) {
	if hidden == nil {
		hidden = []string{} // a nil list is NULL in SQL, which matches nothing
	}
	query := `
		SELECT tenant_id, COUNT(*), COUNT(DISTINCT artifact_id), COUNT(DISTINCT key),
			COUNT(*) FILTER (WHERE is_sensitive), COUNT(*) FILTER (WHERE is_system),
			COUNT(*) FILTER (WHERE is_multi_value), MAX(created_at)
		FROM artifact_properties
		WHERE tenant_id = $1 AND repository_id <> ALL($2)
		GROUP BY tenant_id
	`

	stats := &models.PropertyStatistics{}
	err := r.db.QueryRowContext(ctx, query, tenantID, pq.Array(hidden)).Scan(
		&stats.TenantID,
		&stats.TotalProperties,
		&stats.ArtifactsWithProperties,
		&stats.UniqueKeys,
		&stats.SensitiveProperties,
		&stats.SystemProperties,
		&stats.MultiValueProperties,
		&stats.LastPropertyAdded,
	)

	if err == sql.ErrNoRows {
		// Return empty stats if no properties exist
		stats.TenantID = tenantID
		return stats, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get statistics: %w", err)
	}

	return stats, nil
}
