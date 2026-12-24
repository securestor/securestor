package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// TenantManagementService handles tenant operations and settings
type TenantManagementService struct {
	db           *sql.DB
	purgeContent PurgeHook
}

// SetContentPurge sets what removes a purged tenant's stored files. Without it
// a purge deletes only database rows, and a later one with it catches up.
func (s *TenantManagementService) SetContentPurge(hook PurgeHook) { s.purgeContent = hook }

// NewTenantManagementService creates a new tenant management service
func NewTenantManagementService(db *sql.DB) *TenantManagementService {
	return &TenantManagementService{
		db: db,
	}
}

// Tenant represents a tenant with settings
type Tenant struct {
	ID              uuid.UUID              `json:"id"`
	Name            string                 `json:"name"`
	Slug            string                 `json:"slug"`
	Description     *string                `json:"description,omitempty"`
	ContactEmail    *string                `json:"contact_email,omitempty"`
	BillingEmail    *string                `json:"billing_email,omitempty"`
	Subdomain       *string                `json:"subdomain,omitempty"`
	Domain          *string                `json:"domain,omitempty"`
	Settings        map[string]interface{} `json:"settings"`
	IsActive        bool                   `json:"is_active"`
	Plan            string                 `json:"plan"`
	MaxUsers        int                    `json:"max_users"`
	MaxRepositories int                    `json:"max_repositories"`
	MaxStorageGb    int                    `json:"max_storage_gb"`
	Features        []string               `json:"features"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`

	// Additional computed fields
	Status       string  `json:"status"`
	CurrentUsers int     `json:"current_users"`
	UsagePercent float64 `json:"usage_percent"`
}

// TenantFilter represents filtering options for tenant queries
type TenantFilter struct {
	Search    string
	IsActive  *bool
	Plan      string
	Limit     int
	Offset    int
	SortBy    string
	SortOrder string
}

// TenantUsage represents tenant usage statistics
type TenantUsage struct {
	TenantID           uuid.UUID `json:"tenant_id"`
	UserCount          int       `json:"user_count"`
	APIKeyCount        int       `json:"api_key_count"`
	StorageUsedGB      float64   `json:"storage_used_gb"`
	RequestsLast30Days int64     `json:"requests_last_30_days"`
	ActiveSessions     int       `json:"active_sessions"`
}

// GetTenants retrieves tenants with filtering
func (s *TenantManagementService) GetTenants(ctx context.Context, filter *TenantFilter) ([]*Tenant, int, error) {
	// Build WHERE clause
	whereClause := "WHERE 1=1"
	args := []interface{}{}
	argCount := 0

	if filter.Search != "" {
		argCount++
		whereClause += fmt.Sprintf(" AND (name ILIKE $%d OR subdomain ILIKE $%d)", argCount, argCount)
		searchTerm := "%" + filter.Search + "%"
		args = append(args, searchTerm)
	}

	if filter.IsActive != nil {
		argCount++
		whereClause += fmt.Sprintf(" AND is_active = $%d", argCount)
		args = append(args, *filter.IsActive)
	}

	if filter.Plan != "" {
		argCount++
		whereClause += fmt.Sprintf(" AND plan = $%d", argCount)
		args = append(args, filter.Plan)
	}

	// Get total count
	countQuery := fmt.Sprintf("SELECT COUNT(*) FROM tenants %s", whereClause)
	var totalCount int
	err := s.db.QueryRowContext(ctx, countQuery, args...).Scan(&totalCount)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to get tenant count: %w", err)
	}

	// Build ORDER BY clause
	// sort_by is matched against an allowlist, never inserted as given.
	orderBy := sortClause(filter.SortBy, filter.SortOrder, tenantSortColumns, "ORDER BY created_at DESC")

	// Build LIMIT and OFFSET
	limit := 50
	if filter.Limit > 0 && filter.Limit <= 100 {
		limit = filter.Limit
	}
	offset := 0
	if filter.Offset >= 0 {
		offset = filter.Offset
	}

	argCount++
	limitClause := fmt.Sprintf("LIMIT $%d", argCount)
	args = append(args, limit)

	argCount++
	offsetClause := fmt.Sprintf("OFFSET $%d", argCount)
	args = append(args, offset)

	// Main query with user count
	query := fmt.Sprintf(`
		SELECT t.tenant_id, t.name, t.slug, t.description, t.contact_email, t.settings, t.is_active, 
		       t.plan, t.max_users, t.max_repositories, t.features, t.created_at, t.updated_at,
		       COALESCE(uc.user_count, 0) as current_users,
		       COALESCE(t.status, 'active') as status
		FROM tenants t
		LEFT JOIN (
			SELECT tenant_id, COUNT(*) as user_count
			FROM users
			WHERE is_active = true
			GROUP BY tenant_id
		) uc ON t.tenant_id = uc.tenant_id
		%s %s %s %s
	`, whereClause, orderBy, limitClause, offsetClause)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to query tenants: %w", err)
	}
	defer rows.Close()

	var tenants []*Tenant
	for rows.Next() {
		tenant := &Tenant{}
		var settingsJSON []byte
		var featuresArray pq.StringArray
		var tenantUUID uuid.UUID

		err := rows.Scan(
			&tenantUUID, &tenant.Name, &tenant.Slug, &tenant.Description, &tenant.ContactEmail,
			&settingsJSON, &tenant.IsActive, &tenant.Plan, &tenant.MaxUsers, &tenant.MaxRepositories,
			&featuresArray, &tenant.CreatedAt, &tenant.UpdatedAt, &tenant.CurrentUsers, &tenant.Status,
		)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to scan tenant: %w", err)
		}

		// Convert UUID to int64 hash for backward compatibility
		tenantBytes := tenantUUID[:]
		var id int64
		for i := 0; i < 8; i++ {
			id = (id << 8) | int64(tenantBytes[i])
		}
		tenant.ID = tenantUUID

		// Parse settings JSON
		if len(settingsJSON) > 0 {
			err = json.Unmarshal(settingsJSON, &tenant.Settings)
			if err != nil {
				tenant.Settings = make(map[string]interface{})
			}
		} else {
			tenant.Settings = make(map[string]interface{})
		}

		// Convert features array
		tenant.Features = []string(featuresArray)

		// Calculate usage percentage
		if tenant.MaxUsers > 0 {
			tenant.UsagePercent = (float64(tenant.CurrentUsers) / float64(tenant.MaxUsers)) * 100
		}

		tenants = append(tenants, tenant)
	}

	return tenants, totalCount, nil
}

// GetTenantByID retrieves a tenant by ID
func (s *TenantManagementService) GetTenantByID(ctx context.Context, tenantID uuid.UUID) (*Tenant, error) {
	query := `
		SELECT t.tenant_id, t.name, t.slug, t.description, t.contact_email, t.settings, t.is_active, 
		       t.plan, t.max_users, t.max_repositories, t.features, t.created_at, t.updated_at,
		       COALESCE(uc.user_count, 0) as current_users,
		       COALESCE(t.status, 'active') as status
		FROM tenants t
		LEFT JOIN (
			SELECT tenant_id, COUNT(*) as user_count
			FROM users
			WHERE is_active = true AND tenant_id = $1
			GROUP BY tenant_id
		) uc ON t.tenant_id = uc.tenant_id
		WHERE t.tenant_id = $1
	`

	tenant := &Tenant{}
	var settingsJSON []byte
	var featuresArray pq.StringArray

	err := s.db.QueryRowContext(ctx, query, tenantID).Scan(
		&tenant.ID, &tenant.Name, &tenant.Slug, &tenant.Description, &tenant.ContactEmail,
		&settingsJSON, &tenant.IsActive, &tenant.Plan, &tenant.MaxUsers, &tenant.MaxRepositories,
		&featuresArray, &tenant.CreatedAt, &tenant.UpdatedAt, &tenant.CurrentUsers, &tenant.Status,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("tenant not found")
		}
		return nil, fmt.Errorf("failed to get tenant: %w", err)
	}

	// Parse settings JSON
	if len(settingsJSON) > 0 {
		err = json.Unmarshal(settingsJSON, &tenant.Settings)
		if err != nil {
			tenant.Settings = make(map[string]interface{})
		}
	} else {
		tenant.Settings = make(map[string]interface{})
	}

	// Convert features array
	tenant.Features = []string(featuresArray)

	// Calculate usage percentage
	if tenant.MaxUsers > 0 {
		tenant.UsagePercent = (float64(tenant.CurrentUsers) / float64(tenant.MaxUsers)) * 100
	}

	return tenant, nil
}

// GetTenantBySlug retrieves a tenant by slug
func (s *TenantManagementService) GetTenantBySlug(ctx context.Context, slug string) (*Tenant, error) {
	query := `
		SELECT t.tenant_id, t.name, t.slug, t.description, t.contact_email, t.settings, t.is_active, 
		       t.plan, t.max_users, t.max_repositories, t.features, t.created_at, t.updated_at,
		       COALESCE(uc.user_count, 0) as current_users,
		       COALESCE(t.status, 'active') as status
		FROM tenants t
		LEFT JOIN (
			SELECT tenant_id, COUNT(*) as user_count
			FROM users
			WHERE is_active = true
			GROUP BY tenant_id
		) uc ON t.tenant_id = uc.tenant_id
		WHERE t.slug = $1
	`

	tenant := &Tenant{}
	var settingsJSON []byte
	var featuresArray pq.StringArray

	err := s.db.QueryRowContext(ctx, query, slug).Scan(
		&tenant.ID, &tenant.Name, &tenant.Slug, &tenant.Description, &tenant.ContactEmail,
		&settingsJSON, &tenant.IsActive, &tenant.Plan, &tenant.MaxUsers, &tenant.MaxRepositories,
		&featuresArray, &tenant.CreatedAt, &tenant.UpdatedAt, &tenant.CurrentUsers, &tenant.Status,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("tenant not found")
		}
		return nil, fmt.Errorf("failed to get tenant by slug: %w", err)
	}

	// Parse settings JSON
	if len(settingsJSON) > 0 {
		err = json.Unmarshal(settingsJSON, &tenant.Settings)
		if err != nil {
			tenant.Settings = make(map[string]interface{})
		}
	} else {
		tenant.Settings = make(map[string]interface{})
	}

	// Convert features array
	tenant.Features = []string(featuresArray)

	// Calculate usage percentage
	if tenant.MaxUsers > 0 {
		tenant.UsagePercent = (float64(tenant.CurrentUsers) / float64(tenant.MaxUsers)) * 100
	}

	return tenant, nil
}

// CreateTenant creates a new tenant with secure-by-default settings (CRA compliant)
func (s *TenantManagementService) CreateTenant(ctx context.Context, tenant *Tenant) (*Tenant, error) {
	// Use provided slug/subdomain if available, otherwise generate from name
	var slug string
	if tenant.Slug != "" {
		slug = strings.ToLower(strings.TrimSpace(tenant.Slug))
	} else if tenant.Subdomain != nil && *tenant.Subdomain != "" {
		slug = strings.ToLower(strings.TrimSpace(*tenant.Subdomain))
	} else {
		// Generate slug from tenant name as fallback
		slug = s.generateSlug(tenant.Name)
	}

	// Validate slug format
	if !isValidSlug(slug) {
		return nil, fmt.Errorf("invalid slug format: must be lowercase alphanumeric with hyphens only")
	}

	// Tenant settings start empty: every policy then holds its default,
	// which is the platform's own behaviour (see internal/tenantpolicy)
	if tenant.Settings == nil {
		tenant.Settings = make(map[string]interface{})
	}

	// Convert settings to JSON
	settingsJSON, err := json.Marshal(tenant.Settings)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal settings: %w", err)
	}

	// Generate new UUID for tenant
	tenantID := uuid.New()

	query := `
		INSERT INTO tenants (tenant_id, name, slug, description, contact_email, is_active, plan, max_users, max_repositories, features, settings)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		RETURNING tenant_id, created_at, updated_at
	`

	err = s.db.QueryRowContext(ctx, query,
		tenantID, tenant.Name, slug, tenant.Description, tenant.ContactEmail,
		tenant.IsActive, tenant.Plan, tenant.MaxUsers, tenant.MaxRepositories, pq.Array(tenant.Features), settingsJSON,
	).Scan(&tenant.ID, &tenant.CreatedAt, &tenant.UpdatedAt)

	if err != nil {
		return nil, fmt.Errorf("failed to create tenant: %w", err)
	}

	// Set the slug in return value
	tenant.Slug = slug

	return tenant, nil
}

// UpdateTenant updates an existing tenant
var ErrInvalidTenantField = errors.New("invalid tenant field")

var updatableTenantFields = map[string]bool{
	"name": true, "slug": true, "description": true, "contact_email": true,
	"plan": true, "max_users": true, "max_repositories": true,
	"features": true, "settings": true,
}

func (s *TenantManagementService) UpdateTenant(ctx context.Context, tenantID uuid.UUID, updates map[string]interface{}) (*Tenant, error) {
	if len(updates) == 0 {
		return s.GetTenantByID(ctx, tenantID)
	}

	// Field names become SQL column names, so only known columns are accepted.
	for field := range updates {
		if !updatableTenantFields[field] {
			return nil, fmt.Errorf("%w: %q", ErrInvalidTenantField, field)
		}
	}

	// Build dynamic update query
	setParts := []string{}
	args := []interface{}{}
	argCount := 0

	for field, value := range updates {
		argCount++
		switch field {
		case "settings":
			// Handle settings as JSON
			settingsJSON, err := json.Marshal(value)
			if err != nil {
				return nil, fmt.Errorf("failed to marshal settings: %w", err)
			}
			setParts = append(setParts, fmt.Sprintf("settings = $%d", argCount))
			args = append(args, settingsJSON)
		case "features":
			// Handle features as array
			setParts = append(setParts, fmt.Sprintf("features = $%d", argCount))
			args = append(args, pq.Array(value))
		default:
			setParts = append(setParts, fmt.Sprintf("%s = $%d", field, argCount))
			args = append(args, value)
		}
	}

	argCount++
	setParts = append(setParts, fmt.Sprintf("updated_at = $%d", argCount))
	args = append(args, time.Now())

	argCount++
	args = append(args, tenantID)

	query := fmt.Sprintf(`
		UPDATE tenants SET %s WHERE tenant_id = $%d
	`, strings.Join(setParts, ", "), argCount)

	_, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to update tenant: %w", err)
	}

	return s.GetTenantByID(ctx, tenantID)
}

// GetTenantUsage retrieves tenant usage statistics
func (s *TenantManagementService) GetTenantUsage(ctx context.Context, tenantID uuid.UUID) (*TenantUsage, error) {
	usage := &TenantUsage{
		TenantID: tenantID,
	}

	// Get user count
	err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM users WHERE tenant_id = $1 AND is_active = true AND NOT is_service_account",
		tenantID).Scan(&usage.UserCount)
	if err != nil {
		return nil, fmt.Errorf("failed to get user count: %w", err)
	}

	// Get API key count
	err = s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM api_keys WHERE tenant_id = $1 AND is_active = true",
		tenantID).Scan(&usage.APIKeyCount)
	if err != nil {
		return nil, fmt.Errorf("failed to get API key count: %w", err)
	}

	// Get requests in last 30 days (if api_key_usage_logs table exists)
	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM api_key_usage_logs aul 
		 JOIN api_keys ak ON aul.api_key_id = ak.id 
		 WHERE ak.tenant_id = $1 AND aul.request_timestamp >= NOW() - INTERVAL '30 days'`,
		tenantID).Scan(&usage.RequestsLast30Days)
	if err != nil {
		// Table might not exist, set to 0
		usage.RequestsLast30Days = 0
	}

	// Get active sessions (if user_sessions table exists)
	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM user_sessions us 
		 JOIN users u ON us.user_id = u.id 
		 WHERE u.tenant_id = $1 AND us.is_active = true AND us.expires_at > NOW()`,
		tenantID).Scan(&usage.ActiveSessions)
	if err != nil {
		// Table might not exist, set to 0
		usage.ActiveSessions = 0
	}

	return usage, nil
}

// DeleteTenant deletes a tenant by ID
func (s *TenantManagementService) DeleteTenant(ctx context.Context, tenantID uuid.UUID) error {
	query := `DELETE FROM tenants WHERE tenant_id = $1`
	result, err := s.db.ExecContext(ctx, query, tenantID)
	if err != nil {
		return fmt.Errorf("failed to delete tenant: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return sql.ErrNoRows
	}

	return nil
}

// TenantStats represents overall tenant statistics
type TenantStats struct {
	TotalTenants   int     `json:"total_tenants"`
	ActiveTenants  int     `json:"active_tenants"`
	TotalUsers     int     `json:"total_users"`
	AverageStorage float64 `json:"average_storage"`
}

// GetTenantStats gets overall tenant statistics
func (s *TenantManagementService) GetTenantStats(ctx context.Context) (*TenantStats, error) {
	query := `
		SELECT 
			COUNT(*) as total_tenants,
			COUNT(CASE WHEN is_active = true THEN 1 END) as active_tenants
		FROM tenants
	`

	var stats TenantStats
	err := s.db.QueryRowContext(ctx, query).Scan(&stats.TotalTenants, &stats.ActiveTenants)
	if err != nil {
		return nil, fmt.Errorf("failed to get tenant stats: %w", err)
	}

	return &stats, nil
}

// generateSlug creates a URL-friendly slug from a tenant name
func (s *TenantManagementService) generateSlug(name string) string {
	// Convert to lowercase
	slug := strings.ToLower(name)

	// Replace spaces and special characters with hyphens
	re := regexp.MustCompile(`[^a-z0-9]+`)
	slug = re.ReplaceAllString(slug, "-")

	// Remove leading/trailing hyphens
	slug = strings.Trim(slug, "-")

	// Limit length to 50 characters (database constraint)
	if len(slug) > 50 {
		slug = slug[:50]
		// Remove trailing hyphen if truncation created one
		slug = strings.TrimSuffix(slug, "-")
	}

	return slug
}

// isValidSlug validates a tenant slug format
func isValidSlug(slug string) bool {
	if slug == "" || len(slug) > 63 {
		return false
	}

	// Must be lowercase alphanumeric with hyphens only
	// Must start and end with alphanumeric
	matched, _ := regexp.MatchString(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`, slug)
	return matched
}
