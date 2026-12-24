package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/models"
)

// SSORepository reads SSO audit data (authentication logs, user mappings)
// and resolves tenants for the public login flow.
type SSORepository struct {
	db *sql.DB
}

func NewSSORepository(db *sql.DB) *SSORepository {
	return &SSORepository{db: db}
}

// ActiveTenantIDBySlug resolves an active tenant from its slug. The login
// flow runs before any tenant is known, so this lookup is platform-wide
// (tenants carries no row-level security).
func (r *SSORepository) ActiveTenantIDBySlug(ctx context.Context, slug string) (uuid.UUID, error) {
	var tenantID uuid.UUID
	err := r.db.QueryRowContext(ctx,
		`SELECT tenant_id FROM tenants WHERE slug = $1 AND is_active = true`, slug).Scan(&tenantID)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, ErrNotFound
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("tenant by slug: %w", err)
	}
	return tenantID, nil
}

// SSOAuthenticationLogs returns the tenant's SSO login attempts, newest first.
func (r *SSORepository) SSOAuthenticationLogs(ctx context.Context, tenantID uuid.UUID, limit, offset int) ([]models.SSOAuthenticationLog, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT
			log_id, tenant_id, provider_id, user_id,
			COALESCE(user_identifier, ''), auth_status, auth_timestamp,
			COALESCE(host(ip_address), ''), COALESCE(user_agent, ''),
			COALESCE(error_code, ''), COALESCE(error_message, ''),
			COALESCE(mfa_used, false), COALESCE(risk_score, 0)
		FROM sso_authentication_logs
		WHERE tenant_id = $1
		ORDER BY auth_timestamp DESC
		LIMIT $2 OFFSET $3`, tenantID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("sso authentication logs: %w", err)
	}
	defer rows.Close()

	logs := []models.SSOAuthenticationLog{}
	for rows.Next() {
		var (
			l      models.SSOAuthenticationLog
			userID uuid.NullUUID
		)
		if err := rows.Scan(
			&l.LogID, &l.TenantID, &l.ProviderID, &userID,
			&l.UserIdentifier, &l.AuthStatus, &l.AuthTimestamp,
			&l.IPAddress, &l.UserAgent, &l.ErrorCode, &l.ErrorMessage,
			&l.MFAUsed, &l.RiskScore,
		); err != nil {
			return nil, fmt.Errorf("sso authentication logs: scan: %w", err)
		}
		if userID.Valid {
			id := userID.UUID
			l.UserID = &id
		}
		logs = append(logs, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sso authentication logs: %w", err)
	}
	return logs, nil
}

// SSOUserMapping returns how a user of the tenant is linked to its IdP.
func (r *SSORepository) SSOUserMapping(ctx context.Context, tenantID, userID uuid.UUID) (*models.SSOUserMapping, error) {
	var (
		m                     models.SSOUserMapping
		email, username, sync sql.NullString
		loginCount            sql.NullInt64
		attributes            []byte
		groups                pq.StringArray
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT
			mapping_id, tenant_id, provider_id, user_id,
			idp_user_id, idp_user_email, idp_username,
			first_login_at, last_login_at, login_count,
			idp_user_attributes, idp_groups,
			last_synced_at, sync_status, created_at, updated_at
		FROM sso_user_mappings
		WHERE tenant_id = $1 AND user_id = $2
		ORDER BY last_login_at DESC NULLS LAST
		LIMIT 1`, tenantID, userID).Scan(
		&m.MappingID, &m.TenantID, &m.ProviderID, &m.UserID,
		&m.IdPUserID, &email, &username,
		&m.FirstLoginAt, &m.LastLoginAt, &loginCount,
		&attributes, &groups,
		&m.LastSyncedAt, &sync, &m.CreatedAt, &m.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("sso user mapping: %w", err)
	}
	m.IdPUserEmail, m.IdPUsername, m.SyncStatus = email.String, username.String, sync.String
	m.LoginCount = int(loginCount.Int64)
	m.IdPGroups = groups
	m.IdPUserAttributes = ssoMappingAttributes(attributes)
	return &m, nil
}

// ssoMappingAttributes reads idp_user_attributes, keeping string values only
// (an IdP may send arrays or numbers, which the model cannot hold).
func ssoMappingAttributes(raw []byte) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	var all map[string]interface{}
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil
	}
	out := make(map[string]string, len(all))
	for k, v := range all {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}
