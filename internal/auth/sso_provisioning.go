package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repoaccess"
)

// SSOProvisioningHandler handles user provisioning and role mapping
type SSOProvisioningHandler struct {
	db *sql.DB
}

// NewSSOProvisioningHandler creates a new provisioning handler
func NewSSOProvisioningHandler(db *sql.DB) *SSOProvisioningHandler {
	return &SSOProvisioningHandler{
		db: db,
	}
}

// ProvisionUser provisions a user from SSO authentication result
func (h *SSOProvisioningHandler) ProvisionUser(ctx context.Context, tenantID uuid.UUID, provider *models.SSOProviderConfig, authResult *models.SSOAuthenticationResult) (*models.User, error) {
	slog.DebugContext(ctx, "sso user provisioning started", "component", "sso", "tenant_id", tenantID, "provider_id", provider.ProviderID)

	// SECURITY: Validate tenant-provider association (prevent cross-tenant token reuse)
	if err := h.validateTenantProvider(tenantID, provider.ProviderID, provider.TenantID); err != nil {
		return nil, fmt.Errorf("SECURITY VIOLATION: %w", err)
	}

	// Check if user mapping already exists
	existingUserID, err := h.getUserIDFromMapping(tenantID, provider.ProviderID, authResult.Subject)
	if err == nil {
		// User exists, update and return
		return h.updateExistingUser(ctx, tenantID, provider, existingUserID, authResult)
	}

	// Check if auto-provisioning is enabled
	if !provider.AutoProvisionUsers {
		return nil, fmt.Errorf("user %s not found and auto-provisioning is disabled", authResult.Email)
	}

	// Create new user
	return h.createNewUser(ctx, tenantID, provider, authResult)
}

// validateTenantProvider ensures provider belongs to tenant (SECURITY: No token reuse across tenants)
func (h *SSOProvisioningHandler) validateTenantProvider(requestTenantID, providerID, providerTenantID uuid.UUID) error {
	if requestTenantID != providerTenantID {
		slog.Error("cross-tenant sso provider use rejected", "component", "sso", "request_tenant_id", requestTenantID, "provider_tenant_id", providerTenantID, "provider_id", providerID)
		return fmt.Errorf("provider does not belong to this tenant")
	}
	return nil
}

// getUserIDFromMapping retrieves user ID from SSO mapping
func (h *SSOProvisioningHandler) getUserIDFromMapping(tenantID, providerID uuid.UUID, idpUserID string) (uuid.UUID, error) {
	query := `
		SELECT user_id 
		FROM sso_user_mappings 
		WHERE tenant_id = $1 AND provider_id = $2 AND idp_user_id = $3`

	var userID uuid.UUID
	err := h.db.QueryRow(query, tenantID, providerID, idpUserID).Scan(&userID)
	return userID, err
}

// createNewUser creates a new user via JIT provisioning
func (h *SSOProvisioningHandler) createNewUser(ctx context.Context, tenantID uuid.UUID, provider *models.SSOProviderConfig, authResult *models.SSOAuthenticationResult) (*models.User, error) {
	slog.DebugContext(ctx, "creating sso user via jit", "component", "sso", "tenant_id", tenantID, "provider_id", provider.ProviderID)

	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	// 1. Create user in users table
	userID := uuid.New()
	now := time.Now()

	createUserQuery := `
		INSERT INTO users (
			user_id, tenant_id, sub, email, username,
			first_name, last_name, display_name,
			is_email_verified, is_active,
			created_at, updated_at, last_login_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, CURRENT_TIMESTAMP
		)`

	username := authResult.Email
	if authResult.Email == "" {
		username = authResult.Subject
	}

	_, err = tx.ExecContext(ctx, createUserQuery,
		userID, tenantID, "sso:"+provider.ProviderID.String()+":"+authResult.Subject, authResult.Email, username,
		authResult.GivenName, authResult.FamilyName, authResult.Name,
		true, // is_email_verified (asserted by the IdP)
		true, // is_active
		now, now,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	// 2. Map roles from IdP groups
	roleName := h.mapRoleFromGroups(authResult.Groups, provider.RoleMapping, provider.DefaultRole)

	// Get role ID
	roleID, roleName, err := resolveRole(ctx, tx, tenantID, roleName)
	if err != nil {
		slog.WarnContext(ctx, "sso role not found, using the least one", "component", "sso", "error", err)
		if roleID, roleName, err = resolveRole(ctx, tx, tenantID, fallbackSSORole); err != nil {
			return nil, fmt.Errorf("failed to get role: %w", err)
		}
	}

	// 3. Assign role to user
	if _, err = tx.ExecContext(ctx, assignRoleSQL, tenantID, userID, roleID); err != nil {
		return nil, fmt.Errorf("failed to assign role: %w", err)
	}

	// 4. Create SSO user mapping
	mappingID := uuid.New()
	createMappingQuery := `
		INSERT INTO sso_user_mappings (
			mapping_id, tenant_id, provider_id, user_id,
			idp_user_id, idp_user_email, idp_username,
			first_login_at, last_login_at, login_count,
			idp_user_attributes, idp_groups,
			last_synced_at, sync_status
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14
		)`

	_, err = tx.ExecContext(ctx, createMappingQuery,
		mappingID, tenantID, provider.ProviderID, userID,
		authResult.Subject, authResult.Email, authResult.Email,
		now, now, 1,
		jsonMarshal(authResult.Attributes), pqArray(authResult.Groups),
		now, "success",
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create SSO mapping: %w", err)
	}

	h.syncGroups(ctx, tx, tenantID, userID, authResult)

	// Commit transaction
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit transaction: %w", err)
	}

	slog.InfoContext(ctx, "sso user created", "component", "sso", "tenant_id", tenantID, "user_id", userID, "role", roleName)

	// Helper to convert string to *string
	strPtr := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}

	return &models.User{
		ID:              userID,
		TenantID:        tenantID,
		Email:           authResult.Email,
		Username:        username,
		FirstName:       strPtr(authResult.GivenName),
		LastName:        strPtr(authResult.FamilyName),
		DisplayName:     strPtr(authResult.Name),
		IsEmailVerified: true,
		IsActive:        true,
		CreatedAt:       now,
		UpdatedAt:       now,
	}, nil
}

// updateExistingUser updates an existing user's attributes
func (h *SSOProvisioningHandler) updateExistingUser(ctx context.Context, tenantID uuid.UUID, provider *models.SSOProviderConfig, userID uuid.UUID, authResult *models.SSOAuthenticationResult) (*models.User, error) {
	slog.DebugContext(ctx, "updating existing sso user", "component", "sso", "tenant_id", tenantID, "user_id", userID)

	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	now := time.Now()

	// 1. Update user attributes if auto-update is enabled
	if provider.AutoUpdateUserAttributes {
		updateUserQuery := `
			UPDATE users 
			SET first_name = $1, last_name = $2, display_name = $3, updated_at = $4
			WHERE user_id = $5 AND tenant_id = $6`

		_, err = tx.ExecContext(ctx, updateUserQuery,
			authResult.GivenName, authResult.FamilyName, authResult.Name, now,
			userID, tenantID,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to update user: %w", err)
		}
	}

	if _, err := tx.ExecContext(ctx, `UPDATE users SET last_login_at = CURRENT_TIMESTAMP WHERE user_id = $1`, userID); err != nil {
		return nil, fmt.Errorf("failed to record sign-in: %w", err)
	}

	// 2. Update SSO mapping (login count, last login, attributes)
	updateMappingQuery := `
		UPDATE sso_user_mappings 
		SET 
			last_login_at = $1,
			login_count = login_count + 1,
			idp_user_attributes = $2,
			idp_groups = $3,
			last_synced_at = $4,
			sync_status = $5
		WHERE user_id = $6 AND provider_id = $7`

	_, err = tx.ExecContext(ctx, updateMappingQuery,
		now,
		jsonMarshal(authResult.Attributes),
		pqArray(authResult.Groups),
		now,
		"success",
		userID, provider.ProviderID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to update SSO mapping: %w", err)
	}

	// 3. With role mappings the identity provider decides the role at every
	// sign-in, so leaving a group takes its role away. Without them the default
	// role is for new accounts only, and changes made in SecureStor stay.
	if len(provider.RoleMapping) > 0 {
		newRole := h.mapRoleFromGroups(authResult.Groups, provider.RoleMapping, provider.DefaultRole)
		if err := h.updateUserRole(ctx, tx, tenantID, userID, newRole); err != nil {
			slog.WarnContext(ctx, "sso user role update failed", "component", "sso", "user_id", userID, "error", err)
		}
	}

	h.syncGroups(ctx, tx, tenantID, userID, authResult)

	// Commit transaction
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit transaction: %w", err)
	}

	// Fetch and return updated user
	user, err := h.getUserByID(ctx, tenantID, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch updated user: %w", err)
	}

	slog.InfoContext(ctx, "sso user updated", "component", "sso", "tenant_id", tenantID, "user_id", userID)

	return user, nil
}

// mapRoleFromGroups maps IdP groups to SecureStor roles
func (h *SSOProvisioningHandler) mapRoleFromGroups(groups []string, roleMapping map[string]string, defaultRole string) string {
	// Check each group against role mapping
	for _, group := range groups {
		if role, ok := roleMapping[group]; ok {
			slog.Debug("sso group mapped to role", "component", "sso", "group", group, "role", role)
			return role
		}
	}

	// No match found, use default role
	slog.Debug("no sso group matched, using default role", "component", "sso", "role", defaultRole)
	return defaultRole
}

// updateUserRole updates the user's role based on group membership
func (h *SSOProvisioningHandler) updateUserRole(ctx context.Context, tx *sql.Tx, tenantID, userID uuid.UUID, newRoleName string) error {
	// Get current role
	var currentRoleName string
	currentRoleQuery := `
		SELECT r.name
		FROM user_roles ur
		JOIN roles r ON ur.role_id = r.role_id
		WHERE ur.user_id = $1 AND ur.tenant_id = $2
		ORDER BY r.name
		LIMIT 1`

	err := tx.QueryRowContext(ctx, currentRoleQuery, userID, tenantID).Scan(&currentRoleName)
	if err != nil && err != sql.ErrNoRows {
		return err
	}

	newRoleID, newRoleName, err := resolveRole(ctx, tx, tenantID, newRoleName)
	if err != nil {
		return err
	}

	// If role hasn't changed, skip update
	if currentRoleName == newRoleName {
		return nil
	}

	slog.InfoContext(ctx, "sso user role changed", "component", "sso", "user_id", userID, "from_role", currentRoleName, "to_role", newRoleName)

	// Delete old role assignments in this tenant
	if _, err = tx.ExecContext(ctx, `DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2`, userID, tenantID); err != nil {
		return fmt.Errorf("failed to delete old roles: %w", err)
	}

	// Assign new role
	if _, err = tx.ExecContext(ctx, assignRoleSQL, tenantID, userID, newRoleID); err != nil {
		return fmt.Errorf("failed to assign new role: %w", err)
	}

	return nil
}

// getUserByID retrieves a user by ID
func (h *SSOProvisioningHandler) getUserByID(ctx context.Context, tenantID, userID uuid.UUID) (*models.User, error) {
	query := `
		SELECT
			user_id, tenant_id, email, username,
			first_name, last_name, display_name,
			is_email_verified, is_active,
			created_at, updated_at
		FROM users
		WHERE user_id = $1 AND tenant_id = $2`

	user := &models.User{}
	err := h.db.QueryRowContext(ctx, query, userID, tenantID).Scan(
		&user.ID, &user.TenantID, &user.Email, &user.Username,
		&user.FirstName, &user.LastName, &user.DisplayName,
		&user.IsEmailVerified, &user.IsActive,
		&user.CreatedAt, &user.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}

	return user, nil
}

// Update SSOService to use the provisioning handler
func (s *SSOService) provisionUser(ctx context.Context, tenantID uuid.UUID, provider *models.SSOProviderConfig, authResult *models.SSOAuthenticationResult) (*models.User, error) {
	provisioningHandler := NewSSOProvisioningHandler(s.db)
	return provisioningHandler.ProvisionUser(ctx, tenantID, provider, authResult)
}

// Update SSOService to use the OIDC handler
func (s *SSOService) buildOIDCAuthURL(provider *models.SSOProviderConfig, state, nonce string) (string, error) {
	oidcHandler := NewSSOOIDCHandler(s)
	return oidcHandler.BuildAuthURL(provider, state, nonce)
}

func (s *SSOService) handleOIDCCallback(ctx context.Context, provider *models.SSOProviderConfig, code, state, nonce string) (*models.SSOAuthenticationResult, error) {
	return NewSSOOIDCHandler(s).HandleCallback(ctx, provider, code, state, nonce)
}

// assignRoleSQL grants a role within a tenant (user_roles is keyed by tenant, user and role).
const assignRoleSQL = `
	INSERT INTO user_roles (tenant_id, user_id, role_id)
	VALUES ($1, $2, $3)
	ON CONFLICT (user_id, role_id, tenant_id) DO NOTHING`

// Helper functions for data conversion
func pqArray(slice interface{}) interface{} {
	return pq.Array(slice)
}

func jsonMarshal(v interface{}) interface{} {
	if v == nil {
		return nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return data
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// syncGroups updates the user's sign-in-synced groups from the groups claim
// (when the organisation turned it on and has no SCIM). It runs in a
// savepoint: a failure is logged and never blocks the sign-in.
func (h *SSOProvisioningHandler) syncGroups(ctx context.Context, tx *sql.Tx, tenantID, userID uuid.UUID, authResult *models.SSOAuthenticationResult) {
	ctx = database.WithTenantScope(ctx, tenantID)
	if _, err := tx.ExecContext(ctx, "SAVEPOINT sso_group_sync"); err != nil {
		slog.WarnContext(ctx, "sso group sync skipped", "component", "sso", "user_id", userID, "error", err)
		return
	}
	res, err := repoaccess.SyncSSOGroups(ctx, tx, tenantID, userID, authResult.GroupClaims, authResult.GroupClaimsIncomplete)
	if err != nil {
		_, _ = tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT sso_group_sync")
		slog.ErrorContext(ctx, "sso group sync failed", "component", "sso", "tenant_id", tenantID, "user_id", userID, "error", err)
		return
	}
	_, _ = tx.ExecContext(ctx, "RELEASE SAVEPOINT sso_group_sync")
	switch {
	case res.Skipped == "incomplete":
		slog.WarnContext(ctx, "sso token left groups out (Entra ID group overage?); group memberships unchanged",
			"component", "sso", "tenant_id", tenantID, "user_id", userID)
	case res.Skipped != "":
		return
	default:
		if authResult.GroupClaimsIncomplete {
			slog.WarnContext(ctx, "sso groups claim incomplete; memberships added but none removed", "component", "sso", "user_id", userID)
		}
		if len(res.Conflicts) > 0 {
			slog.WarnContext(ctx, "sso groups claim names SCIM groups; left alone", "component", "sso",
				"tenant_id", tenantID, "user_id", userID, "groups", res.Conflicts)
		}
		slog.InfoContext(ctx, "sso groups synced", "component", "sso", "tenant_id", tenantID, "user_id", userID,
			"joined", res.Joined, "left", res.Left, "created", res.Created, "taken_over", res.TakenOver)
	}
}
