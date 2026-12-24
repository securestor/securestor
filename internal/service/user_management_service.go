package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/tenant"
)

// UserManagementService handles user CRUD operations and management
type UserManagementService struct {
	db           *sql.DB
	emailService *EmailService
	// OnInviteAccepted, if set, is told about each accepted invitation
	OnInviteAccepted func(ctx context.Context, inviter uuid.UUID, username, email string)
}

// NewUserManagementService creates a new user management service
func NewUserManagementService(db *sql.DB, emailService *EmailService) *UserManagementService {
	return &UserManagementService{
		db:           db,
		emailService: emailService,
	}
}

// UserFilter represents filtering options for user queries
type UserFilter struct {
	Search    string
	IsActive  *bool
	RoleID    *uuid.UUID
	TenantID  *uuid.UUID
	Limit     int
	Offset    int
	SortBy    string
	SortOrder string
}

// UserInvite represents a user invitation with email tracking
type UserInvite struct {
	ID        uuid.UUID   `json:"id"`
	Email     string      `json:"email"`
	FirstName *string     `json:"first_name,omitempty"`
	LastName  *string     `json:"last_name,omitempty"`
	RoleIDs   []uuid.UUID `json:"role_ids"`
	InvitedBy uuid.UUID   `json:"invited_by"`
	// InviteToken is the secret sent by email. Only its SHA-256 is stored
	// and it is never returned by the API.
	InviteToken string     `json:"-"`
	ExpiresAt   time.Time  `json:"expires_at"`
	AcceptedAt  *time.Time `json:"accepted_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	IsExpired   bool       `json:"is_expired"`
	TenantID    uuid.UUID  `json:"tenant_id,omitempty"`
	// Email tracking fields
	EmailStatus        string     `json:"email_status,omitempty"`
	EmailSentAt        *time.Time `json:"email_sent_at,omitempty"`
	EmailRetryCount    int        `json:"email_retry_count"`
	LastEmailAttemptAt *time.Time `json:"last_email_attempt_at,omitempty"`
	EmailErrorMessage  *string    `json:"email_error_message,omitempty"`
	InviteStatus       string     `json:"invite_status"`
	CancelledAt        *time.Time `json:"cancelled_at,omitempty"`
	CancelledBy        *uuid.UUID `json:"cancelled_by,omitempty"`
	CustomMessage      *string    `json:"custom_message,omitempty"`
	EmailTemplate      string     `json:"email_template,omitempty"`
}

// GetUsers retrieves users with filtering and pagination
func (s *UserManagementService) GetUsers(ctx context.Context, filter *UserFilter) ([]*models.User, int, error) {
	// Build the WHERE clause
	whereClause := "WHERE 1=1"
	args := []interface{}{}
	argCount := 0

	if filter.Search != "" {
		argCount++
		whereClause += fmt.Sprintf(" AND (username ILIKE $%d OR email ILIKE $%d OR first_name ILIKE $%d OR last_name ILIKE $%d)",
			argCount, argCount, argCount, argCount)
		searchTerm := "%" + filter.Search + "%"
		args = append(args, searchTerm)
	}

	if filter.IsActive != nil {
		argCount++
		whereClause += fmt.Sprintf(" AND is_active = $%d", argCount)
		args = append(args, *filter.IsActive)
	}

	if filter.TenantID != nil {
		argCount++
		whereClause += fmt.Sprintf(" AND tenant_id = $%d", argCount)
		args = append(args, *filter.TenantID)
	}

	if filter.RoleID != nil {
		argCount++
		whereClause += fmt.Sprintf(` AND EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_id = users.user_id
			AND ur.role_id = $%d AND (ur.expires_at IS NULL OR ur.expires_at > NOW()))`, argCount)
		args = append(args, *filter.RoleID)
	}

	// Get total count
	countQuery := fmt.Sprintf("SELECT COUNT(*) FROM users %s", whereClause)
	var totalCount int
	err := s.db.QueryRowContext(ctx, countQuery, args...).Scan(&totalCount)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to get user count: %w", err)
	}

	// Build ORDER BY clause
	// sort_by is matched against an allowlist, never inserted as given.
	orderBy := sortClause(filter.SortBy, filter.SortOrder, userSortColumns, "ORDER BY created_at DESC")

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

	// Main query
	query := fmt.Sprintf(`
		SELECT user_id, sub, username, email, first_name, last_name, display_name,
		       is_active, is_email_verified, last_login_at, created_at, updated_at, tenant_id
		FROM users %s %s %s %s
	`, whereClause, orderBy, limitClause, offsetClause)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to query users: %w", err)
	}
	defer rows.Close()

	var users []*models.User
	for rows.Next() {
		user := &models.User{}
		err := rows.Scan(
			&user.ID, &user.Sub, &user.Username, &user.Email,
			&user.FirstName, &user.LastName, &user.DisplayName,
			&user.IsActive, &user.IsEmailVerified, &user.LastLoginAt,
			&user.CreatedAt, &user.UpdatedAt, &user.TenantID,
		)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to scan user: %w", err)
		}

		// Load user roles
		roles, err := s.getUserRoles(ctx, user.ID)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to get user roles: %w", err)
		}
		user.Roles = roles

		users = append(users, user)
	}

	return users, totalCount, nil
}

// RecordSignIn notes when a user last signed in.
func (s *UserManagementService) RecordSignIn(ctx context.Context, userID uuid.UUID) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE users SET last_login_at = CURRENT_TIMESTAMP WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("record sign-in: %w", err)
	}
	return nil
}

// ErrWrongPassword is the answer of SignIn for an unknown name, too.
var ErrWrongPassword = errors.New("invalid credentials")

// maxSignInAccounts bounds the password checks of one sign-in attempt.
const maxSignInAccounts = 5

// SignIn finds the active account a username or email address and password
// belong to. Names are unique per tenant only, so another tenant's account
// with the same name must not stand in the way: every match is tried, those
// of the request's own tenant first. Without a match it returns
// ErrWrongPassword and the likeliest account, if any, for the audit log.
func (s *UserManagementService) SignIn(ctx context.Context, name string, passwordFits func(hash string) bool) (*models.User, error) {
	requestTenant, err := tenant.GetTenantID(ctx)
	if err != nil {
		requestTenant = uuid.Nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT user_id FROM users
		WHERE (username = $1 OR LOWER(email) = LOWER($1)) AND is_active = true
		ORDER BY (tenant_id = $2) DESC, (username = $1) DESC, created_at
		LIMIT $3`, name, requestTenant, maxSignInAccounts)
	if err != nil {
		return nil, fmt.Errorf("failed to find account: %w", err)
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to find account: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to find account: %w", err)
	}
	var first *models.User
	for _, id := range ids {
		user, err := s.GetUserByID(ctx, id)
		if err != nil {
			return nil, err
		}
		if user.PasswordHash != nil && passwordFits(*user.PasswordHash) {
			return user, nil
		}
		if first == nil {
			first = user
		}
	}
	return first, ErrWrongPassword
}

// GetUserByID retrieves a user by ID with roles and permissions
func (s *UserManagementService) GetUserByID(ctx context.Context, userID uuid.UUID) (*models.User, error) {
	query := `
		SELECT user_id, sub, username, email, password_hash, first_name, last_name, display_name,
		       is_active, is_email_verified, is_super_admin, last_login_at, created_at, updated_at, tenant_id
		FROM users WHERE user_id = $1
	`

	user := &models.User{}
	err := s.db.QueryRowContext(ctx, query, userID).Scan(
		&user.ID, &user.Sub, &user.Username, &user.Email, &user.PasswordHash,
		&user.FirstName, &user.LastName, &user.DisplayName,
		&user.IsActive, &user.IsEmailVerified, &user.IsSuperAdmin,
		&user.LastLoginAt, &user.CreatedAt, &user.UpdatedAt, &user.TenantID,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("user not found")
		}
		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	// Load user roles
	roles, err := s.getUserRoles(ctx, user.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to get user roles: %w", err)
	}
	user.Roles = roles

	// Load user permissions
	permissions, err := s.getUserPermissions(ctx, user.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to get user permissions: %w", err)
	}
	user.Permissions = permissions

	return user, nil
}

// CreateUser creates a new user
func (s *UserManagementService) CreateUser(ctx context.Context, user *models.User) (*models.User, error) {
	query := `
		INSERT INTO users (tenant_id, sub, username, email, password_hash, first_name, last_name, display_name, is_active, is_email_verified)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING user_id, created_at, updated_at
	`

	err := s.db.QueryRowContext(ctx, query,
		user.TenantID, user.Sub, user.Username, user.Email, user.PasswordHash, user.FirstName, user.LastName,
		user.DisplayName, user.IsActive, user.IsEmailVerified,
	).Scan(&user.ID, &user.CreatedAt, &user.UpdatedAt)

	if err != nil {
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	return user, nil
}

// UpdateUser updates an existing user
// updatableUserFields are the only columns UpdateUser will change. Field names
// come from the request, so anything else (password_hash, is_super_admin,
// tenant_id, sub) is refused rather than written into the SQL.
var updatableUserFields = map[string]bool{
	"first_name":   true,
	"last_name":    true,
	"display_name": true,
	"email":        true,
	"is_active":    true,
}

// ErrFieldNotUpdatable is returned for a field UpdateUser does not change.
var ErrFieldNotUpdatable = errors.New("field cannot be updated")

// UpdateUser updates a user of the given tenant. A user of another tenant is
// reported as not found.
func (s *UserManagementService) UpdateUser(ctx context.Context, userID uuid.UUID, updates map[string]interface{}) (*models.User, error) {
	return s.UpdateUserInTenant(ctx, uuid.Nil, userID, updates)
}

// UpdateUserInTenant updates a user, restricted to tenantID unless it is uuid.Nil.
func (s *UserManagementService) UpdateUserInTenant(ctx context.Context, tenantID, userID uuid.UUID, updates map[string]interface{}) (*models.User, error) {
	for field := range updates {
		if !updatableUserFields[field] {
			return nil, fmt.Errorf("%w: %s", ErrFieldNotUpdatable, field)
		}
	}
	if len(updates) == 0 {
		return s.GetUserByID(ctx, userID)
	}

	// Build dynamic update query
	setParts := []string{}
	args := []interface{}{}
	argCount := 0

	for field, value := range updates {
		argCount++
		setParts = append(setParts, fmt.Sprintf("%s = $%d", field, argCount))
		args = append(args, value)
	}

	argCount++
	setParts = append(setParts, fmt.Sprintf("updated_at = $%d", argCount))
	args = append(args, time.Now())

	argCount++
	args = append(args, userID)

	query := fmt.Sprintf(`
		UPDATE users SET %s WHERE user_id = $%d
	`, strings.Join(setParts, ", "), argCount)
	if tenantID != uuid.Nil {
		argCount++
		args = append(args, tenantID)
		query = fmt.Sprintf(`
		UPDATE users SET %s WHERE user_id = $%d AND tenant_id = $%d
	`, strings.Join(setParts, ", "), argCount-1, argCount)
	}

	result, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to update user: %w", err)
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return nil, fmt.Errorf("user not found")
	}

	return s.GetUserByID(ctx, userID)
}

// DeleteUser soft deletes a user
func (s *UserManagementService) DeleteUser(ctx context.Context, userID uuid.UUID) error {
	query := `UPDATE users SET is_active = false, updated_at = NOW() WHERE user_id = $1`

	result, err := s.db.ExecContext(ctx, query, userID)
	if err != nil {
		return fmt.Errorf("failed to delete user: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return fmt.Errorf("user not found")
	}

	return nil
}

// InviteUser creates a user invitation and sends email with enterprise-grade tracking
func (s *UserManagementService) InviteUser(ctx context.Context, email string, firstName, lastName *string, roleIDs []uuid.UUID, invitedBy uuid.UUID, tenantID uuid.UUID) (*UserInvite, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	for _, roleID := range roleIDs {
		ok, err := s.RoleAssignableInTenant(ctx, roleID, tenantID)
		if err != nil {
			return nil, fmt.Errorf("failed to check role: %w", err)
		}
		if !ok {
			return nil, ErrInviteRoleNotAssignable
		}
	}
	var exists bool
	if err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1 AND lower(email) = $2)`, tenantID, email).Scan(&exists); err != nil {
		return nil, fmt.Errorf("failed to check existing users: %w", err)
	}
	if exists {
		return nil, fmt.Errorf("user already exists")
	}
	// A cancelled or expired invite for the same address is replaced
	if _, err := s.db.ExecContext(ctx, `
		DELETE FROM user_invites_uuid WHERE tenant_id = $1 AND lower(email) = $2 AND accepted_at IS NULL
		  AND (invite_status = 'cancelled' OR expires_at < NOW())`, tenantID, email); err != nil {
		return nil, fmt.Errorf("failed to clear old invite: %w", err)
	}

	// Generate invite token
	token, err := s.generateInviteToken()
	if err != nil {
		return nil, fmt.Errorf("failed to generate invite token: %w", err)
	}

	// Set expiration (7 days from now)
	expiresAt := time.Now().Add(7 * 24 * time.Hour)

	query := `
		INSERT INTO user_invites_uuid (
			email, first_name, last_name, invited_by, invite_token, expires_at, tenant_id,
			email_status, invite_status, email_retry_count, email_template, token_hashed
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', 'pending', 0, 'default', true)
		RETURNING invite_id, created_at
	`

	invite := &UserInvite{
		Email:           email,
		FirstName:       firstName,
		LastName:        lastName,
		RoleIDs:         roleIDs,
		InvitedBy:       invitedBy,
		InviteToken:     token,
		ExpiresAt:       expiresAt,
		TenantID:        tenantID,
		EmailStatus:     "pending",
		InviteStatus:    "pending",
		EmailRetryCount: 0,
		EmailTemplate:   "default",
	}

	err = s.db.QueryRowContext(ctx, query,
		invite.Email, invite.FirstName, invite.LastName,
		invite.InvitedBy, HashInviteToken(invite.InviteToken), invite.ExpiresAt, invite.TenantID,
	).Scan(&invite.ID, &invite.CreatedAt)

	if err != nil {
		return nil, fmt.Errorf("failed to create user invite: %w", err)
	}

	// Associate roles with the invite
	if len(roleIDs) > 0 {
		err = s.associateInviteRoles(ctx, invite.ID, roleIDs, tenantID)
		if err != nil {
			return nil, fmt.Errorf("failed to associate roles with invite: %w", err)
		}
	}

	// Send the invitation email. A failure does not fail the invitation: it
	// is saved and can be resent once email works.
	var emailErr error
	if s.emailService != nil {
		emailErr = s.sendInvitationEmailWithRetry(ctx, invite, invitedBy)
	} else {
		emailErr = ErrEmailNotConfigured
		s.recordInviteEmailFailure(ctx, invite.ID, emailErr, nil)
	}
	if emailErr != nil {
		invite.EmailStatus = "failed"
		problem := InviteEmailProblem(emailErr)
		invite.EmailErrorMessage = &problem
	} else {
		invite.EmailStatus = "sent"
		invite.InviteStatus = "sent"
		now := time.Now()
		invite.EmailSentAt = &now
	}

	return invite, nil
}

// GetUserInvites retrieves pending user invitations
func (s *UserManagementService) GetUserInvites(ctx context.Context, tenantID uuid.UUID, includeExpired bool) ([]*UserInvite, error) {
	whereClause := "WHERE tenant_id = $1 AND accepted_at IS NULL AND COALESCE(invite_status, '') <> 'cancelled'"
	if !includeExpired {
		whereClause += " AND expires_at > NOW()"
	}

	query := fmt.Sprintf(`
		SELECT invite_id, email, first_name, last_name, invited_by,
		       expires_at, accepted_at, created_at, expires_at < NOW() as is_expired, tenant_id,
		       COALESCE(email_status, ''), email_sent_at, COALESCE(email_retry_count, 0),
		       last_email_attempt_at, email_error_message, COALESCE(invite_status, '')
		FROM user_invites_uuid %s
		ORDER BY created_at DESC
	`, whereClause)

	rows, err := s.db.QueryContext(ctx, query, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to query user invites: %w", err)
	}
	defer rows.Close()

	var invites []*UserInvite
	for rows.Next() {
		invite := &UserInvite{}
		err := rows.Scan(
			&invite.ID, &invite.Email, &invite.FirstName, &invite.LastName,
			&invite.InvitedBy, &invite.ExpiresAt,
			&invite.AcceptedAt, &invite.CreatedAt, &invite.IsExpired, &invite.TenantID,
			&invite.EmailStatus, &invite.EmailSentAt, &invite.EmailRetryCount,
			&invite.LastEmailAttemptAt, &invite.EmailErrorMessage, &invite.InviteStatus,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan user invite: %w", err)
		}

		// Load associated roles
		roleIDs, err := s.getInviteRoles(ctx, invite.ID)
		if err != nil {
			return nil, fmt.Errorf("failed to get invite roles: %w", err)
		}
		invite.RoleIDs = roleIDs

		invites = append(invites, invite)
	}

	return invites, nil
}

// AcceptInvite accepts a user invitation and creates the user
func (s *UserManagementService) AcceptInvite(ctx context.Context, token, username, passwordHash string) (*models.User, error) {
	if passwordHash == "" {
		return nil, fmt.Errorf("a password is required")
	}
	// Begin transaction
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	// Get invite details
	var invite UserInvite
	query := `
		SELECT invite_id, email, first_name, last_name, expires_at, accepted_at, tenant_id, invited_by
		FROM user_invites_uuid
		WHERE invite_token = $1 AND token_hashed AND accepted_at IS NULL AND expires_at > NOW()
		  AND COALESCE(invite_status, '') <> 'cancelled'
		FOR UPDATE
	`

	err = tx.QueryRowContext(ctx, query, HashInviteToken(token)).Scan(
		&invite.ID, &invite.Email, &invite.FirstName, &invite.LastName,
		&invite.ExpiresAt, &invite.AcceptedAt, &invite.TenantID, &invite.InvitedBy,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrInviteInvalid
		}
		return nil, fmt.Errorf("failed to get invite: %w", err)
	}

	// Create the user
	user := &models.User{
		Username:        username,
		Email:           invite.Email,
		FirstName:       invite.FirstName,
		LastName:        invite.LastName,
		IsActive:        true,
		IsEmailVerified: true,
		TenantID:        invite.TenantID,
	}

	query = `
		INSERT INTO users (username, email, first_name, last_name, is_active, is_email_verified, tenant_id, password_hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING user_id, created_at, updated_at
	`

	err = tx.QueryRowContext(ctx, query,
		user.Username, user.Email, user.FirstName, user.LastName,
		user.IsActive, user.IsEmailVerified, user.TenantID, passwordHash,
	).Scan(&user.ID, &user.CreatedAt, &user.UpdatedAt)

	if err != nil {
		if strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "unique") {
			return nil, ErrUsernameTaken
		}
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	// Get invite roles and assign to user
	roleIDs, err := s.getInviteRolesInTx(ctx, tx, invite.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to get invite roles: %w", err)
	}

	for _, roleID := range roleIDs {
		err = s.assignUserRoleInTx(ctx, tx, user.ID, roleID, user.TenantID)
		if err != nil {
			return nil, fmt.Errorf("failed to assign user role: %w", err)
		}
	}

	// Mark invite as accepted
	_, err = tx.ExecContext(ctx,
		`UPDATE user_invites_uuid SET accepted_at = NOW(), invite_status = 'accepted' WHERE invite_id = $1`,
		invite.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to mark invite as accepted: %w", err)
	}

	// Commit transaction
	err = tx.Commit()
	if err != nil {
		return nil, fmt.Errorf("failed to commit transaction: %w", err)
	}

	if s.OnInviteAccepted != nil {
		s.OnInviteAccepted(ctx, invite.InvitedBy, user.Username, user.Email)
	}
	return s.GetUserByID(ctx, user.ID)
}

// SetPassword stores a new password hash, clears the forced-change flag and
// signs the user out of every existing session.
func (s *UserManagementService) SetPassword(ctx context.Context, userID uuid.UUID, passwordHash string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE users SET password_hash = $2, force_password_change = false,
		       session_version = COALESCE(session_version, 0) + 1, updated_at = NOW()
		WHERE user_id = $1`, userID, passwordHash)
	if err != nil {
		return fmt.Errorf("failed to update password: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}

// RevokeSessions signs a user out of every session.
func (s *UserManagementService) RevokeSessions(ctx context.Context, userID uuid.UUID) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET session_version = COALESCE(session_version, 0) + 1, updated_at = NOW() WHERE user_id = $1`, userID)
	return err
}

// RoleAssignableInTenant reports whether roleID may be given to users of
// tenantID: a role of that tenant, or a built-in system role.
func (s *UserManagementService) RoleAssignableInTenant(ctx context.Context, roleID, tenantID uuid.UUID) (bool, error) {
	var ok bool
	err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM roles WHERE role_id = $1 AND (tenant_id = $2 OR is_system_role = true))`,
		roleID, tenantID).Scan(&ok)
	return ok, err
}

// AssignUserRole assigns a role to a user
func (s *UserManagementService) AssignUserRole(ctx context.Context, userID, roleID, tenantID uuid.UUID) error {
	return s.assignUserRoleInTx(ctx, s.db, userID, roleID, tenantID)
}

// RemoveUserRole removes a role from a user
func (s *UserManagementService) RemoveUserRole(ctx context.Context, userID, roleID uuid.UUID) error {
	query := `DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2`

	result, err := s.db.ExecContext(ctx, query, userID, roleID)
	if err != nil {
		return fmt.Errorf("failed to remove user role: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return fmt.Errorf("user role assignment not found")
	}

	return nil
}

// Helper methods
func (s *UserManagementService) getUserRoles(ctx context.Context, userID uuid.UUID) ([]models.Role, error) {
	query := `
		SELECT r.role_id, r.name, r.display_name, r.description, r.is_system_role, r.created_at, r.updated_at
		FROM roles r
		JOIN user_roles ur ON r.role_id = ur.role_id
		WHERE ur.user_id = $1
		ORDER BY r.name
	`

	rows, err := s.db.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roles []models.Role
	for rows.Next() {
		var role models.Role
		err := rows.Scan(
			&role.ID, &role.Name, &role.DisplayName, &role.Description,
			&role.IsSystemRole, &role.CreatedAt, &role.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		roles = append(roles, role)
	}

	return roles, nil
}

func (s *UserManagementService) getUserPermissions(ctx context.Context, userID uuid.UUID) ([]models.Permission, error) {
	query := `
		SELECT DISTINCT p.permission_id, p.name, p.resource, p.action, p.description, p.created_at
		FROM permissions p
		JOIN role_permissions rp ON p.permission_id = rp.permission_id
		JOIN user_roles ur ON rp.role_id = ur.role_id
		WHERE ur.user_id = $1
		ORDER BY p.resource, p.action
	`

	rows, err := s.db.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var permissions []models.Permission
	for rows.Next() {
		var permission models.Permission
		err := rows.Scan(
			&permission.ID, &permission.Name, &permission.Resource,
			&permission.Action, &permission.Description, &permission.CreatedAt,
		)
		if err != nil {
			return nil, err
		}
		permissions = append(permissions, permission)
	}

	return permissions, nil
}

// Invite errors the API maps to specific responses.
var (
	ErrInviteRoleNotAssignable = errors.New("role cannot be assigned in this tenant")
	ErrUsernameTaken           = errors.New("username or email is already in use")
	ErrInviteInvalid           = errors.New("invalid or expired invite token")
)

// HashInviteToken is how invite tokens are stored: a database leak does not
// reveal usable invitation links.
func HashInviteToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// InvitePreview is what an invitee sees before accepting.
type InvitePreview struct {
	Email      string    `json:"email"`
	FirstName  *string   `json:"first_name,omitempty"`
	LastName   *string   `json:"last_name,omitempty"`
	TenantName string    `json:"tenant_name"`
	ExpiresAt  time.Time `json:"expires_at"`
	// TenantID is for checks such as the tenant's password policy; not sent to clients.
	TenantID uuid.UUID `json:"-"`
}

// PreviewInvite returns the details of a valid, pending invite.
func (s *UserManagementService) PreviewInvite(ctx context.Context, token string) (*InvitePreview, error) {
	p := &InvitePreview{}
	err := s.db.QueryRowContext(ctx, `
		SELECT i.email, i.first_name, i.last_name, COALESCE(t.name, ''), i.expires_at, i.tenant_id
		FROM user_invites_uuid i JOIN tenants t ON t.tenant_id = i.tenant_id
		WHERE i.invite_token = $1 AND i.token_hashed AND i.accepted_at IS NULL AND i.expires_at > NOW()
		  AND COALESCE(i.invite_status, '') <> 'cancelled'`, HashInviteToken(token)).
		Scan(&p.Email, &p.FirstName, &p.LastName, &p.TenantName, &p.ExpiresAt, &p.TenantID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInviteInvalid
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (s *UserManagementService) generateInviteToken() (string, error) {
	bytes := make([]byte, 32)
	_, err := rand.Read(bytes)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

func (s *UserManagementService) associateInviteRoles(ctx context.Context, inviteID uuid.UUID, roleIDs []uuid.UUID, tenantID uuid.UUID) error {
	for _, roleID := range roleIDs {
		query := `INSERT INTO user_invite_roles_uuid (invite_id, role_id, tenant_id) VALUES ($1, $2, $3)`
		_, err := s.db.ExecContext(ctx, query, inviteID, roleID, tenantID)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *UserManagementService) getInviteRoles(ctx context.Context, inviteID uuid.UUID) ([]uuid.UUID, error) {
	query := `SELECT role_id FROM user_invite_roles_uuid WHERE invite_id = $1`

	rows, err := s.db.QueryContext(ctx, query, inviteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roleIDs []uuid.UUID
	for rows.Next() {
		var roleID uuid.UUID
		err := rows.Scan(&roleID)
		if err != nil {
			return nil, err
		}
		roleIDs = append(roleIDs, roleID)
	}

	return roleIDs, nil
}

func (s *UserManagementService) getInviteRolesInTx(ctx context.Context, tx *sql.Tx, inviteID uuid.UUID) ([]uuid.UUID, error) {
	query := `SELECT role_id FROM user_invite_roles_uuid WHERE invite_id = $1`

	rows, err := tx.QueryContext(ctx, query, inviteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roleIDs []uuid.UUID
	for rows.Next() {
		var roleID uuid.UUID
		err := rows.Scan(&roleID)
		if err != nil {
			return nil, err
		}
		roleIDs = append(roleIDs, roleID)
	}

	return roleIDs, nil
}

func (s *UserManagementService) assignUserRoleInTx(ctx context.Context, tx interface {
	ExecContext(context.Context, string, ...interface{}) (sql.Result, error)
}, userID, roleID, tenantID uuid.UUID) error {
	query := `
		INSERT INTO user_roles (tenant_id, user_id, role_id, assigned_at)
		VALUES ($1, $2, $3, NOW())
		ON CONFLICT (tenant_id, user_id, role_id) DO NOTHING
	`

	_, err := tx.ExecContext(ctx, query, tenantID, userID, roleID)
	if err != nil {
		return fmt.Errorf("failed to assign user role: %w", err)
	}

	return nil
}

// GetRoles returns the tenant's roles (built-in and custom) for choosing
// roles to assign.
func (s *UserManagementService) GetRoles(ctx context.Context, tenantID uuid.UUID) ([]models.Role, error) {
	query := `
		SELECT role_id, name, COALESCE(display_name, name), COALESCE(description, ''),
		       COALESCE(is_system_role, false), created_at, updated_at
		FROM roles
		WHERE tenant_id = $1
		ORDER BY name
	`

	rows, err := s.db.QueryContext(ctx, query, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to query roles: %w", err)
	}
	defer rows.Close()

	var roles []models.Role
	for rows.Next() {
		var role models.Role
		err := rows.Scan(
			&role.ID, &role.Name, &role.DisplayName, &role.Description,
			&role.IsSystemRole, &role.CreatedAt, &role.UpdatedAt,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan role: %w", err)
		}
		roles = append(roles, role)
	}

	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("row iteration error: %w", err)
	}

	return roles, nil
}

// sendInvitationEmailWithRetry sends invitation email with exponential backoff retry logic
func (s *UserManagementService) sendInvitationEmailWithRetry(ctx context.Context, invite *UserInvite, sentBy uuid.UUID) error {
	maxRetries := 3
	baseDelay := time.Second

	var lastErr error
	for attempt := 0; attempt < maxRetries; attempt++ {
		// Update last attempt timestamp
		now := time.Now()
		invite.LastEmailAttemptAt = &now

		// Build user name for email
		firstName := "User"
		if invite.FirstName != nil {
			firstName = *invite.FirstName
		}
		lastName := ""
		if invite.LastName != nil {
			lastName = *invite.LastName
		}

		// Send email, through the tenant's SMTP server when it has one
		err := s.emailService.SendUserInvitationWithTenant(invite.TenantID, invite.Email, firstName, lastName, invite.InviteToken)

		// Log the email attempt
		_ = s.logEmailAttempt(ctx, invite.ID, "initial", err, sentBy)
		if errors.Is(err, ErrEmailNotConfigured) {
			// Retrying cannot help; record it so the admin sees why
			s.recordInviteEmailFailure(ctx, invite.ID, err, nil)
			return err
		}

		if err == nil {
			// Success - update invite record
			updateQuery := `
				UPDATE user_invites_uuid 
				SET email_status = 'sent', 
				    email_sent_at = NOW(),
				    invite_status = 'sent',
				    email_retry_count = $1,
				    last_email_attempt_at = NOW()
				WHERE invite_id = $2
			`
			_, updateErr := s.db.ExecContext(ctx, updateQuery, attempt+1, invite.ID)
			if updateErr != nil {
				return fmt.Errorf("email sent but failed to update status: %w", updateErr)
			}
			return nil
		}

		lastErr = err

		// Don't retry on last attempt
		if attempt < maxRetries-1 {
			// Exponential backoff: 1s, 2s; stop early if the request goes away
			select {
			case <-time.After(baseDelay * time.Duration(1<<uint(attempt))):
			case <-ctx.Done():
				attempt = maxRetries
			}
		}
	}

	// All retries failed - update invite with error
	retries := maxRetries
	s.recordInviteEmailFailure(ctx, invite.ID, lastErr, &retries)
	return fmt.Errorf("failed to send email after %d attempts: %w", maxRetries, lastErr)
}

// InviteEmailProblem is what administrators are told about an invitation
// email that was not sent. The SMTP error itself (server names, addresses,
// authentication details) stays in the server log.
func InviteEmailProblem(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrEmailNotConfigured):
		return "Email is not configured. Set up an SMTP server under Settings > Email, then resend the invitation."
	default:
		return "The email server did not accept the message. Check the SMTP settings under Settings > Email, then resend the invitation."
	}
}

// recordInviteEmailFailure marks the invite's email as failed with a safe
// explanation and logs the underlying error. retries, when set, is stored as
// the attempt count; otherwise the count is increased by one.
func (s *UserManagementService) recordInviteEmailFailure(ctx context.Context, inviteID uuid.UUID, err error, retries *int) {
	slog.WarnContext(ctx, "invitation email not sent", "component", "invites", "invite_id", inviteID, "error", err)
	query := `UPDATE user_invites_uuid SET email_status = 'failed', email_error_message = $1,
		email_retry_count = COALESCE(email_retry_count, 0) + 1, last_email_attempt_at = NOW() WHERE invite_id = $2`
	args := []interface{}{InviteEmailProblem(err), inviteID}
	if retries != nil {
		query = `UPDATE user_invites_uuid SET email_status = 'failed', email_error_message = $1,
			email_retry_count = $3, last_email_attempt_at = NOW() WHERE invite_id = $2`
		args = append(args, *retries)
	}
	if _, uerr := s.db.ExecContext(ctx, query, args...); uerr != nil {
		slog.ErrorContext(ctx, "could not record invitation email failure", "component", "invites", "invite_id", inviteID, "error", uerr)
	}
}

// ResendInvite resends an invitation email for a pending invite
func (s *UserManagementService) ResendInvite(ctx context.Context, tenantID, inviteID uuid.UUID, sentBy uuid.UUID) error {
	// Get invite details (only in the caller's tenant)
	var invite UserInvite
	query := `
		SELECT invite_id, email, first_name, last_name, expires_at,
		       accepted_at, COALESCE(email_retry_count, 0), COALESCE(invite_status, ''), tenant_id
		FROM user_invites_uuid
		WHERE invite_id = $1 AND tenant_id = $2
	`

	err := s.db.QueryRowContext(ctx, query, inviteID, tenantID).Scan(
		&invite.ID, &invite.Email, &invite.FirstName, &invite.LastName,
		&invite.ExpiresAt, &invite.AcceptedAt,
		&invite.EmailRetryCount, &invite.InviteStatus, &invite.TenantID,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("invite not found")
		}
		return fmt.Errorf("failed to get invite: %w", err)
	}

	// Validate invite can be resent
	if invite.AcceptedAt != nil {
		return fmt.Errorf("invite already accepted")
	}

	if invite.InviteStatus == "cancelled" {
		return fmt.Errorf("invite has been cancelled")
	}

	if time.Now().After(invite.ExpiresAt) {
		return fmt.Errorf("invite has expired")
	}

	// Prevent spam - limit to 10 resends
	if invite.EmailRetryCount >= 10 {
		return fmt.Errorf("maximum resend limit reached (10)")
	}

	// Send the email
	firstName := "User"
	if invite.FirstName != nil {
		firstName = *invite.FirstName
	}
	lastName := ""
	if invite.LastName != nil {
		lastName = *invite.LastName
	}

	// Only the token's hash is stored, so a resend issues a new token; the
	// link in any earlier email stops working.
	token, err := s.generateInviteToken()
	if err != nil {
		return fmt.Errorf("failed to generate invite token: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE user_invites_uuid SET invite_token = $1, token_hashed = true WHERE invite_id = $2 AND tenant_id = $3`,
		HashInviteToken(token), invite.ID, tenantID); err != nil {
		return fmt.Errorf("failed to rotate invite token: %w", err)
	}
	if s.emailService == nil {
		s.recordInviteEmailFailure(ctx, invite.ID, ErrEmailNotConfigured, nil)
		return ErrEmailNotConfigured
	}
	err = s.emailService.SendUserInvitationWithTenant(tenantID, invite.Email, firstName, lastName, token)

	// Log the resend attempt
	_ = s.logEmailAttempt(ctx, invite.ID, "resend", err, sentBy)

	if err != nil {
		s.recordInviteEmailFailure(ctx, invite.ID, err, nil)
		return fmt.Errorf("failed to resend invitation email: %w", err)
	}

	// Update successful resend
	updateQuery := `
		UPDATE user_invites_uuid 
		SET email_status = 'sent',
		    email_sent_at = NOW(),
		    invite_status = 'sent',
		    email_retry_count = email_retry_count + 1,
		    last_email_attempt_at = NOW(),
		    email_error_message = NULL
		WHERE invite_id = $1
	`
	_, err = s.db.ExecContext(ctx, updateQuery, invite.ID)
	return err
}

// CancelInvite cancels a pending user invitation
func (s *UserManagementService) CancelInvite(ctx context.Context, tenantID, inviteID uuid.UUID, cancelledBy uuid.UUID) error {
	// Verify invite exists and is cancellable
	var inviteStatus string
	var acceptedAt *time.Time
	err := s.db.QueryRowContext(ctx,
		"SELECT COALESCE(invite_status, ''), accepted_at FROM user_invites_uuid WHERE invite_id = $1 AND tenant_id = $2",
		inviteID, tenantID,
	).Scan(&inviteStatus, &acceptedAt)

	if err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("invite not found")
		}
		return fmt.Errorf("failed to get invite: %w", err)
	}

	if acceptedAt != nil {
		return fmt.Errorf("cannot cancel accepted invite")
	}

	if inviteStatus == "cancelled" {
		return fmt.Errorf("invite already cancelled")
	}

	// Update invite status
	updateQuery := `
		UPDATE user_invites_uuid 
		SET invite_status = 'cancelled',
		    cancelled_at = NOW(),
		    cancelled_by = $1
		WHERE invite_id = $2 AND tenant_id = $3 AND accepted_at IS NULL
	`

	result, err := s.db.ExecContext(ctx, updateQuery, cancelledBy, inviteID, tenantID)
	if err != nil {
		return fmt.Errorf("failed to cancel invite: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return fmt.Errorf("invite not found or already processed")
	}

	return nil
}

// logEmailAttempt logs an email send attempt to the audit table
func (s *UserManagementService) logEmailAttempt(ctx context.Context, inviteID uuid.UUID, emailType string, err error, sentBy uuid.UUID) error {
	status := "sent"
	var errorMsg *string
	var smtpResponse *string

	if err != nil {
		status = "failed"
		errStr := err.Error()
		errorMsg = &errStr
	}

	query := `
		INSERT INTO user_invite_email_logs (
			invite_id, email_type, status, smtp_response, error_message, sent_by
		) VALUES ($1, $2, $3, $4, $5, $6)
	`

	_, logErr := s.db.ExecContext(ctx, query, inviteID, emailType, status, smtpResponse, errorMsg, sentBy)
	if logErr != nil {
		// Don't fail the main operation if logging fails, but return the error for monitoring
		return fmt.Errorf("failed to log email attempt: %w", logErr)
	}

	return nil
}

// GetInviteStatistics returns comprehensive statistics for user invitations
func (s *UserManagementService) GetInviteStatistics(ctx context.Context, tenantID uuid.UUID) (map[string]interface{}, error) {
	query := `SELECT * FROM get_invite_statistics($1)`

	var stats struct {
		TotalInvites      int64
		PendingInvites    int64
		SentInvites       int64
		AcceptedInvites   int64
		ExpiredInvites    int64
		FailedEmails      int64
		AvgAcceptanceTime *string // interval as string
	}

	err := s.db.QueryRowContext(ctx, query, tenantID).Scan(
		&stats.TotalInvites,
		&stats.PendingInvites,
		&stats.SentInvites,
		&stats.AcceptedInvites,
		&stats.ExpiredInvites,
		&stats.FailedEmails,
		&stats.AvgAcceptanceTime,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to get invite statistics: %w", err)
	}

	result := map[string]interface{}{
		"total_invites":       stats.TotalInvites,
		"pending_invites":     stats.PendingInvites,
		"sent_invites":        stats.SentInvites,
		"accepted_invites":    stats.AcceptedInvites,
		"expired_invites":     stats.ExpiredInvites,
		"failed_emails":       stats.FailedEmails,
		"avg_acceptance_time": stats.AvgAcceptanceTime,
	}

	return result, nil
}

// GetInviteEmailLogs retrieves email logs for an invitation
func (s *UserManagementService) GetInviteEmailLogs(ctx context.Context, tenantID, inviteID uuid.UUID) ([]map[string]interface{}, error) {
	query := `
		SELECT l.log_id, l.email_type, l.status, l.smtp_response, l.error_message, l.sent_by, l.created_at
		FROM user_invite_email_logs l
		JOIN user_invites_uuid i ON i.invite_id = l.invite_id
		WHERE l.invite_id = $1 AND i.tenant_id = $2
		ORDER BY l.created_at DESC
	`

	rows, err := s.db.QueryContext(ctx, query, inviteID, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to query email logs: %w", err)
	}
	defer rows.Close()

	var logs []map[string]interface{}
	for rows.Next() {
		var logID uuid.UUID
		var emailType, status string
		var smtpResponse, errorMessage *string
		var sentBy *uuid.UUID
		var createdAt time.Time

		err := rows.Scan(&logID, &emailType, &status, &smtpResponse, &errorMessage, &sentBy, &createdAt)
		if err != nil {
			return nil, fmt.Errorf("failed to scan email log: %w", err)
		}

		log := map[string]interface{}{
			"log_id":        logID,
			"email_type":    emailType,
			"status":        status,
			"smtp_response": smtpResponse,
			"error_message": errorMessage,
			"sent_by":       sentBy,
			"created_at":    createdAt,
		}
		logs = append(logs, log)
	}

	return logs, nil
}
