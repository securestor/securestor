package service

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
)

// UserSessionService handles user session tracking
type UserSessionService struct {
	db           *sql.DB
	auditService *AuditLogService
}

// UserSession represents an active user session
type UserSession struct {
	ID           string                 `json:"id"`
	UserID       string                 `json:"user_id"`
	IPAddress    string                 `json:"ip_address"`
	UserAgent    string                 `json:"user_agent"`
	CreatedAt    time.Time              `json:"created_at"`
	LastActivity time.Time              `json:"last_activity"`
	ExpiresAt    time.Time              `json:"expires_at"`
	IsActive     bool                   `json:"is_active"`
	Metadata     map[string]interface{} `json:"metadata,omitempty"`
}

// SessionStats represents session statistics
type SessionStats struct {
	ActiveSessions   int64   `json:"active_sessions"`
	TotalSessions    int64   `json:"total_sessions"`
	UniqueUsers      int64   `json:"unique_users"`
	AverageSession   float64 `json:"average_session_minutes"`
	SessionsToday    int64   `json:"sessions_today"`
	ActiveUsersToday int64   `json:"active_users_today"`
}

// NewUserSessionService creates a new user session service
func NewUserSessionService(db *sql.DB, auditService *AuditLogService) *UserSessionService {
	service := &UserSessionService{
		db:           db,
		auditService: auditService,
	}

	// Start cleanup routine
	go service.startCleanupRoutine()

	return service
}

// CreateSession creates a new user session. It writes no audit entry: the
// caller knows how the user signed in and records that once.
func (s *UserSessionService) CreateSession(ctx context.Context, tenantID, userID, ipAddress, userAgent string) (*UserSession, error) {
	sessionID, err := generateSessionID()
	if err != nil {
		return nil, fmt.Errorf("failed to generate session ID: %w", err)
	}

	session := &UserSession{
		ID:           sessionID,
		UserID:       userID,
		IPAddress:    ipAddress,
		UserAgent:    userAgent,
		CreatedAt:    time.Now(),
		LastActivity: time.Now(),
		ExpiresAt:    time.Now().Add(24 * time.Hour), // 24 hour expiry
		IsActive:     true,
	}

	// Insert into database
	query := `
		INSERT INTO user_sessions (
			id, user_id, ip_address, user_agent, created_at, 
			last_activity, expires_at, is_active
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`

	_, err = s.db.ExecContext(ctx, query,
		session.ID, session.UserID, session.IPAddress, session.UserAgent,
		session.CreatedAt, session.LastActivity, session.ExpiresAt, session.IsActive,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create session: %w", err)
	}

	slog.InfoContext(ctx, "session created", "session_id", sessionID, "user_id", userID, "tenant_id", tenantID)
	return session, nil
}

// GetSession retrieves a session by ID
func (s *UserSessionService) GetSession(ctx context.Context, sessionID string) (*UserSession, error) {
	query := `
		SELECT id, user_id, ip_address, user_agent, created_at, 
			   last_activity, expires_at, is_active
		FROM user_sessions 
		WHERE id = $1`

	var session UserSession
	err := s.db.QueryRowContext(ctx, query, sessionID).Scan(
		&session.ID, &session.UserID, &session.IPAddress, &session.UserAgent,
		&session.CreatedAt, &session.LastActivity, &session.ExpiresAt, &session.IsActive,
	)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to get session: %w", err)
	}

	// Check if session is expired
	if time.Now().After(session.ExpiresAt) || !session.IsActive {
		return nil, nil
	}

	return &session, nil
}

// GetActiveSessions returns all active sessions for a user
func (s *UserSessionService) GetActiveSessions(ctx context.Context, userID string) ([]*UserSession, error) {
	query := `
		SELECT id, user_id, ip_address, user_agent, created_at, 
			   last_activity, expires_at, is_active
		FROM user_sessions 
		WHERE user_id = $1 AND is_active = true AND expires_at > $2
		ORDER BY last_activity DESC`

	rows, err := s.db.QueryContext(ctx, query, userID, time.Now())
	if err != nil {
		return nil, fmt.Errorf("failed to get active sessions: %w", err)
	}
	defer rows.Close()

	var sessions []*UserSession
	for rows.Next() {
		var session UserSession
		err := rows.Scan(
			&session.ID, &session.UserID, &session.IPAddress, &session.UserAgent,
			&session.CreatedAt, &session.LastActivity, &session.ExpiresAt, &session.IsActive,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan session: %w", err)
		}
		sessions = append(sessions, &session)
	}

	return sessions, nil
}

// GetSessionStats returns session statistics
func (s *UserSessionService) GetSessionStats(ctx context.Context) (*SessionStats, error) {
	now := time.Now()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())

	query := `
		SELECT 
			COUNT(CASE WHEN is_active = true AND expires_at > $1 THEN 1 END) as active_sessions,
			COUNT(*) as total_sessions,
			COUNT(DISTINCT user_id) as unique_users,
			COALESCE(AVG(EXTRACT(EPOCH FROM (COALESCE(last_activity, created_at) - created_at))/60), 0) as avg_session_minutes,
			COUNT(CASE WHEN created_at >= $2 THEN 1 END) as sessions_today,
			COUNT(DISTINCT CASE WHEN created_at >= $2 THEN user_id END) as active_users_today
		FROM user_sessions`

	var stats SessionStats
	err := s.db.QueryRowContext(ctx, query, now, today).Scan(
		&stats.ActiveSessions, &stats.TotalSessions, &stats.UniqueUsers,
		&stats.AverageSession, &stats.SessionsToday, &stats.ActiveUsersToday,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to get session stats: %w", err)
	}

	return &stats, nil
}

// CleanupExpiredSessions removes expired sessions
func (s *UserSessionService) CleanupExpiredSessions(ctx context.Context) error {
	query := `
		UPDATE user_sessions 
		SET is_active = false 
		WHERE expires_at <= $1 AND is_active = true`

	result, err := s.db.ExecContext(ctx, query, time.Now())
	if err != nil {
		return fmt.Errorf("failed to cleanup expired sessions: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected > 0 {
		slog.InfoContext(ctx, "expired sessions cleaned up", "count", rowsAffected)
	}

	return nil
}

// startCleanupRoutine starts a background routine to cleanup expired sessions
func (s *UserSessionService) startCleanupRoutine() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for t := range ticker.C {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := s.CleanupExpiredSessions(ctx)
		if err != nil {
			slog.WarnContext(ctx, "expired session cleanup failed", "scheduled_at", t, "error", err)
		}
		cancel()
	}
}

// generateSessionID generates a random UUID session ID
func generateSessionID() (string, error) {
	id := uuid.New()
	return id.String(), nil
}
