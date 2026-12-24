package service

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
)

type ArtifactService struct {
	repo *repository.ArtifactRepository
	db   *sql.DB
}

func NewArtifactService(repo *repository.ArtifactRepository, db *sql.DB) *ArtifactService {
	return &ArtifactService{
		repo: repo,
		db:   db,
	}
}

func (s *ArtifactService) Create(artifact *models.Artifact) error {
	return s.repo.Create(artifact)
}

// CreateNew records an artifact that must not exist yet (repository.ErrArtifactExists).
func (s *ArtifactService) CreateNew(artifact *models.Artifact) error {
	return s.repo.CreateNew(artifact)
}

func (s *ArtifactService) GetByID(id uuid.UUID) (*models.Artifact, error) {
	return s.repo.GetByID(id)
}

func (s *ArtifactService) List(filter *models.ArtifactFilter) ([]models.Artifact, int, error) {
	return s.repo.List(filter)
}

func (s *ArtifactService) Delete(id uuid.UUID) error {
	return s.repo.Delete(id)
}

// Tenant-aware methods for multi-tenant isolation
func (s *ArtifactService) ListByTenant(tenantID uuid.UUID, filter *models.ArtifactFilter) ([]models.Artifact, int, error) {
	return s.repo.ListByTenant(tenantID, filter)
}

// ListByTenantContext is ListByTenant bound to a request context.
func (s *ArtifactService) ListByTenantContext(ctx context.Context, tenantID uuid.UUID, filter *models.ArtifactFilter) ([]models.Artifact, int, error) {
	return s.repo.ListByTenantContext(ctx, tenantID, filter)
}

// SummaryByTenant aggregates the artifacts a filter matches across the tenant.
func (s *ArtifactService) SummaryByTenant(ctx context.Context, tenantID uuid.UUID, filter *models.ArtifactFilter) (*repository.ArtifactSummary, error) {
	return s.repo.SummaryByTenant(ctx, tenantID, filter)
}

// StreamByTenant calls fn for each artifact a filter matches, up to max.
func (s *ArtifactService) StreamByTenant(ctx context.Context, tenantID uuid.UUID, filter *models.ArtifactFilter, max int, fn func(*models.Artifact) error) error {
	return s.repo.StreamByTenant(ctx, tenantID, filter, max, fn)
}

func (s *ArtifactService) GetByIDAndTenant(id, tenantID uuid.UUID) (*models.Artifact, error) {
	return s.repo.GetByIDAndTenant(id, tenantID)
}

func (s *ArtifactService) CreateWithTenant(tenantID uuid.UUID, artifact *models.Artifact) error {
	artifact.TenantID = tenantID
	return s.repo.Create(artifact)
}

func (s *ArtifactService) DeleteByTenant(id, tenantID uuid.UUID) error {
	return s.repo.DeleteByTenant(id, tenantID)
}

func (s *ArtifactService) IncrementDownloads(id uuid.UUID) error {
	return s.repo.IncrementDownloads(id)
}

func (s *ArtifactService) GetByNameVersionType(name, version, artifactType string) ([]models.Artifact, error) {
	// Use search to find artifacts matching name, version and type
	searchQuery := name + " " + version
	filter := &models.ArtifactFilter{
		Search: searchQuery,
		Types:  []string{artifactType},
		Limit:  10,
	}
	artifacts, _, err := s.repo.List(filter)
	if err != nil {
		return nil, err
	}

	// Filter results to exact matches
	var exactMatches []models.Artifact
	for _, artifact := range artifacts {
		if artifact.Name == name && artifact.Version == version && artifact.Type == artifactType {
			exactMatches = append(exactMatches, artifact)
		}
	}

	return exactMatches, nil
}

func (s *ArtifactService) GetDashboardStats() (map[string]interface{}, error) {
	startTime := time.Now()
	slog.Debug("calculating dashboard statistics")

	// Query 1: Total artifacts and total storage
	var totalArtifacts int64
	var totalStorageBytes int64
	query1 := `
		SELECT 
			COUNT(*) as total_artifacts,
			COALESCE(SUM(size), 0) as total_storage
		FROM artifacts
	`
	err := s.db.QueryRow(query1).Scan(&totalArtifacts, &totalStorageBytes)
	if err != nil {
		slog.Error("dashboard artifact statistics query failed", "error", err)
		return nil, fmt.Errorf("failed to query artifact statistics: %w", err)
	}

	// Query 2: Downloads today
	var downloadsToday int64
	query2 := `
		SELECT COUNT(*)
		FROM artifact_downloads
		WHERE download_timestamp >= CURRENT_DATE
			AND success = true
	`
	err = s.db.QueryRow(query2).Scan(&downloadsToday)
	if err != nil {
		slog.Warn("dashboard downloads today query failed, using 0", "error", err)
		// Don't fail, just set to 0
		downloadsToday = 0
	}

	// Query 3: Active users (users who downloaded in last 7 days)
	var activeUsers int64
	query3 := `
		SELECT COUNT(DISTINCT user_id)
		FROM artifact_downloads
		WHERE download_timestamp >= CURRENT_DATE - INTERVAL '7 days'
			AND user_id IS NOT NULL
			AND success = true
	`
	err = s.db.QueryRow(query3).Scan(&activeUsers)
	if err != nil {
		slog.Warn("dashboard active users query failed, using 0", "error", err)
		activeUsers = 0
	}

	// Query 4: Additional statistics - downloads this week and month
	var downloadsThisWeek, downloadsThisMonth int64
	query4 := `
		SELECT 
			COUNT(*) FILTER (WHERE download_timestamp >= CURRENT_DATE - INTERVAL '7 days') as week,
			COUNT(*) FILTER (WHERE download_timestamp >= CURRENT_DATE - INTERVAL '30 days') as month
		FROM artifact_downloads
		WHERE success = true
	`
	err = s.db.QueryRow(query4).Scan(&downloadsThisWeek, &downloadsThisMonth)
	if err != nil {
		slog.Warn("dashboard download trends query failed, using 0", "error", err)
		downloadsThisWeek = 0
		downloadsThisMonth = 0
	}

	// Query 5: Artifact type breakdown
	artifactsByType := make(map[string]int64)
	query5 := `
		SELECT type, COUNT(*) as count
		FROM artifacts
		GROUP BY type
		ORDER BY count DESC
		LIMIT 10
	`
	rows, err := s.db.Query(query5)
	if err != nil {
		slog.Warn("dashboard artifact types query failed", "error", err)
	} else {
		defer rows.Close()
		for rows.Next() {
			var artifactType string
			var count int64
			if err := rows.Scan(&artifactType, &count); err == nil {
				artifactsByType[artifactType] = count
			}
		}
	}

	// Query 6: Storage breakdown by type
	storageByType := make(map[string]int64)
	query6 := `
		SELECT type, COALESCE(SUM(size), 0) as total_size
		FROM artifacts
		GROUP BY type
		ORDER BY total_size DESC
		LIMIT 10
	`
	rows, err = s.db.Query(query6)
	if err != nil {
		slog.Warn("dashboard storage by type query failed", "error", err)
	} else {
		defer rows.Close()
		for rows.Next() {
			var artifactType string
			var totalSize int64
			if err := rows.Scan(&artifactType, &totalSize); err == nil {
				storageByType[artifactType] = totalSize
			}
		}
	}

	// Query 7: Recent uploads (last 24 hours)
	var recentUploads int64
	query7 := `
		SELECT COUNT(*)
		FROM artifacts
		WHERE uploaded_at >= CURRENT_TIMESTAMP - INTERVAL '24 hours'
	`
	err = s.db.QueryRow(query7).Scan(&recentUploads)
	if err != nil {
		slog.Warn("dashboard recent uploads query failed, using 0", "error", err)
		recentUploads = 0
	}

	// Query 8: Total unique repositories with artifacts
	var totalRepositories int64
	query8 := `
		SELECT COUNT(DISTINCT repository_id)
		FROM artifacts
	`
	err = s.db.QueryRow(query8).Scan(&totalRepositories)
	if err != nil {
		slog.Warn("dashboard repositories query failed, using 0", "error", err)
		totalRepositories = 0
	}

	// Format storage size in human-readable format
	totalStorageStr := formatBytes(totalStorageBytes)

	// Build comprehensive statistics response
	stats := map[string]interface{}{
		// Core metrics
		"totalArtifacts":    totalArtifacts,
		"totalStorage":      totalStorageStr,
		"totalStorageBytes": totalStorageBytes,
		"downloadsToday":    downloadsToday,
		"activeUsers":       activeUsers,

		// Trend metrics
		"downloadsThisWeek":  downloadsThisWeek,
		"downloadsThisMonth": downloadsThisMonth,
		"recentUploads":      recentUploads,

		// Breakdown metrics
		"artifactsByType":   artifactsByType,
		"storageByType":     storageByType,
		"totalRepositories": totalRepositories,

		// Metadata
		"generatedAt": time.Now().Format(time.RFC3339),
	}

	elapsed := time.Since(startTime).Milliseconds()
	slog.Debug("dashboard statistics calculated",
		"artifacts", totalArtifacts, "storage", totalStorageStr, "downloads_today", downloadsToday,
		"active_users", activeUsers, "duration_ms", elapsed)

	return stats, nil
}
