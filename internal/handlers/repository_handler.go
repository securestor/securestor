package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/remoteupstream"
	"github.com/securestor/securestor/internal/repoaccess"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/validation"
	"github.com/securestor/securestor/internal/zones"
)

// RepositoryHandler handles repository management endpoints using Gin framework
type RepositoryHandler struct {
	repositoryService *service.RepositoryService
	artifactService   *service.ArtifactService
	// virtualMembers stores a new virtual repository's members (set by
	// SetVirtualMembers); without it virtual repositories cannot be created.
	virtualMembers func(c *gin.Context, repo *models.Repository, members []uuid.UUID, deploy *uuid.UUID) bool
	reach          func(ctx context.Context, rawURL string) error
	// zoneFor returns the storage zone of a new repository (set by SetZones)
	zoneFor func(ctx context.Context, tenantID uuid.UUID, asked *uuid.UUID) (uuid.UUID, error)
}

// SetVirtualMembers enables creating virtual repositories with members.
func (h *RepositoryHandler) SetVirtualMembers(fn func(c *gin.Context, repo *models.Repository, members []uuid.UUID, deploy *uuid.UUID) bool) {
	h.virtualMembers = fn
}

// visibleOnly drops repositories the caller may not see (per-repository permissions).
func visibleOnly[T any](c *gin.Context, items []T, id func(T) uuid.UUID) ([]T, bool) {
	hidden, err := repoaccess.HiddenFor(c)
	if err != nil {
		respondInternal(c, err, "")
		return nil, false
	}
	if len(hidden) == 0 {
		return items, true
	}
	out := make([]T, 0, len(items))
	for _, it := range items {
		if !hidden[id(it)] {
			out = append(out, it)
		}
	}
	return out, true
}

// NewRepositoryHandler creates a new Gin-based repository handler
func NewRepositoryHandler(repositoryService *service.RepositoryService, artifactService *service.ArtifactService) *RepositoryHandler {
	return &RepositoryHandler{
		repositoryService: repositoryService,
		artifactService:   artifactService,
		reach:             reachUpstream,
	}
}

// reachUpstream reports whether a public registry answers, over the same kind
// of connection the proxy uses. Any answer but a server error counts: the
// Docker registry, for one, answers its bare address with "not found".
func reachUpstream(ctx context.Context, rawURL string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	client := newProxyHTTPClient(proxyConfig{}, func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse })
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("the registry answered %s", resp.Status)
	}
	return nil
}

// RegisterRoutes registers all repository routes
func (h *RepositoryHandler) RegisterRoutes(rg *gin.RouterGroup) {
	repos := rg.Group("/repositories")
	{
		repos.GET("", h.ListRepositories)
		repos.POST("", h.CreateRepository)
		repos.GET("/stats", h.ListRepositoriesWithStats)
		repos.POST("/test-connection", h.TestRepositoryConnection)
		repos.GET("/:id", h.GetRepository)
		repos.DELETE("/:id", h.DeleteRepository)
		repos.GET("/:id/stats", h.GetRepositoryWithStats)
		repos.GET("/:id/artifacts", h.GetRepositoryArtifacts)
	}
}

// ListRepositories returns all repositories for the current tenant
// GET /api/v1/gin/repositories
func (h *RepositoryHandler) ListRepositories(c *gin.Context) {
	// Get tenant ID from Gin context
	tenantIDVal, exists := c.Get("tenant_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	tenantID, ok := tenantIDVal.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid tenant context"})
		return
	}

	repositories, err := h.repositoryService.ListByTenant(tenantID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	repositories, ok = visibleOnly(c, repositories, func(r models.Repository) uuid.UUID { return r.ID })
	if !ok {
		return
	}

	c.JSON(http.StatusOK, repositories)
}

// GetRepository returns a specific repository by ID
// GET /api/v1/gin/repositories/:id
func (h *RepositoryHandler) GetRepository(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid repository ID"})
		return
	}

	repo, err := h.repositoryService.GetByID(id)
	if err != nil || !callerMayAccessTenant(c, repo.TenantID) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Repository not found"})
		return
	}

	c.JSON(http.StatusOK, repo)
}

// CreateRepository creates a new repository
// POST /api/v1/gin/repositories
func (h *RepositoryHandler) CreateRepository(c *gin.Context) {
	// Get tenant ID from Gin context
	tenantIDVal, exists := c.Get("tenant_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	tenantID, ok := tenantIDVal.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid tenant context"})
		return
	}

	var req models.CreateRepositoryRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request payload"})
		return
	}

	// Validate request
	if err := validation.ValidateCreateRepository(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.RepositoryType == "virtual" && h.virtualMembers == nil {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "Virtual repositories are not available on this server"})
		return
	}

	if h.zoneFor != nil {
		zone, err := h.zoneFor(c.Request.Context(), tenantID, req.ZoneID)
		var refused *zones.Refused
		if errors.As(err, &refused) {
			c.JSON(http.StatusBadRequest, gin.H{"error": refused.Message})
			return
		}
		if err != nil {
			respondInternal(c, err, "")
			return
		}
		req.ZoneID = &zone
	}

	// Create repository with tenant context
	repo, err := h.repositoryService.CreateWithTenant(tenantID, &req)
	if err != nil {
		// Check for conflict
		if err.Error() == "repository with name '"+req.Name+"' already exists" {
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
			return
		}
		respondInternal(c, err, "")
		return
	}

	// A virtual repository's members are stored with it; if they are
	// refused, the repository is removed again so the request has no effect.
	if req.RepositoryType == "virtual" && (len(req.Members) > 0 || req.DeployRepositoryID != nil) {
		created := &models.Repository{ID: repo.ID, TenantID: tenantID, Name: repo.Name, Type: repo.Type, RepositoryType: "virtual"}
		if !h.virtualMembers(c, created, req.Members, req.DeployRepositoryID) {
			if derr := h.repositoryService.Delete(tenantID, repo.ID); derr != nil {
				slog.ErrorContext(c.Request.Context(), "could not remove a virtual repository whose members were refused",
					"repository_id", repo.ID, "error", derr)
			}
			return
		}
	}

	c.JSON(http.StatusCreated, gin.H{
		"message":    "Repository created successfully",
		"repository": repo,
	})
}

// DeleteRepository deletes a repository by ID
// DELETE /api/v1/gin/repositories/:id
func (h *RepositoryHandler) DeleteRepository(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid repository ID"})
		return
	}

	owner, err := h.repositoryService.GetRepositoryTenantID(id)
	if err != nil || !callerMayAccessTenant(c, owner) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Repository not found"})
		return
	}

	if err := h.repositoryService.Delete(owner, id); err != nil {
		if RespondReleased(c, err) {
			return
		}
		switch {
		case errors.Is(err, repository.ErrUnderLegalHold):
			c.JSON(http.StatusConflict, gin.H{"error": "Repository contains content under an active legal hold"})
		case strings.Contains(err.Error(), "not found"):
			c.JSON(http.StatusNotFound, gin.H{"error": "Repository not found"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete repository"})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Repository deleted successfully"})
}

// ListRepositoriesWithStats returns all repositories with statistics
// GET /api/v1/gin/repositories/stats
func (h *RepositoryHandler) ListRepositoriesWithStats(c *gin.Context) {
	// Get tenant ID from Gin context
	tenantIDVal, exists := c.Get("tenant_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	tenantID, ok := tenantIDVal.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid tenant context"})
		return
	}

	repositories, err := h.repositoryService.ListWithStatsByTenant(tenantID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	repositories, ok = visibleOnly(c, repositories, func(r models.RepositoryResponse) uuid.UUID { return r.ID })
	if !ok {
		return
	}

	// Get stats for this tenant
	stats, err := h.repositoryService.GetStatsByTenant(tenantID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"repositories": repositories,
		"stats":        stats,
	})
}

// TestRepositoryConnection tests the connection to a remote repository
// POST /api/v1/gin/repositories/test-connection
func (h *RepositoryHandler) TestRepositoryConnection(c *gin.Context) {
	var req models.CreateRepositoryRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request payload"})
		return
	}

	// Test connection for remote repositories
	if req.RepositoryType == "remote" && req.RemoteURL != "" {
		if err := remoteupstream.Check(req.Type, req.RemoteURL); err != nil {
			c.JSON(http.StatusOK, gin.H{
				"success": false,
				"message": err.Error(),
			})
			return
		}

		// The proxy reads from this address, whichever accepted one was entered
		if err := h.reach(c.Request.Context(), remoteupstream.Suggested(req.Type)); err != nil {
			slog.WarnContext(c.Request.Context(), "upstream registry not reachable", "component", "proxy", "type", req.Type, "error", err)
			c.JSON(http.StatusOK, gin.H{
				"success": false,
				"message": "SecureStor could not reach the registry. Check that the server may connect to the internet.",
			})
			return
		}
		c.JSON(http.StatusOK, gin.H{"success": true, "message": "The registry answers"})
		return
	}

	c.JSON(http.StatusBadRequest, gin.H{"error": "Only remote repositories with a URL have a connection to test"})
}

// GetRepositoryWithStats returns a repository with detailed statistics
// GET /api/v1/gin/repositories/:id/stats
func (h *RepositoryHandler) GetRepositoryWithStats(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid repository ID"})
		return
	}

	if owner, err := h.repositoryService.GetRepositoryTenantID(id); err != nil || !callerMayAccessTenant(c, owner) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Repository not found"})
		return
	}
	repo, err := h.repositoryService.GetByIDWithStats(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, repo)
}

// GetRepositoryArtifacts returns artifacts for a specific repository with filtering
// GET /api/v1/repositories/:id/artifacts
func (h *RepositoryHandler) GetRepositoryArtifacts(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid repository ID"})
		return
	}

	// Get tenant ID from context
	tenantIDVal, exists := c.Get("tenant_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	tenantID, ok := tenantIDVal.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid tenant ID"})
		return
	}

	// Get repository details to verify it exists and belongs to tenant
	repository, err := h.repositoryService.GetByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Repository not found"})
		return
	}

	// Verify repository belongs to the tenant (if repository has tenant set)
	// Allow access if repository has no tenant (backwards compatibility)
	zeroUUID := uuid.UUID{}
	if repository.TenantID != zeroUUID && repository.TenantID != tenantID {
		c.JSON(http.StatusForbidden, gin.H{"error": "Access denied to this repository"})
		return
	}

	// Parse query parameters for filtering and pagination
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	if page < 1 {
		page = 1
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "20"))
	if limit < 1 || limit > 100 {
		limit = 20
	}
	offset := (page - 1) * limit

	// Build artifact filter
	filter := &models.ArtifactFilter{
		RepositoryID: &id,
		Search:       c.Query("search"),
		SortBy:       c.DefaultQuery("sortBy", "created_at"),
		SortOrder:    c.DefaultQuery("sortOrder", "desc"),
		Limit:        limit,
		Offset:       offset,
	}

	// Add type filter if provided
	if artifactType := c.Query("type"); artifactType != "" {
		filter.Types = []string{artifactType}
	}

	// Add compliance status filter if provided
	if complianceStatus := c.Query("complianceStatus"); complianceStatus != "" {
		filter.ComplianceStatus = []string{complianceStatus}
	}

	// Fetch artifacts for this repository (tenant-aware)
	artifacts, total, err := h.artifactService.ListByTenant(tenantID, filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch artifacts"})
		return
	}

	// Calculate pagination info
	totalPages := (total + limit - 1) / limit

	// Build response
	c.JSON(http.StatusOK, gin.H{
		"artifacts": artifacts,
		"repository": gin.H{
			"id":          repository.ID,
			"name":        repository.Name,
			"type":        repository.Type,
			"description": repository.Description,
		},
		"pagination": gin.H{
			"page":        page,
			"limit":       limit,
			"total":       total,
			"total_pages": totalPages,
		},
		"stats": gin.H{
			"total_artifacts": total,
		},
	})
}
