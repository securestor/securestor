package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/artifactdata"
	"github.com/securestor/securestor/internal/repoaccess"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/storage"
)

// HelmHandler handles Helm chart repository operations with enterprise replication
type HelmHandler struct {
	helmHandler       *storage.HelmOCIHandler
	storagePath       string
	artifactService   *service.ArtifactService
	repositoryService *service.RepositoryService
	artifactRepo      *repository.ArtifactRepository
	replicationMixin  *handlers.ReplicationMixin

	// downloadGate, if set, can veto a chart download (vulnerability policy).
	downloadGate func(ctx context.Context, artifact *models.Artifact) error

	// store, if set, keeps new charts in the encrypted, erasure-coded blob store like every
	// other artifact; charts stored earlier as plain files under storagePath stay readable.
	store *artifactdata.Store
	// onStored, if set, is called with each newly recorded chart (the automatic scan).
	onStored func(*models.Artifact)
}

// SetContentStore makes chart uploads go to the blob store (with the tenant's envelope
// encryption) and calls onStored for each new chart, which starts its security scan.
func (h *HelmHandler) SetContentStore(store *artifactdata.Store, onStored func(*models.Artifact)) {
	h.store, h.onStored = store, onStored
}

// blobStored reports whether a chart's content is in the blob store rather than a plain file.
func blobStored(a *models.Artifact) bool {
	id, _ := a.Metadata["storage_id"].(string)
	return id != ""
}

// SetDownloadGate registers a policy check that runs before a chart is served.
func (h *HelmHandler) SetDownloadGate(gate func(ctx context.Context, artifact *models.Artifact) error) {
	h.downloadGate = gate
}

// findChartArtifact returns the artifact record for a chart file, or nil. It
// comes from a list, so it lacks the key needed to open an encrypted chart.
func (h *HelmHandler) findChartArtifact(repoID uuid.UUID, filename string) (*models.Artifact, error) {
	const page = 200
	for offset := 0; ; offset += page {
		artifacts, _, err := h.artifactRepo.List(&models.ArtifactFilter{
			RepositoryID: &repoID, Types: []string{"helm"}, Limit: page, Offset: offset,
		})
		if err != nil {
			return nil, err
		}
		for i := range artifacts {
			if name, _ := artifacts[i].Metadata["filename"].(string); name == filename {
				return &artifacts[i], nil
			}
		}
		if len(artifacts) < page {
			return nil, nil
		}
	}
}

// HelmChartMetadata represents the Chart.yaml structure
type HelmChartMetadata struct {
	APIVersion   string            `yaml:"apiVersion" json:"apiVersion"`
	Name         string            `yaml:"name" json:"name"`
	Version      string            `yaml:"version" json:"version"`
	KubeVersion  string            `yaml:"kubeVersion,omitempty" json:"kubeVersion,omitempty"`
	Description  string            `yaml:"description,omitempty" json:"description,omitempty"`
	Type         string            `yaml:"type,omitempty" json:"type,omitempty"`
	Keywords     []string          `yaml:"keywords,omitempty" json:"keywords,omitempty"`
	Home         string            `yaml:"home,omitempty" json:"home,omitempty"`
	Sources      []string          `yaml:"sources,omitempty" json:"sources,omitempty"`
	Dependencies []HelmDependency  `yaml:"dependencies,omitempty" json:"dependencies,omitempty"`
	Maintainers  []HelmMaintainer  `yaml:"maintainers,omitempty" json:"maintainers,omitempty"`
	Icon         string            `yaml:"icon,omitempty" json:"icon,omitempty"`
	AppVersion   string            `yaml:"appVersion,omitempty" json:"appVersion,omitempty"`
	Deprecated   bool              `yaml:"deprecated,omitempty" json:"deprecated,omitempty"`
	Annotations  map[string]string `yaml:"annotations,omitempty" json:"annotations,omitempty"`
}

// HelmDependency represents a chart dependency
type HelmDependency struct {
	Name       string `yaml:"name" json:"name"`
	Version    string `yaml:"version" json:"version"`
	Repository string `yaml:"repository" json:"repository"`
	Condition  string `yaml:"condition,omitempty" json:"condition,omitempty"`
}

// HelmMaintainer represents a chart maintainer
type HelmMaintainer struct {
	Name  string `yaml:"name" json:"name"`
	Email string `yaml:"email,omitempty" json:"email,omitempty"`
	URL   string `yaml:"url,omitempty" json:"url,omitempty"`
}

// HelmIndexEntry represents an entry in index.yaml
type HelmIndexEntry struct {
	Name        string            `yaml:"name" json:"name"`
	Version     string            `yaml:"version" json:"version"`
	AppVersion  string            `yaml:"appVersion,omitempty" json:"appVersion,omitempty"`
	Description string            `yaml:"description,omitempty" json:"description,omitempty"`
	Keywords    []string          `yaml:"keywords,omitempty" json:"keywords,omitempty"`
	Home        string            `yaml:"home,omitempty" json:"home,omitempty"`
	Sources     []string          `yaml:"sources,omitempty" json:"sources,omitempty"`
	Maintainers []HelmMaintainer  `yaml:"maintainers,omitempty" json:"maintainers,omitempty"`
	Icon        string            `yaml:"icon,omitempty" json:"icon,omitempty"`
	APIVersion  string            `yaml:"apiVersion" json:"apiVersion"`
	URLs        []string          `yaml:"urls" json:"urls"`
	Created     time.Time         `yaml:"created" json:"created"`
	Digest      string            `yaml:"digest" json:"digest"`
	Annotations map[string]string `yaml:"annotations,omitempty" json:"annotations,omitempty"`
}

// HelmIndex represents the index.yaml file
type HelmIndex struct {
	APIVersion string                      `yaml:"apiVersion" json:"apiVersion"`
	Generated  time.Time                   `yaml:"generated" json:"generated"`
	Entries    map[string][]HelmIndexEntry `yaml:"entries" json:"entries"`
}

// NewHelmHandler creates a new Helm handler with replication support
func NewHelmHandler(storagePath string, artifactService *service.ArtifactService, repositoryService *service.RepositoryService, artifactRepo *repository.ArtifactRepository, replicationMixin *handlers.ReplicationMixin) *HelmHandler {
	return &HelmHandler{
		helmHandler:       storage.NewHelmOCIHandler(storagePath),
		storagePath:       storagePath,
		artifactService:   artifactService,
		repositoryService: repositoryService,
		artifactRepo:      artifactRepo,
		replicationMixin:  replicationMixin,
	}
}

// RegisterRoutes sets up Helm chart repository routes on a Gin router
func (h *HelmHandler) RegisterRoutes(r *gin.RouterGroup) {
	// Helm chart repository routes

	// Index file (required by Helm clients)
	r.GET("/index.yaml", h.ginHandleGetIndex)
	r.GET("/:repo/index.yaml", h.ginHandleGetIndex)

	// Chart upload
	r.POST("/:repo/api/charts", h.ginHandleUploadChart)
	r.POST("/api/charts", h.ginHandleUploadChart)

	// Chart download
	r.GET("/charts/:filename", h.ginHandleDownloadChart)
	r.GET("/:repo/charts/:filename", h.ginHandleDownloadChart)

	// "/charts/:filename" above would take the reads of a repository named "charts"
	r.GET("/charts/index.yaml", h.ginHandleGetIndex)
	r.GET("/charts/charts/:filename", h.ginHandleDownloadChart)

	// Chart deletion
	r.DELETE("/api/charts/:name/:version", h.ginHandleDeleteChart)
}

const (
	maxHelmChartBytes    = 64 << 20  // one chart upload; charts are small packages
	maxHelmChartUnpacked = 512 << 20 // read while looking for Chart.yaml
	maxChartYAML         = 1 << 20
)

// helmNamePattern limits chart names and versions to characters that can
// never form a path: they become the stored file name.
var helmNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

func validHelmPart(s string) bool {
	return helmNamePattern.MatchString(s) && !strings.Contains(s, "..")
}

// helmTenant returns the caller's tenant.
func helmTenant(c *gin.Context) (uuid.UUID, bool) {
	v, _ := c.Get("tenant_id")
	tenantID, ok := v.(uuid.UUID)
	if !ok || tenantID == uuid.Nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return uuid.Nil, false
	}
	return tenantID, true
}

// helmRepoName returns the repository a request names, or "default" for the
// addresses without one. The routes of a repository named "charts" are spelled
// out in RegisterRoutes, so they have no :repo parameter.
func helmRepoName(c *gin.Context) string {
	if name := c.Param("repo"); name != "" {
		return name
	}
	route := c.FullPath()
	if strings.HasSuffix(route, "/charts/index.yaml") || strings.HasSuffix(route, "/charts/charts/:filename") {
		return "charts"
	}
	return "default"
}

// tenantHelmRepo finds a Helm repository of the caller's tenant by name; with
// no name ("default") it takes the tenant's first Helm repository. It never
// looks at other tenants' repositories.
func (h *HelmHandler) tenantHelmRepo(c *gin.Context, tenantID uuid.UUID, repoName string) (*models.Repository, bool) {
	repos, err := h.repositoryService.ListByTenant(tenantID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list repositories"})
		return nil, false
	}
	for i := range repos {
		if repos[i].Type == "helm" && repos[i].TenantID == tenantID && (repos[i].Name == repoName || repoName == "default") {
			// The path may name no repository, so repoaccess.Middleware cannot check it
			return &repos[i], repoaccess.Require(c, repos[i].ID, repoaccess.NeededLevel(c.Request.Method, c.FullPath()))
		}
	}
	c.JSON(http.StatusNotFound, gin.H{"error": "Helm repository not found"})
	return nil, false
}

// chartPath is where a chart file of a repository is stored.
func (h *HelmHandler) chartPath(repoID uuid.UUID, filename string) string {
	return filepath.Join(h.storagePath, repoID.String(), filename)
}

// ginHandleGetIndex returns the index.yaml of one of the caller's Helm repositories.
func (h *HelmHandler) ginHandleGetIndex(c *gin.Context) {
	tenantID, ok := helmTenant(c)
	if !ok {
		return
	}
	repoName := helmRepoName(c)
	targetRepo, ok := h.tenantHelmRepo(c, tenantID, repoName)
	if !ok {
		return
	}

	index := &HelmIndex{
		APIVersion: "v1",
		Entries:    make(map[string][]HelmIndexEntry),
		Generated:  time.Now(),
	}

	artifacts, _, err := h.artifactRepo.ListByTenant(tenantID, &models.ArtifactFilter{
		RepositoryID: &targetRepo.ID, Types: []string{"helm"}, Limit: 10000,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to query artifacts"})
		return
	}

	for _, artifact := range artifacts {
		if artifact.Type != "helm" || artifact.RepositoryID != targetRepo.ID {
			continue
		}
		filename, _ := artifact.Metadata["filename"].(string)
		if filename == "" {
			filename = fmt.Sprintf("%s-%s.tgz", artifact.Name, artifact.Version)
		}
		entry := HelmIndexEntry{
			Name:       artifact.Name,
			Version:    artifact.Version,
			APIVersion: "v2",
			Created:    artifact.CreatedAt,
			Digest:     strings.TrimPrefix(artifact.Checksum, "sha256:"), // helm expects bare hex
			// Relative to the index URL, as helm resolves it
			URLs: []string{"charts/" + filename},
		}
		if artifact.Metadata != nil {
			if desc, ok := artifact.Metadata["description"].(string); ok {
				entry.Description = desc
			}
			if appVer, ok := artifact.Metadata["appVersion"].(string); ok {
				entry.AppVersion = appVer
			}
			if apiVer, ok := artifact.Metadata["apiVersion"].(string); ok && apiVer != "" {
				entry.APIVersion = apiVer
			}
		}
		index.Entries[artifact.Name] = append(index.Entries[artifact.Name], entry)
	}

	yamlData, err := yaml.Marshal(index)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate index"})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/x-yaml", yamlData)
}

// ginHandleUploadChart stores a chart in one of the caller's Helm repositories.
func (h *HelmHandler) ginHandleUploadChart(c *gin.Context) {
	tenantID, ok := helmTenant(c)
	if !ok {
		return
	}
	repoName := helmRepoName(c)

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxHelmChartBytes+1<<20)
	file, header, err := c.Request.FormFile("chart")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "A chart file (form field \"chart\") of at most 64 MiB is required"})
		return
	}
	defer file.Close()

	if !strings.HasSuffix(header.Filename, ".tgz") && !strings.HasSuffix(header.Filename, ".tar.gz") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Chart file must be a .tgz or .tar.gz archive"})
		return
	}

	chartData, err := io.ReadAll(io.LimitReader(file, maxHelmChartBytes+1))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Failed to read chart data"})
		return
	}
	if len(chartData) > maxHelmChartBytes {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "Chart is larger than 64 MiB"})
		return
	}

	metadata, err := h.extractChartMetadata(chartData)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("Failed to extract chart metadata: %v", err)})
		return
	}
	// Name and version come from inside the archive and become the file name
	if !validHelmPart(metadata.Name) || !validHelmPart(metadata.Version) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Chart name and version may only contain letters, digits, '.', '_', '+' and '-', and at most 128 characters each"})
		return
	}

	targetRepo, ok := h.tenantHelmRepo(c, tenantID, repoName)
	if !ok {
		return
	}

	hash := sha256.Sum256(chartData)
	checksum := fmt.Sprintf("%x", hash)
	filename := fmt.Sprintf("%s-%s.tgz", metadata.Name, metadata.Version)

	existing, err := h.findChartArtifact(targetRepo.ID, filename)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to check for an existing chart"})
		return
	}
	if existing != nil {
		// A published chart version is immutable: overwriting it would change what a
		// recorded scan and any promotion or download decision referred to.
		c.JSON(http.StatusConflict, gin.H{"error": fmt.Sprintf("Chart %s version %s already exists", metadata.Name, metadata.Version)})
		return
	}

	ctx := c.Request.Context()
	var stored *artifactdata.Stored
	if h.store != nil {
		var createdBy uuid.UUID
		if v, ok := c.Get("user_id"); ok {
			if id, ok := v.(uuid.UUID); ok {
				createdBy = id
			}
		}
		storageID := fmt.Sprintf("helm-%s-%s-%s", metadata.Name, metadata.Version, uuid.NewString()[:8])
		stored, err = h.store.Write(ctx, tenantID, targetRepo.ID, storageID, bytes.NewReader(chartData), createdBy)
		if err != nil {
			slog.ErrorContext(ctx, "chart not stored", "component", "helm", "repository_id", targetRepo.ID, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to store chart"})
			return
		}
	} else {
		chartPath := h.chartPath(targetRepo.ID, filename)
		if filepath.Dir(chartPath) != filepath.Join(h.storagePath, targetRepo.ID.String()) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid chart file name"})
			return
		}
		if err := os.MkdirAll(filepath.Dir(chartPath), 0750); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create storage directory"})
			return
		}
		if err := os.WriteFile(chartPath, chartData, 0600); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to write chart file"})
			return
		}
	}

	artifact := &models.Artifact{
		Name:         metadata.Name,
		Version:      metadata.Version,
		Type:         "helm",
		TenantID:     tenantID,
		RepositoryID: targetRepo.ID,
		UploadedBy:   uploaderID(c),
		Size:         int64(len(chartData)),
		Checksum:     checksum,
		Metadata: map[string]interface{}{
			"description": metadata.Description,
			"appVersion":  metadata.AppVersion,
			"apiVersion":  metadata.APIVersion,
			"kubeVersion": metadata.KubeVersion,
			"keywords":    metadata.Keywords,
			"home":        metadata.Home,
			"sources":     metadata.Sources,
			"maintainers": metadata.Maintainers,
			"deprecated":  metadata.Deprecated,
			"filename":    filename,
			// The scanners identify the content from the uploaded file name.
			"original_filename": filename,
			"file_extension":    ".tgz",
		},
	}
	if stored != nil {
		stored.Apply(artifact)
	}

	if err := h.artifactRepo.Create(artifact); err != nil {
		if stored != nil {
			_ = h.store.Delete(ctx, tenantID, targetRepo.ID, stored.StorageID)
		}
		respondInternal(c, err, "Failed to record chart")
		return
	}

	go h.replicateHelmChart(targetRepo.TenantID.String(), targetRepo.ID.String(), artifact.ID.String(), chartData)
	if h.onStored != nil {
		h.onStored(artifact)
	}

	c.JSON(http.StatusCreated, gin.H{
		"message": "Chart uploaded successfully",
		"chart": gin.H{
			"name":    metadata.Name,
			"version": metadata.Version,
			"id":      artifact.ID,
		},
	})
}

// ginHandleDownloadChart serves a chart of one of the caller's repositories.
func (h *HelmHandler) ginHandleDownloadChart(c *gin.Context) {
	tenantID, ok := helmTenant(c)
	if !ok {
		return
	}
	filename := c.Param("filename")
	repoName := helmRepoName(c)

	// Only plain chart file names: no "..", no directories.
	if filename != filepath.Base(filename) || filename == "." || filename == ".." || !strings.HasSuffix(filename, ".tgz") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid chart file name"})
		return
	}

	targetRepo, ok := h.tenantHelmRepo(c, tenantID, repoName)
	if !ok {
		return
	}

	// Serve only charts with a record: the record is what the download
	// policy is checked against, so a file without one is never served.
	artifact, err := h.findChartArtifact(targetRepo.ID, filename)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to evaluate download policy"})
		return
	}
	if artifact == nil || artifact.TenantID != tenantID {
		c.JSON(http.StatusNotFound, gin.H{"error": "Chart not found"})
		return
	}

	chartPath := h.chartPath(targetRepo.ID, filename)
	if !blobStored(artifact) {
		if info, err := os.Stat(chartPath); err != nil || info.IsDir() {
			c.JSON(http.StatusNotFound, gin.H{"error": "Chart not found"})
			return
		}
	}

	if h.downloadGate != nil {
		if err := h.downloadGate(c.Request.Context(), artifact); err != nil {
			status := http.StatusInternalServerError
			if downloadgate.IsBlocked(err) {
				status = http.StatusForbidden
				c.Header("X-SecureStor-Policy", "blocked")
			}
			c.JSON(status, gin.H{"error": err.Error(), "code": "policy_violation"})
			return
		}
	}

	c.Header("Content-Type", "application/gzip")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	if !blobStored(artifact) {
		c.File(chartPath)
		return
	}
	if h.store == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Chart storage is not configured"})
		return
	}
	// The full record has the wrapped key of an encrypted chart
	full, err := h.artifactRepo.GetByIDAndTenant(artifact.ID, tenantID)
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "chart record unavailable", "component", "helm", "artifact_id", artifact.ID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to read chart"})
		return
	}
	content, err := h.store.Open(c.Request.Context(), full)
	if err != nil {
		if errors.Is(err, artifactdata.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Chart not found"})
			return
		}
		slog.ErrorContext(c.Request.Context(), "chart content unavailable", "component", "helm", "artifact_id", artifact.ID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to read chart"})
		return
	}
	defer content.Close()
	http.ServeContent(c.Writer, c.Request, filename, artifact.UpdatedAt, content)
}

// ginHandleDeleteChart deletes a chart version from the caller's tenant.
func (h *HelmHandler) ginHandleDeleteChart(c *gin.Context) {
	tenantID, ok := helmTenant(c)
	if !ok {
		return
	}
	chartName := c.Param("name")
	version := c.Param("version")
	if !validHelmPart(chartName) || !validHelmPart(version) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Chart not found"})
		return
	}

	artifacts, _, err := h.artifactRepo.ListByTenant(tenantID, &models.ArtifactFilter{Types: []string{"helm"}, Limit: 10000})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to query artifacts"})
		return
	}

	var target *models.Artifact
	for i := range artifacts {
		if artifacts[i].Type == "helm" && artifacts[i].TenantID == tenantID && artifacts[i].Name == chartName && artifacts[i].Version == version {
			target = &artifacts[i]
			break
		}
	}
	if target == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Chart not found"})
		return
	}

	if !repoaccess.Require(c, target.RepositoryID, repoaccess.Write) {
		return
	}

	// Delete the record first: it refuses while a legal hold covers the chart
	if err := h.artifactRepo.Delete(target.ID); err != nil {
		if errors.Is(err, repository.ErrUnderLegalHold) {
			c.JSON(http.StatusConflict, gin.H{"error": "Chart is under an active legal hold"})
			return
		}
		if handlers.RespondReleased(c, err) {
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete chart"})
		return
	}

	if blobStored(target) {
		if h.store != nil {
			if err := h.store.Delete(c.Request.Context(), tenantID, target.RepositoryID, artifactdata.StorageID(target)); err != nil {
				slog.WarnContext(c.Request.Context(), "chart record deleted but content removal failed", "repository_id", target.RepositoryID, "chart", chartName, "version", version, "error", err)
			}
		}
		c.JSON(http.StatusOK, gin.H{"message": "Chart deleted successfully"})
		return
	}
	// The file path is derived, never taken from stored metadata
	filename := fmt.Sprintf("%s-%s.tgz", chartName, version)
	if err := os.Remove(h.chartPath(target.RepositoryID, filename)); err != nil && !os.IsNotExist(err) {
		slog.WarnContext(c.Request.Context(), "chart record deleted but file removal failed", "repository_id", target.RepositoryID, "chart", chartName, "version", version, "error", err)
	}

	c.JSON(http.StatusOK, gin.H{"message": "Chart deleted successfully"})
}

// extractChartMetadata extracts Chart.yaml from the chart tarball
func (h *HelmHandler) extractChartMetadata(chartData []byte) (*HelmChartMetadata, error) {
	// Open gzip reader
	gzReader, err := gzip.NewReader(bytes.NewReader(chartData))
	if err != nil {
		return nil, fmt.Errorf("invalid gzip: %w", err)
	}
	defer gzReader.Close()

	// Open tar reader
	tarReader := tar.NewReader(io.LimitReader(gzReader, maxHelmChartUnpacked))

	// Find Chart.yaml
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("tar error: %w", err)
		}

		// Chart.yaml is typically at <chart-name>/Chart.yaml
		if strings.HasSuffix(header.Name, "/Chart.yaml") || header.Name == "Chart.yaml" {
			if header.Size > maxChartYAML {
				return nil, errors.New("Chart.yaml is too large")
			}
			chartYaml, err := io.ReadAll(io.LimitReader(tarReader, maxChartYAML))
			if err != nil {
				return nil, fmt.Errorf("failed to read Chart.yaml: %w", err)
			}

			var meta HelmChartMetadata
			if err := yaml.Unmarshal(chartYaml, &meta); err != nil {
				return nil, fmt.Errorf("invalid Chart.yaml: %w", err)
			}

			return &meta, nil
		}
	}

	return nil, fmt.Errorf("Chart.yaml not found in chart")
}

// replicateHelmChart triggers replication for a Helm chart using the replication mixin
func (h *HelmHandler) replicateHelmChart(tenantID, repositoryID, chartID string, data []byte) {
	if h.replicationMixin == nil || !h.replicationMixin.IsEnabled() {
		return
	}

	repository, err := uuid.Parse(repositoryID)
	if err != nil {
		return
	}
	h.replicationMixin.ReplicateAsync(&replicate.ReplicationRequest{
		TenantID:     tenantID,
		RepositoryID: repository,
		ArtifactID:   chartID,
		ArtifactType: "helm",
		Data:         data,
		Metadata: map[string]string{
			"artifact_type": "chart",
		},
		BucketName: fmt.Sprintf("%s/helm", repositoryID),
		FileName:   fmt.Sprintf("%s.tgz", chartID),
	})
}
