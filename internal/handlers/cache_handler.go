package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanner"
)

// CacheHandler serves the cache management screen. The remote proxy's on-disk
// store holds the cached bytes (shared by every tenant); cached_artifacts holds
// each tenant's record of what it pulled through the proxy, with scan state.
type CacheHandler struct {
	proxy          ProxyCache
	scannerManager *scanner.ScannerManager
	repo           *repository.CacheRepository
	gate           *downloadgate.Gate // optional vulnerability policy for downloads
	malware        *scanner.MalwareEngine
	zones          ZoneLimits // nil: none
}

// SetZones makes scans obey the storage zones of the repositories.
func (h *CacheHandler) SetZones(z ZoneLimits) { h.zones = z }

// ProxyCache is the remote proxy's cache: this replica's disk and, when
// configured, the shared object-storage tier behind it.
type ProxyCache interface {
	// CachedObject returns the content, copying it from the shared tier to
	// this replica first when only the shared tier holds it.
	CachedObject(cacheKey string) (ProxyCachedObject, bool)
	// InCache reports whether either tier holds the key, without copying content.
	InCache(ctx context.Context, cacheKey string) bool
	InvalidateCacheKey(cacheKey string)
	PurgeCache() error
	CacheUsage() ProxyCacheUsage
}

// SetDownloadGate enables vulnerability checks on cache item downloads.
func (h *CacheHandler) SetDownloadGate(gate *downloadgate.Gate) { h.gate = gate }

// NewCacheHandler creates a cache handler over the proxy's store.
func NewCacheHandler(proxy ProxyCache, scannerManager *scanner.ScannerManager, repo *repository.CacheRepository) *CacheHandler {
	return &CacheHandler{proxy: proxy, scannerManager: scannerManager, repo: repo, malware: scanner.NewMalwareEngineFromEnv()}
}

// RegisterRoutes registers cache management routes. Changing routes (other
// than scan) are for platform admins: the store is shared by every tenant.
func (h *CacheHandler) RegisterRoutes(r *gin.RouterGroup) {
	cache := r.Group("/cache")
	{
		cache.GET("/stats", h.GetCacheStats)
		cache.GET("/items", h.GetCacheItems)
		cache.DELETE("/items/:id", h.DeleteCacheItem)
		cache.POST("/items/:id/scan", h.ScanCacheItem)
		cache.GET("/items/:id/download", h.DownloadCacheItem)
		cache.POST("/flush", h.FlushCache)
	}
}

func cacheTenant(c *gin.Context) (uuid.UUID, bool) {
	v, exists := c.Get("tenant_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
		return uuid.Nil, false
	}
	tenantID, ok := v.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid tenant context"})
		return uuid.Nil, false
	}
	return tenantID, true
}

// cacheItem loads the tenant's cached item named by the :id parameter,
// writing the error response when there is none.
func (h *CacheHandler) cacheItem(c *gin.Context) (repository.CacheScanTarget, bool) {
	tenantID, ok := cacheTenant(c)
	if !ok {
		return repository.CacheScanTarget{}, false
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid item ID format"})
		return repository.CacheScanTarget{}, false
	}
	item, err := h.repo.GetScanTarget(c.Request.Context(), tenantID, id)
	if errors.Is(err, repository.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Cache item not found"})
		return repository.CacheScanTarget{}, false
	}
	if err != nil {
		respondInternal(c, err, "Failed to retrieve cache item")
		return repository.CacheScanTarget{}, false
	}
	return item, true
}

// GetCacheStats summarises the tenant's cached items; platform admins also
// get the size of the shared proxy store.
func (h *CacheHandler) GetCacheStats(c *gin.Context) {
	tenantID, ok := cacheTenant(c)
	if !ok {
		return
	}
	s, err := h.repo.Stats(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "Failed to get cache statistics")
		return
	}
	resp := gin.H{
		"total_items":       s.TotalItems,
		"total_size_bytes":  s.TotalSizeBytes,
		"package_items":     s.PackageItems,
		"pending_scans":     s.PendingScans,
		"scanning_items":    s.ScanningItems,
		"scanned_items":     s.ScannedItems,
		"failed_scans":      s.FailedScans,
		"not_scannable":     s.NotScannable,
		"quarantined_items": s.QuarantinedItems,
		"avg_hit_count":     s.AvgHitCount,
	}
	if super, _ := c.Get("is_super_admin"); super == true {
		resp["proxy_store"] = h.proxy.CacheUsage()
	}
	c.JSON(http.StatusOK, resp)
}

// GetCacheItems returns a page of the tenant's cached items, each marked with
// whether the proxy store still holds its bytes.
func (h *CacheHandler) GetCacheItems(c *gin.Context) {
	tenantID, ok := cacheTenant(c)
	if !ok {
		return
	}
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	if page < 1 {
		page = 1
	}
	if limit < 1 || limit > 500 {
		limit = 50
	}
	filter := repository.CachedArtifactFilter{
		Type:   c.Query("type"),
		Kind:   c.Query("kind"),
		Search: c.Query("search"),
		Sort:   c.DefaultQuery("sort", "last_accessed"),
		Order:  c.DefaultQuery("order", "desc"),
		Limit:  limit,
		Offset: (page - 1) * limit,
	}.Normalized()

	cached, total, err := h.repo.List(c.Request.Context(), tenantID, filter)
	if err != nil {
		respondInternal(c, err, "Failed to list cache items")
		return
	}

	// Presence may need a shared-tier lookup per item: check them concurrently.
	present := make([]bool, len(cached))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, a := range cached {
		i, key := i, a.CacheKey
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			present[i] = h.proxy.InCache(c.Request.Context(), key)
		}()
	}
	wg.Wait()

	items := make([]gin.H, 0, len(cached))
	for i, a := range cached {
		inCache := present[i]
		item := gin.H{
			"id":               a.ID,
			"key":              a.CacheKey,
			"artifact_path":    a.ArtifactPath,
			"artifact_type":    a.ArtifactType,
			"artifact_name":    a.ArtifactName,
			"artifact_version": a.ArtifactVersion,
			"size_bytes":       a.SizeBytes,
			"checksum":         a.Checksum,
			"hit_count":        a.HitCount,
			"scan_status":      a.ScanStatus,
			"content_kind":     a.ContentKind,
			"in_cache":         inCache,
		}
		if a.LastAccessed != nil {
			item["last_accessed"] = *a.LastAccessed
		}
		if a.CreatedAt != nil {
			item["cached_at"] = *a.CreatedAt
		}
		if a.ExpiryAt != nil {
			item["expiry_at"] = *a.ExpiryAt
		}
		if a.Metadata != nil {
			item["metadata"] = *a.Metadata
		}
		items = append(items, item)
	}

	c.JSON(http.StatusOK, gin.H{
		"items":       items,
		"total":       total,
		"page":        page,
		"limit":       limit,
		"total_pages": (total + limit - 1) / limit,
	})
}

// DeleteCacheItem drops the item's bytes from the proxy store (they are
// fetched and checked again on next use) and the tenant's record of it. A
// quarantined item's record is kept so the item stays blocked.
func (h *CacheHandler) DeleteCacheItem(c *gin.Context) {
	item, ok := h.cacheItem(c)
	if !ok {
		return
	}
	h.proxy.InvalidateCacheKey(item.CacheKey)
	deleted, err := h.repo.Delete(c.Request.Context(), item.TenantID, item.ID)
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		respondInternal(c, err, "Failed to delete cache item")
		return
	}
	resp := gin.H{"id": item.ID, "removed_from_cache": true, "record_deleted": deleted}
	if !deleted && item.IsQuarantined {
		resp["message"] = "Removed from the cache; the quarantine record is kept so the artifact stays blocked"
	} else {
		resp["message"] = "Cache item deleted"
	}
	c.JSON(http.StatusOK, resp)
}

// ScanCacheItem queues a security scan of the item's cached bytes.
func (h *CacheHandler) ScanCacheItem(c *gin.Context) {
	item, ok := h.cacheItem(c)
	if !ok {
		return
	}
	if item.ScanStatus == "not_applicable" {
		c.JSON(http.StatusUnprocessableEntity, gin.H{
			"error": "This item is an index, metadata file or image layer; no scanner reads it. The packages it lists are scanned when they are downloaded",
		})
		return
	}
	if item.ArtifactType == "docker" && !isImageDigest(item.ArtifactType, item.ArtifactPath) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{
			"error": "A tag can lead to several images. Scan the image's manifest by digest instead",
		})
		return
	}
	if _, inCache := h.proxy.CachedObject(item.CacheKey); !inCache {
		c.JSON(http.StatusConflict, gin.H{
			"error": "The artifact is no longer in the proxy cache; it is scanned again when it is next fetched",
		})
		return
	}

	ctx := c.Request.Context()
	// High priority for manual scans; the repository refuses a second scan
	// while one is running.
	scanQueueID, err := h.repo.QueueScan(ctx, item, 75)
	switch {
	case errors.Is(err, repository.ErrCacheScanInProgress):
		c.JSON(http.StatusConflict, gin.H{"error": "Scan already in progress", "id": item.ID, "status": "scanning"})
		return
	case errors.Is(err, repository.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Cache item not found"})
		return
	case err != nil:
		respondInternal(c, err, "Failed to queue scan")
		return
	}

	// The context outlives the request but keeps its values: the tenant scope
	// row-level security needs, and the request ID for the logs.
	go h.performScan(context.WithoutCancel(ctx), scanQueueID, item)

	c.JSON(http.StatusAccepted, gin.H{
		"message":       "Scan triggered successfully",
		"id":            item.ID,
		"scan_id":       scanQueueID.String(),
		"status":        "scanning",
		"artifact_type": item.ArtifactType,
	})
}

// scanInput returns the file the scanners read for an item, and the type to scan it as.
func (h *CacheHandler) scanInput(ctx context.Context, target repository.CacheScanTarget) (file, scanType string, cleanup func(), err error) {
	if target.ArtifactType == "docker" {
		// What is stored for an image is only its manifest, in which no scanner finds anything
		images, ok := h.proxy.(interface {
			CachedImage(ctx context.Context, tenantID uuid.UUID, artifactPath string) (string, string, func(), error)
		})
		if !ok {
			return "", "", nil, errors.New("the cache cannot read images")
		}
		scanType, file, cleanup, err = images.CachedImage(ctx, target.TenantID, target.ArtifactPath)
		return file, scanType, cleanup, err
	}
	obj, found := h.proxy.CachedObject(target.CacheKey)
	if !found {
		return "", "", nil, errors.New("artifact is no longer in the cache")
	}
	scanType, input, done, err := proxyScanInput(target.ArtifactType, target.ArtifactPath, obj.Path)
	if err != nil {
		return "", "", nil, err
	}
	defer done()
	// Scanners pick an analyzer by file name, so scan a link named after the artifact.
	file, cleanup, err = linkTempArtifact(target.ArtifactPath, input)
	return file, scanType, cleanup, err
}

// performScan scans the item's stored bytes and records the outcome.
func (h *CacheHandler) performScan(ctx context.Context, scanQueueID uuid.UUID, target repository.CacheScanTarget) {
	cachedArtifactID, tenantID := target.ID, target.TenantID
	artifactPath, artifactType := target.ArtifactPath, target.ArtifactType
	slog.InfoContext(ctx, "starting scan for cached artifact",
		"cached_artifact_id", cachedArtifactID, "artifact_type", artifactType, "tenant_id", tenantID)

	if err := h.repo.MarkScanProcessing(ctx, tenantID, scanQueueID); err != nil {
		slog.WarnContext(ctx, "failed to update scan queue status", "scan_queue_id", scanQueueID, "error", err)
	}

	markFailed := func() {
		if err := h.repo.MarkScanFailed(ctx, tenantID, scanQueueID, cachedArtifactID); err != nil {
			slog.ErrorContext(ctx, "failed to record failed cache scan", "cached_artifact_id", cachedArtifactID, "error", err)
		}
	}

	startTime := time.Now()

	var scanResults []*scanner.ScanResult
	var checked proxyScanResult
	var file, scanType string
	var cleanup func()
	ctx, err := h.zones.withLimits(ctx, tenantID, target.Repositories...)
	if err == nil {
		ctx = withProxyOwner(ctx, proxyOwner{thisServer: scanner.LimitsOf(ctx).Confined})
		file, scanType, cleanup, err = h.scanInput(ctx, target)
	}
	if err == nil {
		checked, err = scanTempArtifact(ctx, h.malware, file, func(ctx context.Context) (downloadgate.Counts, error) {
			var verr error
			scanResults, verr = h.scannerManager.ScanWithAll(ctx, file, scanType)
			if verr == nil && len(scanResults) == 0 {
				verr = fmt.Errorf("no scanner produced a result for %s artifacts", scanType)
			}
			return downloadgate.Counts{}, verr // counted below
		})
		cleanup()
	}
	if err != nil {
		slog.ErrorContext(ctx, "scan failed for cached artifact", "cached_artifact_id", cachedArtifactID, "error", err)
		markFailed()
		return
	}

	duration := int(time.Since(startTime).Seconds())

	// Aggregate scan results
	aggregated := h.scannerManager.AggregateScanResults(scanResults)
	if aggregated == nil && checked.Malware > 0 {
		aggregated = &scanner.ScanResult{} // malware counts even when the other scanners failed
	}
	if aggregated == nil {
		slog.InfoContext(ctx, "no scan results for cached artifact", "cached_artifact_id", cachedArtifactID)
		// Mark as completed with no vulnerabilities
		if err := h.repo.MarkScanClean(ctx, tenantID, scanQueueID, cachedArtifactID, checked.MalwareScanned); err != nil {
			slog.ErrorContext(ctx, "failed to record clean cache scan", "cached_artifact_id", cachedArtifactID, "error", err)
		}
		return
	}

	// Count vulnerabilities by severity
	vulnCounts := make(map[string]int)
	var hasCritical bool
	for _, vuln := range aggregated.Vulnerabilities {
		vulnCounts[vuln.Severity]++
		if vuln.Severity == "CRITICAL" {
			hasCritical = true
		}
	}

	// Prepare metadata with artifact information for display
	metadata := map[string]interface{}{
		"artifact_path": artifactPath,
		"artifact_name": artifactPath, // Use path as name for cache items
		"artifact_type": artifactType,
		"source":        "cache",
		"cache_key":     target.CacheKey,
	}
	metadataJSON, err := json.Marshal(metadata)
	if err != nil {
		slog.WarnContext(ctx, "failed to marshal scan metadata", "cached_artifact_id", cachedArtifactID, "error", err)
		metadataJSON = []byte("{}")
	}

	// Determine risk level
	riskLevel := "low"
	if hasCritical {
		riskLevel = "critical"
	} else if vulnCounts["HIGH"] > 0 {
		riskLevel = "high"
	} else if vulnCounts["MEDIUM"] > 0 {
		riskLevel = "medium"
	}

	// Prepare vulnerability results JSONB
	vulnerabilityResults := map[string]interface{}{
		"total_found": len(aggregated.Vulnerabilities),
		"critical":    vulnCounts["CRITICAL"],
		"high":        vulnCounts["HIGH"],
		"medium":      vulnCounts["MEDIUM"],
		"low":         vulnCounts["LOW"],
		"scanners":    aggregated.Metadata,
		"details":     aggregated.Vulnerabilities,
	}

	// Marshal to JSON
	vulnerabilityResultsJSON, err := json.Marshal(vulnerabilityResults)
	if err != nil {
		slog.WarnContext(ctx, "failed to marshal vulnerability results", "cached_artifact_id", cachedArtifactID, "error", err)
		vulnerabilityResultsJSON = []byte("{}")
	}

	// Calculate overall score (0-100, lower is worse)
	overallScore := 100
	if hasCritical {
		overallScore = 20
	} else if vulnCounts["HIGH"] > 0 {
		overallScore = 50
	} else if vulnCounts["MEDIUM"] > 0 {
		overallScore = 70
	} else if vulnCounts["LOW"] > 0 {
		overallScore = 85
	}

	summary := fmt.Sprintf("Found %d vulnerabilities: %d critical, %d high, %d medium, %d low",
		len(aggregated.Vulnerabilities),
		vulnCounts["CRITICAL"],
		vulnCounts["HIGH"],
		vulnCounts["MEDIUM"],
		vulnCounts["LOW"])

	quarantineReason := ""
	if checked.Malware > 0 {
		quarantineReason = checked.malwareReason()
		riskLevel, overallScore = "critical", 0
		summary = quarantineReason + ". " + summary
	}

	// Store the scan, its results, the item's counts and quarantine flag and
	// complete the queue entry together, so a half-saved scan cannot leave
	// the item pointing at results that were never written.
	scanResultID, err := h.repo.SaveScanOutcome(ctx, repository.CacheScanOutcome{
		TenantID:             tenantID,
		QueueID:              scanQueueID,
		CachedArtifactID:     cachedArtifactID,
		ArtifactID:           target.ArtifactID, // may be nil
		ArtifactType:         artifactType,
		StartedAt:            startTime,
		DurationSeconds:      duration,
		ScanMetadata:         metadataJSON,
		OverallScore:         overallScore,
		RiskLevel:            riskLevel,
		Summary:              summary,
		VulnerabilityResults: vulnerabilityResultsJSON,
		Critical:             vulnCounts["CRITICAL"],
		High:                 vulnCounts["HIGH"],
		Medium:               vulnCounts["MEDIUM"],
		Low:                  vulnCounts["LOW"],
		Total:                len(aggregated.Vulnerabilities),
		Quarantine:           hasCritical || checked.Malware > 0,
		QuarantineReason:     quarantineReason,
		MalwareScanned:       checked.MalwareScanned,
	})
	if err != nil {
		slog.ErrorContext(ctx, "failed to save scan results", "cached_artifact_id", cachedArtifactID, "error", err)
		markFailed()
		return
	}

	slog.InfoContext(ctx, "scan completed for cached artifact",
		"cached_artifact_id", cachedArtifactID, "result_id", scanResultID, "vulnerabilities", len(aggregated.Vulnerabilities),
		"quarantined", hasCritical || checked.Malware > 0, "risk_level", riskLevel, "score", overallScore)
}

// DownloadCacheItem serves the item's cached bytes, subject to the download gate.
func (h *CacheHandler) DownloadCacheItem(c *gin.Context) {
	item, ok := h.cacheItem(c)
	if !ok {
		return
	}
	obj, found := h.proxy.CachedObject(item.CacheKey)
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "The artifact is no longer in the proxy cache"})
		return
	}

	if h.gate != nil && h.gate.Policy().Enabled() {
		state, _, err := h.gate.CachedState(c.Request.Context(), item.TenantID, item.CacheKey)
		if err != nil {
			slog.WarnContext(c.Request.Context(), "download gate could not read scan state", "cache_key", item.CacheKey, "error", err)
			state.ScanFailed = true // unknown is not clean
		}
		if p, ok := h.proxy.(interface {
			KnownMalicious(ctx context.Context, cacheKey string) (string, error)
		}); ok {
			if state.KnownMalicious, err = p.KnownMalicious(c.Request.Context(), item.CacheKey); err != nil {
				state.ScanFailed = true
			}
		}
		if respondToVerdict(c, h.gate.Policy().Evaluate(state)) {
			return
		}
	}

	f, err := os.Open(obj.Path)
	if err != nil {
		// Evicted between the lookup and the open.
		c.JSON(http.StatusNotFound, gin.H{"error": "The artifact is no longer in the proxy cache"})
		return
	}
	defer f.Close()

	name := path.Base("/" + item.ArtifactPath)
	if name == "/" || name == "." {
		name = "artifact"
	}
	c.Header("X-Cache-Checksum", "sha256:"+obj.SHA256)
	c.DataFromReader(http.StatusOK, obj.Size, obj.ContentType, f, map[string]string{
		"Content-Disposition": fmt.Sprintf("attachment; filename=%q", name),
	})
}

// FlushCache empties the proxy cache, which every tenant shares: this
// replica's disk, the shared tier when configured, and through it every other
// replica's disk within one sync interval. Records stay
// (with their scan and quarantine state) and show as no longer cached; the
// proxy fetches and checks each artifact again on next use.
func (h *CacheHandler) FlushCache(c *gin.Context) {
	if err := h.proxy.PurgeCache(); err != nil {
		respondInternal(c, err, "Failed to flush the proxy cache")
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Cache flushed successfully"})
}
