package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/health"
	"github.com/securestor/securestor/internal/repository"
)

// MetricsHandler handles metrics and health endpoints using Gin framework
type MetricsHandler struct {
	repo          *repository.MetricsRepository
	healthChecker *health.HealthChecker
}

// NewMetricsHandler creates a new Gin-based metrics handler
func NewMetricsHandler(repo *repository.MetricsRepository, healthChecker *health.HealthChecker) *MetricsHandler {
	return &MetricsHandler{
		repo:          repo,
		healthChecker: healthChecker,
	}
}

// GetCacheMetrics returns cache performance metrics
// GET /api/v1/gin/metrics/cache
func (h *MetricsHandler) GetCacheMetrics(c *gin.Context) {
	timeRange := c.DefaultQuery("time_range", "1h")

	// Parse time range
	duration := parseMetricsDuration(timeRange)
	startTime := time.Now().Add(-duration)

	cs, err := h.repo.CacheStatsSince(c.Request.Context(), startTime)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	l1H, l1M := cs.L1.Hits, cs.L1.Misses
	l2H, l2M := cs.L2.Hits, cs.L2.Misses
	l3H, l3M := cs.L3.Hits, cs.L3.Misses

	// Calculate hit rates
	l1Total := l1H + l1M
	l2Total := l2H + l2M
	l3Total := l3H + l3M

	var l1HitRate, l2HitRate, l3HitRate float64
	if l1Total > 0 {
		l1HitRate = float64(l1H) / float64(l1Total)
	}
	if l2Total > 0 {
		l2HitRate = float64(l2H) / float64(l2Total)
	}
	if l3Total > 0 {
		l3HitRate = float64(l3H) / float64(l3Total)
	}

	l1Lat, l2Lat, l3Lat := cs.L1.AvgLatencyMs, cs.L2.AvgLatencyMs, cs.L3.AvgLatencyMs

	c.JSON(http.StatusOK, gin.H{
		"time_range": timeRange,
		"cache_metrics": gin.H{
			"l1_hit_rate":       l1HitRate,
			"l2_hit_rate":       l2HitRate,
			"l3_hit_rate":       l3HitRate,
			"l1_hits":           l1H,
			"l1_misses":         l1M,
			"l2_hits":           l2H,
			"l2_misses":         l2M,
			"l3_hits":           l3H,
			"l3_misses":         l3M,
			"l1_avg_latency_ms": l1Lat,
			"l2_avg_latency_ms": l2Lat,
			"l3_avg_latency_ms": l3Lat,
			"total_requests":    l1Total + l2Total + l3Total,
		},
	})
}

// GetPerformanceMetrics returns system performance metrics
// GET /api/v1/gin/metrics/performance
func (h *MetricsHandler) GetPerformanceMetrics(c *gin.Context) {
	timeRange := c.DefaultQuery("time_range", "1h")

	duration := parseMetricsDuration(timeRange)
	startTime := time.Now().Add(-duration)

	ps, err := h.repo.PerformanceStatsSince(c.Request.Context(), startTime)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	avgReq, avgErr := ps.AvgRequests, ps.AvgErrors
	p50Val, p95Val, p99Val, maxRT := ps.P50Ms, ps.P95Ms, ps.P99Ms, ps.MaxMs
	totalBW := ps.TotalBandwidthMB

	// Calculate error rate
	var errorRate float64
	if avgReq > 0 {
		errorRate = (avgErr / avgReq)
	}

	c.JSON(http.StatusOK, gin.H{
		"time_range": timeRange,
		"response_time_metrics": gin.H{
			"p50_ms": p50Val,
			"p95_ms": p95Val,
			"p99_ms": p99Val,
			"max_ms": maxRT,
		},
		"throughput": gin.H{
			"requests_per_sec":  avgReq / 3600, // Convert hourly to per second
			"megabytes_per_sec": totalBW / 3600,
		},
		"error_rate": errorRate,
	})
}

// GetRepositoryHealth returns health status of all repositories
// GET /api/v1/gin/health/repositories
func (h *MetricsHandler) GetRepositoryHealth(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		return
	}
	rows, err := h.repo.RepositoryHealth(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}

	repositories := make([]gin.H, 0, len(rows))
	for _, r := range rows {
		repositories = append(repositories, gin.H{
			"id":            r.ID,
			"name":          r.Name,
			"type":          r.Type,
			"status":        r.Status,
			"url":           "", // Will be populated if needed
			"response_time": r.ResponseTime,
			"last_check":    r.LastCheck,
			"error_count":   r.ErrorCount,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"repositories": repositories,
		"total":        len(repositories),
	})
}

// GetAlerts returns active system alerts
// GET /api/v1/gin/alerts
func (h *MetricsHandler) GetAlerts(c *gin.Context) {
	status := c.DefaultQuery("status", "active")

	rows, err := h.repo.SystemAlertsByStatus(c.Request.Context(), status)
	if err != nil {
		respondInternal(c, err, "")
		return
	}

	alerts := make([]gin.H, 0, len(rows))
	for _, row := range rows {
		id, alertType, severity, message := row.ID, row.AlertType, row.Severity, row.Message
		repositoryID, createdAt, resolvedAt, metadata := row.RepositoryID, row.CreatedAt, row.ResolvedAt, row.Metadata

		// Default values
		metricValue := "N/A"
		threshold := "N/A"

		// Parse metadata JSON if present
		if metadata.Valid && metadata.String != "" {
			var meta map[string]interface{}
			if err := json.Unmarshal([]byte(metadata.String), &meta); err == nil {
				if val, ok := meta["metric_value"]; ok {
					metricValue = fmt.Sprintf("%.1f", val)
				}
				if thr, ok := meta["threshold"]; ok {
					threshold = fmt.Sprintf("%.1f", thr)
				}
				// Add unit if present
				if unit, ok := meta["unit"]; ok {
					unitStr, _ := unit.(string)
					if metricValue != "N/A" {
						metricValue = fmt.Sprintf("%s %s", metricValue, unitStr)
					}
					if threshold != "N/A" {
						threshold = fmt.Sprintf("%s %s", threshold, unitStr)
					}
				}
			}
		}

		alert := gin.H{
			"id":           id,
			"rule_name":    alertType,
			"severity":     severity,
			"message":      message,
			"created_at":   createdAt,
			"metric_value": metricValue,
			"threshold":    threshold,
		}

		if repositoryID.Valid {
			alert["repository_id"] = repositoryID.String
		}
		if resolvedAt.Valid {
			alert["resolved_at"] = resolvedAt.Time
		}

		alerts = append(alerts, alert)
	}

	c.JSON(http.StatusOK, gin.H{
		"alerts": alerts,
		"total":  len(alerts),
		"status": status,
	})
}

// GetLiveness returns liveness status (always returns OK if service is running)
// GET /api/v1/gin/health/live
func (h *MetricsHandler) GetLiveness(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"alive": true,
	})
}

// GetReadiness returns readiness status checking all dependencies
// GET /api/v1/gin/health/ready
func (h *MetricsHandler) GetReadiness(c *gin.Context) {
	if h.healthChecker == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": "Health checker not initialized",
		})
		return
	}

	checks := h.healthChecker.VerifyReadiness()

	// All checks must pass
	allReady := true
	for _, ready := range checks {
		if !ready {
			allReady = false
			break
		}
	}

	if allReady {
		c.JSON(http.StatusOK, checks)
	} else {
		c.JSON(http.StatusServiceUnavailable, checks)
	}
}

// GetHealth returns comprehensive health status (requires authentication)
// GET /api/v1/gin/health
func (h *MetricsHandler) GetHealth(c *gin.Context) {
	if h.healthChecker == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": "Health checker not initialized",
		})
		return
	}

	// Perform comprehensive health check
	status := h.healthChecker.GetHealthStatus()

	// Determine HTTP status code based on health
	httpStatus := http.StatusOK
	if status == nil {
		httpStatus = http.StatusServiceUnavailable
		c.JSON(httpStatus, gin.H{
			"status": "unhealthy",
		})
		return
	}

	c.JSON(httpStatus, status)
}

// parseMetricsDuration parses a time range string (e.g., "1h", "24h", "7d") into a duration
func parseMetricsDuration(timeRange string) time.Duration {
	// Default to 1 hour if parsing fails
	duration, err := time.ParseDuration(timeRange)
	if err != nil {
		// Try parsing as days (e.g., "7d")
		if len(timeRange) > 1 && timeRange[len(timeRange)-1] == 'd' {
			days := timeRange[:len(timeRange)-1]
			if d, err := time.ParseDuration(days + "h"); err == nil {
				return d * 24
			}
		}
		// Default to 1 hour
		return time.Hour
	}
	return duration
}
