package middleware

import (
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// HTTP request metrics
	httpRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "Total number of HTTP requests",
		},
		[]string{"method", "endpoint", "status"},
	)

	httpRequestDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "http_request_duration_seconds",
			Help:    "HTTP request duration in seconds",
			Buckets: []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10},
		},
		[]string{"method", "endpoint"},
	)

	httpRequestSize = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "http_request_size_bytes",
			Help:    "HTTP request size in bytes",
			Buckets: prometheus.ExponentialBuckets(100, 10, 8), // 100B to 100MB
		},
		[]string{"method", "endpoint"},
	)

	httpResponseSize = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "http_response_size_bytes",
			Help:    "HTTP response size in bytes",
			Buckets: prometheus.ExponentialBuckets(100, 10, 8),
		},
		[]string{"method", "endpoint"},
	)

	activeRequests = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "http_requests_active",
			Help: "Number of active HTTP requests",
		},
	)

	// Database metrics
	dbQueryDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "db_query_duration_seconds",
			Help:    "Database query duration in seconds",
			Buckets: []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1},
		},
		[]string{"query_type", "table"},
	)

	dbConnectionsActive = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "db_connections_active",
			Help: "Number of active database connections",
		},
	)

	// Cache metrics
	cacheHits = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "cache_hits_total",
			Help: "Total number of cache hits",
		},
		[]string{"cache_type"},
	)

	cacheMisses = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "cache_misses_total",
			Help: "Total number of cache misses",
		},
		[]string{"cache_type"},
	)

	cacheOperationDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "cache_operation_duration_seconds",
			Help:    "Cache operation duration in seconds",
			Buckets: []float64{.0001, .0005, .001, .005, .01, .05, .1},
		},
		[]string{"operation", "cache_type"},
	)

	// Business metrics
	artifactUploads = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "artifact_uploads_total",
			Help: "Total number of artifact uploads",
		},
		[]string{"artifact_type", "status"},
	)

	artifactDownloads = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "artifact_downloads_total",
			Help: "Total number of artifact downloads",
		},
		[]string{"artifact_type"},
	)

	securityScans = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "security_scans_total",
			Help: "Total number of security scans",
		},
		[]string{"scanner", "status"},
	)

	vulnerabilitiesFound = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "vulnerabilities_found_total",
			Help: "Total number of vulnerabilities found",
		},
		[]string{"severity", "scanner"},
	)
)

// PrometheusMiddleware collects HTTP metrics for Prometheus
func PrometheusMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		// Route templates only: raw paths of unmatched requests would let any
		// client create unbounded label values
		path := c.FullPath()
		if path == "" {
			path = "unmatched"
		}

		// Increment active requests
		activeRequests.Inc()
		defer activeRequests.Dec()

		// Track request size
		if c.Request.ContentLength > 0 {
			httpRequestSize.WithLabelValues(
				c.Request.Method,
				path,
			).Observe(float64(c.Request.ContentLength))
		}

		// Process request
		c.Next()

		// Record metrics after request processing
		duration := time.Since(start).Seconds()
		status := strconv.Itoa(c.Writer.Status())

		httpRequestsTotal.WithLabelValues(
			c.Request.Method,
			path,
			status,
		).Inc()

		httpRequestDuration.WithLabelValues(
			c.Request.Method,
			path,
		).Observe(duration)

		// Track response size
		httpResponseSize.WithLabelValues(
			c.Request.Method,
			path,
		).Observe(float64(c.Writer.Size()))
	}
}

// PerformanceMetrics tracks custom business metrics
type PerformanceMetrics struct{}

// RecordArtifactUpload records artifact upload metrics
func (pm *PerformanceMetrics) RecordArtifactUpload(artifactType, status string) {
	artifactUploads.WithLabelValues(artifactType, status).Inc()
}

// RecordArtifactDownload records artifact download metrics
func (pm *PerformanceMetrics) RecordArtifactDownload(artifactType string) {
	artifactDownloads.WithLabelValues(artifactType).Inc()
}

// RecordSecurityScan records security scan metrics
func (pm *PerformanceMetrics) RecordSecurityScan(scanner, status string) {
	securityScans.WithLabelValues(scanner, status).Inc()
}

// RecordVulnerability records vulnerability finding
func (pm *PerformanceMetrics) RecordVulnerability(severity, scanner string) {
	vulnerabilitiesFound.WithLabelValues(severity, scanner).Inc()
}

// RecordDatabaseQuery records database query duration
func (pm *PerformanceMetrics) RecordDatabaseQuery(queryType, table string, duration time.Duration) {
	dbQueryDuration.WithLabelValues(queryType, table).Observe(duration.Seconds())
}

// SetActiveConnections sets the number of active database connections
func (pm *PerformanceMetrics) SetActiveConnections(count int) {
	dbConnectionsActive.Set(float64(count))
}

// RecordCacheHit records a cache hit
func (pm *PerformanceMetrics) RecordCacheHit(cacheType string) {
	cacheHits.WithLabelValues(cacheType).Inc()
}

// RecordCacheMiss records a cache miss
func (pm *PerformanceMetrics) RecordCacheMiss(cacheType string) {
	cacheMisses.WithLabelValues(cacheType).Inc()
}

// RecordCacheOperation records cache operation duration
func (pm *PerformanceMetrics) RecordCacheOperation(operation, cacheType string, duration time.Duration) {
	cacheOperationDuration.WithLabelValues(operation, cacheType).Observe(duration.Seconds())
}

// NewPerformanceMetrics creates a new PerformanceMetrics instance
func NewPerformanceMetrics() *PerformanceMetrics {
	return &PerformanceMetrics{}
}

// ResponseTimeMiddleware adds response time header
func ResponseTimeMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		duration := time.Since(start)
		c.Header("X-Response-Time", duration.String())
	}
}
