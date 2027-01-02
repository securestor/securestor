// Package metrics holds security and operations metrics that several
// packages record, and the /metrics endpoint.
package metrics

import (
	"crypto/subtle"
	"net"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// SecurityEvents counts events worth alerting on. Keep the label values a
// small fixed set: never user names, IPs or paths.
var SecurityEvents = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "securestor_security_events_total",
	Help: "Security-relevant events: sign-in failures, lockouts, rate limiting, MFA failures, blocked destinations.",
}, []string{"event", "reason"})

// Security records one security event.
func Security(event, reason string) {
	SecurityEvents.WithLabelValues(event, reason).Inc()
}

// Handler serves Prometheus metrics. With a token, scrapers must send
// "Authorization: Bearer <token>"; without one, only loopback and private
// network peers (the cluster) may scrape. The peer is the direct TCP peer,
// not X-Forwarded-For.
func Handler(token string) gin.HandlerFunc {
	h := promhttp.Handler()
	return func(c *gin.Context) {
		if token != "" {
			got := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				c.AbortWithStatus(http.StatusUnauthorized)
				return
			}
		} else if !internalPeer(c.Request.RemoteAddr) {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		h.ServeHTTP(c.Writer, c.Request)
	}
}

func internalPeer(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}

// Leader is 1 for each singleton job this replica currently leads.
var Leader = promauto.NewGaugeVec(prometheus.GaugeOpts{
	Name: "securestor_leader",
	Help: "1 when this replica leads the named singleton background job.",
}, []string{"job"})

// ScanJobs counts scan jobs by outcome: queued, started, completed, failed,
// retried, rejected (queue full) and abandoned (out of attempts).
var ScanJobs = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "securestor_scan_jobs_total",
	Help: "Scan jobs by outcome.",
}, []string{"outcome"})

// ScanWorkersBusy is the number of this replica's scan workers running a scan.
var ScanWorkersBusy = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "securestor_scan_workers_busy",
	Help: "Scan workers on this replica that are running a scan.",
})

// ScanWorkersConnected is the number of separate scan workers (SCAN_EXECUTION=worker)
// that are connected to this replica and ready.
var ScanWorkersConnected = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "securestor_scan_workers_connected",
	Help: "Separate scan workers connected to this replica and ready.",
})

// ScanWorkerJobs counts jobs sent to separate scan workers by outcome:
// completed, failed, canceled and lost (the worker stopped answering).
var ScanWorkerJobs = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "securestor_scan_worker_jobs_total",
	Help: "Jobs sent to separate scan workers by outcome.",
}, []string{"outcome"})

// ScanQueueDepth is the number of queued scans across the cluster, as last seen by this replica.
var ScanQueueDepth = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "securestor_scan_queue_depth",
	Help: "Scans waiting for a worker, across all replicas.",
})

// RealtimeEvents counts WebSocket fan-out events: published, received,
// publish_failed and dropped (a slow client's buffer was full).
var RealtimeEvents = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "securestor_realtime_events_total",
	Help: "Real-time (WebSocket) fan-out events by outcome.",
}, []string{"outcome"})

// ProxySharedCache counts operations on the proxy's shared object-storage
// cache tier by operation (lookup, pull, publish, invalidate, purge, sync, gc)
// and outcome (hit, miss, stale, ok, error, rejected, dropped, skipped).
var ProxySharedCache = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "securestor_proxy_shared_cache_total",
	Help: "Operations on the proxy's shared object-storage cache tier by operation and outcome.",
}, []string{"op", "outcome"})

// ProxySharedCacheBytes is the size of the proxy's shared cache tier as last
// measured by its janitor, as seen by this replica.
var ProxySharedCacheBytes = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "securestor_proxy_shared_cache_bytes",
	Help: "Bytes of content in the proxy's shared object-storage cache tier, as last measured by its janitor.",
})

// StorageZoneCopyReads counts files and parts of files that were read from a
// copy, because their own storage zone failed.
var StorageZoneCopyReads = promauto.NewCounter(prometheus.CounterOpts{
	Name: "securestor_storage_zone_copy_reads_total",
	Help: "Files read from a copy in another storage zone because their own zone failed.",
})

// StorageZoneCopiesWaiting and StorageZoneCopyOldestSeconds describe the copies
// that one target still has to get. The server that maintains the zones sets
// them; on the others they stay unset.
var (
	StorageZoneCopiesWaiting = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "securestor_storage_zone_copies_waiting",
		Help: "Files that still have to be copied to a storage zone.",
	}, []string{"target"})
	StorageZoneCopyOldestSeconds = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "securestor_storage_zone_copy_oldest_waiting_seconds",
		Help: "How long the oldest file has waited to be copied to a storage zone.",
	}, []string{"target"})
)
