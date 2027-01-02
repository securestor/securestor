package health

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"time"

	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/replicate"
)

// HealthStatus represents overall system health
type HealthStatus struct {
	Timestamp        time.Time                 `json:"timestamp"`
	Overall          string                    `json:"overall"` // "healthy", "degraded", "unhealthy"
	Database         ComponentHealth           `json:"database"`
	Cache            ComponentHealth           `json:"cache"`
	Storage          ComponentHealth           `json:"storage"`
	Replication      ComponentHealth           `json:"replication"`
	TimeSync         ComponentHealth           `json:"time_sync"` // NTP time synchronization
	ReplicationNodes map[string]NodeHealthInfo `json:"replication_nodes,omitempty"`
	ReadinessChecks  map[string]bool           `json:"readiness_checks,omitempty"`
	ResponseTime     string                    `json:"response_time"`
}

// ComponentHealth represents health of a system component
type ComponentHealth struct {
	Status    string    `json:"status"` // "healthy", "degraded", "unhealthy"
	Message   string    `json:"message"`
	LastCheck time.Time `json:"last_check"`
}

// NodeHealthInfo represents health of a storage node
type NodeHealthInfo struct {
	Status       string    `json:"status"`
	FailureCount int       `json:"failure_count"`
	LastCheck    time.Time `json:"last_check"`
}

// HealthChecker performs comprehensive health checks
type HealthChecker struct {
	db          *sql.DB
	redisClient interface{} // Generic interface to avoid hard dependency on Redis
	replication ReplicationStatus
	mutex       sync.RWMutex
	cache       *HealthStatus
}

// ReplicationStatus reports the health of the storage replication nodes.
type ReplicationStatus interface {
	GetHealthStatus() map[string]replicate.NodeHealth
}

// NewHealthChecker returns a checker of the database, cache, clock and, when
// replication is not nil, the replication nodes. Without replication
// configured, readiness does not depend on it. Call Run to refresh the
// cached status in the background.
func NewHealthChecker(database *sql.DB, replication ReplicationStatus) *HealthChecker {
	return &HealthChecker{db: database, replication: replication}
}

// SetRedisClient sets the Redis client for health checks (optional)
func (hc *HealthChecker) SetRedisClient(client interface{}) {
	hc.mutex.Lock()
	defer hc.mutex.Unlock()
	hc.redisClient = client
}

// GetHealthStatus returns current health status
func (hc *HealthChecker) GetHealthStatus() *HealthStatus {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	return hc.checkHealth(ctx)
}

// checkHealth performs comprehensive health checks
func (hc *HealthChecker) checkHealth(ctx context.Context) *HealthStatus {
	start := time.Now()

	status := &HealthStatus{
		Timestamp:        time.Now(),
		ReplicationNodes: make(map[string]NodeHealthInfo),
		ReadinessChecks:  make(map[string]bool),
	}

	var wg sync.WaitGroup

	// Check database
	wg.Add(1)
	go func() {
		defer wg.Done()
		status.Database = hc.checkDatabase(ctx)
	}()

	// Check cache
	wg.Add(1)
	go func() {
		defer wg.Done()
		status.Cache = hc.checkCache(ctx)
	}()

	// Check storage replication
	wg.Add(1)
	go func() {
		defer wg.Done()
		status.Replication, status.ReplicationNodes = hc.checkReplication(ctx)
	}()

	// Check time synchronization
	wg.Add(1)
	go func() {
		defer wg.Done()
		status.TimeSync = hc.checkTimeSync(ctx)
	}()

	wg.Wait()

	// Determine overall status
	status.Overall = hc.determineOverallStatus(status)
	status.ResponseTime = time.Since(start).String()

	// Cache the status
	hc.mutex.Lock()
	hc.cache = status
	hc.mutex.Unlock()

	return status
}

// checkDatabase checks database connectivity and replication lag
func (hc *HealthChecker) checkDatabase(ctx context.Context) ComponentHealth {
	health := ComponentHealth{
		LastCheck: time.Now(),
	}

	// Check connectivity
	err := hc.db.PingContext(ctx)
	if err != nil {
		health.Status = "unhealthy"
		health.Message = fmt.Sprintf("Database unreachable: %v", err)
		return health
	}

	// Check replication lag
	var lag sql.NullInt64
	err = hc.db.QueryRowContext(ctx,
		`SELECT EXTRACT(EPOCH FROM (NOW() - pg_last_xact_replay_timestamp()))::bigint`).Scan(&lag)

	if err != nil {
		// Might not have standby, that's OK for single instance
		health.Status = "healthy"
		health.Message = "Database healthy (single instance)"
		return health
	}

	if lag.Valid && lag.Int64 > 30 {
		health.Status = "degraded"
		health.Message = fmt.Sprintf("Replication lag: %d seconds", lag.Int64)
	} else {
		health.Status = "healthy"
		health.Message = "Database healthy"
	}

	return health
}

// checkCache checks Redis/cache connectivity
func (hc *HealthChecker) checkCache(ctx context.Context) ComponentHealth {
	health := ComponentHealth{
		LastCheck: time.Now(),
	}

	// Get Redis client safely
	hc.mutex.RLock()
	redisClient := hc.redisClient
	hc.mutex.RUnlock()

	// If no Redis client configured, return not configured status
	if redisClient == nil {
		health.Status = "healthy"
		health.Message = "Cache not configured (optional)"
		return health
	}

	// Enterprise-grade Redis health check
	start := time.Now()

	// Type assert to access Redis methods
	type RedisPinger interface {
		Ping(context.Context) error
	}

	type RedisInfo interface {
		GetInfo(context.Context) (map[string]string, error)
	}

	type RedisStats interface {
		GetStats() map[string]interface{}
	}

	// Check 1: Ping connectivity
	if pinger, ok := redisClient.(RedisPinger); ok {
		if err := pinger.Ping(ctx); err != nil {
			health.Status = "unhealthy"
			health.Message = fmt.Sprintf("Redis unreachable: %v", err)
			return health
		}
	} else {
		// Fallback: try to call Ping() via reflection or generic client
		// For go-redis/v9 compatibility
		type RedisClientV9 interface {
			Ping(context.Context) interface{ Err() error }
		}
		if clientV9, ok := redisClient.(RedisClientV9); ok {
			if err := clientV9.Ping(ctx).Err(); err != nil {
				health.Status = "unhealthy"
				health.Message = fmt.Sprintf("Redis unreachable: %v", err)
				return health
			}
		} else {
			// Unknown client type - assume degraded
			health.Status = "degraded"
			health.Message = "Redis client type not recognized for health check"
			return health
		}
	}

	// Measure response time
	responseTime := time.Since(start)

	// Check 2: Response time threshold (enterprise SLA)
	const maxResponseTime = 100 * time.Millisecond
	if responseTime > maxResponseTime {
		health.Status = "degraded"
		health.Message = fmt.Sprintf("Redis slow response: %v (threshold: %v)", responseTime.Round(time.Millisecond), maxResponseTime)
		return health
	}

	// Check 3: Try to get additional info if available
	var additionalInfo string
	if infoGetter, ok := redisClient.(RedisInfo); ok {
		info, err := infoGetter.GetInfo(ctx)
		if err == nil {
			// Check memory usage if available
			if usedMemory, exists := info["used_memory_human"]; exists {
				additionalInfo = fmt.Sprintf(" Memory: %s", usedMemory)
			}
		}
	}

	// Check 4: Pool statistics if available
	if statsGetter, ok := redisClient.(RedisStats); ok {
		stats := statsGetter.GetStats()
		if poolSize, exists := stats["pool_size"]; exists {
			if activeConns, exists2 := stats["active_connections"]; exists2 {
				additionalInfo += fmt.Sprintf(" Pool: %v/%v", activeConns, poolSize)
			}
		}
	}

	// All checks passed
	health.Status = "healthy"
	health.Message = fmt.Sprintf("Redis healthy (response: %v)%s",
		responseTime.Round(time.Millisecond), additionalInfo)

	return health
}

// checkReplication checks storage replication health
func (hc *HealthChecker) checkReplication(ctx context.Context) (ComponentHealth, map[string]NodeHealthInfo) {
	health := ComponentHealth{
		LastCheck: time.Now(),
	}

	nodeHealth := make(map[string]NodeHealthInfo)

	if hc.replication == nil {
		health.Status = "healthy"
		health.Message = "Replication nodes not configured (REPLICATION_BUCKETS)"
		return health, nodeHealth
	}

	// Get node health status
	nodeStatus := hc.replication.GetHealthStatus()

	healthyCount := 0
	for nodeID, status := range nodeStatus {
		info := NodeHealthInfo{
			FailureCount: status.FailureCount,
			LastCheck:    status.LastCheck,
		}

		if status.IsHealthy {
			info.Status = "healthy"
			healthyCount++
		} else {
			info.Status = "unhealthy"
		}

		nodeHealth[nodeID] = info
	}

	// Determine replication health
	totalNodes := len(nodeStatus)
	requiredHealthyNodes := min(2, totalNodes) // one node is a valid choice

	if healthyCount < requiredHealthyNodes {
		health.Status = "unhealthy"
		health.Message = fmt.Sprintf("Insufficient replicas: %d/%d healthy", healthyCount, totalNodes)
	} else if healthyCount < totalNodes {
		health.Status = "degraded"
		health.Message = fmt.Sprintf("Replication degraded: %d/%d nodes healthy", healthyCount, totalNodes)
	} else {
		health.Status = "healthy"
		health.Message = fmt.Sprintf("All %d nodes healthy", totalNodes)
	}

	return health, nodeHealth
}

// checkTimeSync verifies system time is synchronized correctly
func (hc *HealthChecker) checkTimeSync(ctx context.Context) ComponentHealth {
	health := ComponentHealth{
		LastCheck: time.Now(),
		Status:    "healthy",
	}

	// Check TZ environment variable
	tz := time.Now().Location().String()
	if tz != "UTC" && tz != "" {
		health.Status = "degraded"
		health.Message = fmt.Sprintf("Timezone is %s (expected UTC)", tz)
		return health
	}

	// Verify database time matches system time (within reasonable drift)
	var dbTime time.Time
	err := hc.db.QueryRowContext(ctx, "SELECT NOW()").Scan(&dbTime)
	if err != nil {
		health.Status = "degraded"
		health.Message = fmt.Sprintf("Cannot query database time: %v", err)
		return health
	}

	systemTime := time.Now()
	timeDrift := systemTime.Sub(dbTime).Abs()

	// Allow 5 second drift (generous for container environments)
	const maxDrift = 5 * time.Second
	if timeDrift > maxDrift {
		health.Status = "unhealthy"
		health.Message = fmt.Sprintf("Time drift detected: %v (max allowed: %v)", timeDrift, maxDrift)
		return health
	}

	health.Message = fmt.Sprintf("Time synchronized (drift: %v)", timeDrift.Round(time.Millisecond))
	return health
}

// determineOverallStatus determines overall system health
func (hc *HealthChecker) determineOverallStatus(status *HealthStatus) string {
	// If any critical component is unhealthy, system is unhealthy
	if status.Database.Status == "unhealthy" ||
		status.Replication.Status == "unhealthy" ||
		status.TimeSync.Status == "unhealthy" {
		return "unhealthy"
	}

	// If any component is degraded, system is degraded
	if status.Database.Status == "degraded" ||
		status.Cache.Status == "degraded" ||
		status.Replication.Status == "degraded" ||
		status.TimeSync.Status == "degraded" {
		return "degraded"
	}

	return "healthy"
}

// Run refreshes the cached status every 15 seconds until ctx ends.
func (hc *HealthChecker) Run(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = hc.checkHealth(checkCtx)
		cancel()
	}
}

// GetCachedStatus returns the last cached health status
func (hc *HealthChecker) GetCachedStatus() *HealthStatus {
	hc.mutex.RLock()
	defer hc.mutex.RUnlock()

	if hc.cache == nil {
		return &HealthStatus{
			Overall:   "unknown",
			Timestamp: time.Now(),
		}
	}

	return hc.cache
}

// VerifyReadiness performs readiness checks
func (hc *HealthChecker) VerifyReadiness() map[string]bool {
	checks := make(map[string]bool)

	// Check database
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	err := hc.db.PingContext(ctx)
	cancel()
	checks["database_ready"] = err == nil

	// Check replication, when replication nodes are configured
	if hc.replication != nil {
		healthyNodes, nodes := 0, hc.replication.GetHealthStatus()
		for _, status := range nodes {
			if status.IsHealthy {
				healthyNodes++
			}
		}
		checks["replication_ready"] = healthyNodes >= min(2, len(nodes))
	}

	// Check config
	config.LoadEnvOnce()
	checks["config_ready"] = true

	return checks
}
