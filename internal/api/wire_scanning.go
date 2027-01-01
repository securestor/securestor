package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/alerts"
	"github.com/securestor/securestor/internal/cache"
	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/notify"
	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/scanworker"
	"github.com/securestor/securestor/internal/scanworkflow"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/vulndb"
)

// scanning is the scanners, the scan pipeline, alerts, embedded-device
// checks, caching and the workflow engine.
type scanningStage struct {
	scannerManager   *scanner.ScannerManager
	scanService      *service.ScanService
	vulnDB           *vulndb.DB
	alertNotifier    *alerts.Notifier
	notifications    *notify.Service
	notifyStore      *notify.Store
	embeddedService  *embedded.Service
	cacheService     *cache.CacheService
	workflowResolver *scanworkflow.Resolver
	workflowRunner   *scanworkflow.Runner
	scanWorkers      *scanworker.Server // nil: scanners run in this process
}

// wireScanning builds the scanners and scan pipeline, security alerts, embedded-device
// checks, the Redis and multi-tier caches and the workflow engine.
func wireScanning(cfg *config.Config, db *sql.DB, p *platformStage) *scanningStage {
	artifactRepo := p.artifactRepo
	complianceRepo := p.complianceRepo
	vulnerabilityRepo := p.vulnerabilityRepo
	scanRepo := p.scanRepo
	blobStorage := p.blobStorage
	tmkService := p.tmkService
	encryptionService := p.encryptionService

	// With SCAN_EXECUTION=worker, separate workers run the scanner programs
	scanWorkers, err := scanworker.FromEnv()
	if err != nil {
		slog.Error("scan worker settings", "error", err)
		os.Exit(1)
	}
	if scanWorkers != nil {
		scanner.UseRemote(scanWorkers)
	}

	// Initialize scanner manager
	scannerManager := scanner.NewScannerManager()

	// Initialize scan service
	scanService := service.NewScanService(
		vulnerabilityRepo,
		complianceRepo,
		scanRepo,
		artifactRepo,
		blobStorage,
		scannerManager,
		cfg.StoragePath+"/temp",
	)

	scanService.SetZoneLimits(zoneLimits(p.zones))

	// Real-time security alerts (ALERT_* settings); nil when no destination is configured
	alertNotifier := alerts.New(alerts.ConfigFromEnv(config.GetEnvWithFallback))
	scanService.SetAlerts(alertNotifier)
	if alertNotifier.Enabled() {
		slog.Info("security alerts enabled", "component", "alerts")
	}
	// In-app notifications for the people who must act; e-mail and the
	// realtime channel are connected once those exist
	notifyStore := notify.NewStore(db)
	notifications := notify.NewService(notifyStore, 4096)
	scanService.SetNotifications(notifications)

	// Configure encryption services for secure scanning of encrypted artifacts
	// This enables ephemeral in-memory decryption during security scans
	scanService.SetEncryptionServices(encryptionService, tmkService, nil)
	slog.Debug("scan service configured with encryption support", "component", "scan")

	// Scans run on a bounded worker pool fed by a durable queue that all replicas share.
	scanService.SetQueue(service.NewScanQueue(db, service.ScanQueueConfigFromEnv(), scanService.RunQueuedScan))

	// Embedded & IoT: signature verification and SBOM handling run on the decrypted file during scans
	embeddedService := embedded.NewService(db, embedded.NewCosignVerifier())
	scanService.SetArtifactFileHook(func(ctx context.Context, artifact *models.Artifact, path string) (map[string]interface{}, func()) {
		meta, cleanup, err := embeddedService.PrepareScan(ctx, artifact, path)
		if err != nil {
			slog.WarnContext(ctx, "embedded scan preparation problems", "component", "embedded", "artifact_id", artifact.ID, "error", err)
		}
		return meta, cleanup
	})
	// Generate a CycloneDX SBOM (syft) for every scanned artifact, stored per
	// tenant next to uploaded ones (SBOM_GENERATION_ENABLED, SBOM_TIMEOUT)
	scanService.SetGeneratedSBOMStore(embeddedService)
	embeddedService.OnVerified(signatureNotifier(notifications))

	// SecureStor's own vulnerability database, compared with each scan (VULNDB_*)
	vulnDB := vulndb.New(db, vulndb.ConfigFromEnv(config.GetEnvWithFallback))
	if vulnDB.Enabled() {
		scanService.SetVulnerabilityDatabase(vulnDB)
	}

	// Initialize Redis cache
	var cacheService *cache.CacheService
	if cfg.RedisURL != "" {
		redisClient, err := cache.NewRedisClient(cache.RedisConfig{
			URL:              cfg.RedisURL,
			MaxRetries:       3,
			PoolSize:         10,
			SentinelAddrs:    cache.ParseSentinelAddrs(cfg.RedisSentinelAddrs),
			SentinelMaster:   cfg.RedisSentinelMaster,
			SentinelPassword: cfg.RedisSentinelPassword,
		})
		if err != nil {
			slog.Warn("redis initialization failed; continuing without the redis cache", "component", "cache", "error", err)
		} else {
			cacheConfig := cache.CacheConfig{
				DefaultTTL:    time.Duration(cfg.RedisCacheTTL) * time.Second,
				ArtifactTTL:   24 * time.Hour,
				ScanResultTTL: 12 * time.Hour,
				WorkflowTTL:   6 * time.Hour,
				SessionTTL:    time.Duration(cfg.RedisSessionTTL) * time.Second,
			}
			cacheService = cache.NewCacheService(redisClient, cacheConfig)
			slog.Info("redis cache service initialized", "component", "cache")
		}
	}

	// Tenants' scan workflows choose which scanners run for each artifact;
	// without a matching workflow the built-in one for the type applies.
	// Their triggers rescan artifacts on a schedule and when the vulnerability
	// data is updated.
	var workflowResolver *scanworkflow.Resolver
	var workflowRunner *scanworkflow.Runner
	if scannerManager != nil {
		workflowStore := scanworkflow.NewStore(db)
		workflowResolver = scanworkflow.NewResolver(workflowStore, scanworkflow.ScannerCatalog{Manager: scannerManager})
		scanService.SetWorkflowResolver(workflowResolver)
		workflowRunner = scanworkflow.NewRunner(db, workflowStore,
			func(ctx context.Context, artifactID uuid.UUID, meta map[string]interface{}) (bool, error) {
				queued, err := scanService.Rescan(ctx, artifactID, meta)
				if errors.Is(err, service.ErrScanQueueFull) {
					return false, fmt.Errorf("%w: %v", scanworkflow.ErrBackpressure, err)
				}
				return queued, err
			},
			scanner.GrypeDBBuilt, scanner.MaintainGrypeDB)
		scanner.MaintainDepScanDB(context.Background())
	}

	return &scanningStage{
		scanWorkers:      scanWorkers,
		scannerManager:   scannerManager,
		scanService:      scanService,
		vulnDB:           vulnDB,
		alertNotifier:    alertNotifier,
		notifications:    notifications,
		notifyStore:      notifyStore,
		embeddedService:  embeddedService,
		cacheService:     cacheService,
		workflowResolver: workflowResolver,
		workflowRunner:   workflowRunner,
	}
}

// signatureNotifier tells people when an artifact's signature fails to
// verify, cannot be checked, or is missing where the repository requires one.
// The key includes the signature's digest, so the same bad signature is
// reported once and a new upload is reported again.
func signatureNotifier(n *notify.Service) func(context.Context, *models.Artifact, embedded.VerifyOutcome) {
	return func(_ context.Context, a *models.Artifact, o embedded.VerifyOutcome) {
		label := a.Name + " " + a.Version
		ev := notify.Event{
			TenantID: a.TenantID, Category: notify.CategorySignatures,
			Link: "artifact:" + a.ID.String(), ResourceType: "artifact", ResourceID: a.ID.String(),
			DedupeKey: "sig:" + a.ID.String() + ":" + o.Status + ":" + o.MaterialDigest,
		}
		switch {
		case o.Status == embedded.StatusInvalid:
			ev.Severity, ev.Title = notify.SeverityHigh, "Signature of "+label+" does not verify"
			ev.Message = "The signature does not match the file or the repository's trusted signer: " + o.Error
		case o.Status == embedded.StatusError:
			ev.Severity, ev.Title = notify.SeverityMedium, "Signature of "+label+" could not be checked"
			ev.Message = o.Error
		case o.Status == embedded.StatusUnsigned && o.Required:
			ev.Severity, ev.Title = notify.SeverityMedium, label+" is unsigned"
			ev.Message = "The repository requires a signature, so downloads of this artifact are refused until one is attached and verified."
		default:
			return
		}
		n.Publish(ev)
	}
}
