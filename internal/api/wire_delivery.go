package api

import (
	"context"
	"database/sql"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/artifactdata"
	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/registry"
	"github.com/securestor/securestor/internal/repoaccess"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/scanworkflow"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/storage"
	"github.com/securestor/securestor/internal/virtualrepo"
)

// delivery is how artifacts go in and out: hosted uploads and downloads,
// native registries, Helm, the remote proxy and the
// admin handlers around them.
type deliveryStage struct {
	cacheHandler               *handlers.CacheHandler
	remoteProxyHandler         *handlers.RemoteProxyHandler
	encryptionAdminHandler     *handlers.EncryptionAdminHandler
	securityToolsHandler       *handlers.SecurityToolsHandler
	workflowsHandler           *handlers.WorkflowsHandler
	helmHandler                *HelmHandler
	replicationSettingsHandler *ReplicationSettingsHandler
	artifactHandler            *handlers.ArtifactHandler
	metricsHandler             *handlers.MetricsHandler
	repositoryHandler          *handlers.RepositoryHandler
	uploadDownloadHandler      *handlers.UploadDownloadHandler
	registryService            *registry.Service
	embeddedHandler            *handlers.EmbeddedHandler
	repositoryAccessHandler    *handlers.RepositoryAccessHandler
	repoPermissions            *repoaccess.Store
}

// wireDelivery builds the artifact paths in and out (uploads, downloads, native
// registries, Helm, the remote proxy) and the admin handlers.
func wireDelivery(cfg *config.Config, db *sql.DB, p *platformStage, sc *scanningStage, id *identityStage, g *governanceStage) *deliveryStage {
	replicator := p.replicator
	healthChecker := p.healthChecker
	artifactRepo := p.artifactRepo
	artifactService := p.artifactService
	repositoryService := p.repositoryService
	blobStorage := p.blobStorage
	tmkService := p.tmkService
	encryptionService := p.encryptionService
	encryptedBackupService := p.encryptedBackupService
	scannerManager := sc.scannerManager
	scanService := sc.scanService
	embeddedService := sc.embeddedService
	tenantManagementService := id.tenantManagementService
	auditLogService := id.auditLogService
	policyService := g.policyService
	downloadGate := g.downloadGate
	attestationStore := g.attestationStore

	// Create replication mixin for enterprise replication across all handlers
	replicationMixin := handlers.NewReplicationMixin(replicator)
	slog.Debug("replication mixin created", "component", "replication")

	// Remote proxy for npm, maven, pypi, docker, helm, and the cache management
	// screen over its on-disk store
	var remoteProxyHandler *handlers.RemoteProxyHandler
	var cacheHandler *handlers.CacheHandler
	if scannerManager != nil {
		remoteProxyHandler = handlers.NewRemoteProxyHandler(scannerManager, repository.NewRemoteProxyRepository(db), repository.NewDownloadGateRepository(db))
		remoteProxyHandler.SetReplicationMixin(replicationMixin)
		remoteProxyHandler.SetDownloadGate(downloadGate)
		if sc.vulnDB.Enabled() {
			remoteProxyHandler.SetVulnerabilityDatabase(sc.vulnDB)
		}
		remoteProxyHandler.SetZones(zoneLimits(p.zones))
		enableProxySharedCache(remoteProxyHandler, blobStorage.ObjectStore(), p.connectedStore)
		cacheHandler = handlers.NewCacheHandler(remoteProxyHandler, scannerManager, repository.NewCacheRepository(db))
		cacheHandler.SetDownloadGate(downloadGate)
		cacheHandler.SetZones(zoneLimits(p.zones))
		slog.Debug("remote proxy handler initialized with replication support", "component", "proxy")
	} else {
		slog.Warn("remote proxy handler not initialized; the scanner manager is missing", "component", "proxy")
	}

	// Initialize encryption admin handler (status, encrypted backups)
	encryptionAdminHandler := handlers.NewEncryptionAdminHandler(cfg.EncryptionMode, cfg.EncryptionEnabled, encryptedBackupService)
	slog.Debug("encryption admin handler initialized")

	// Installed scanners, how often scans used them, and the settings in use
	securityToolsHandler := handlers.NewSecurityToolsHandler(repository.NewSecurityToolsRepository(db), scannerManager,
		scanSettings(g.downloadGate.Policy(), sc.vulnDB, scanService, remoteProxyHandler, sc.scanWorkers))
	if sc.vulnDB.Enabled() {
		securityToolsHandler.SetVulnerabilityDatabase(sc.vulnDB)
		g.findingsStore.SetScores(sc.vulnDB.BaseScores)
	}
	slog.Debug("security tools handler initialized")

	// Initialize workflows handler for workflow management
	workflowsHandler := handlers.NewWorkflowsHandler(scanworkflow.NewStore(db), sc.workflowResolver, scannerManager,
		repository.NewWorkflowRepository(db), artifactRepo)
	workflowsHandler.SetAutomation(context.Background(), sc.workflowRunner, g.workflowEnforcer, scanner.GrypeDBBuilt)
	slog.Debug("workflows handler initialized")

	// Initialize Helm handler for Helm chart repository with enterprise replication
	helmHandler := NewHelmHandler(
		filepath.Join(cfg.StoragePath, "helm"),
		artifactService,
		repositoryService,
		artifactRepo,
		replicationMixin,
	)
	slog.Debug("helm handler initialized with replication support")

	// Initialize replication settings handler for replication configuration
	replicationConfigService := service.NewReplicationConfigService(db)
	if blobStorage.ObjectStore() == nil {
		replicationConfigService.Originals = append([]string{cfg.StoragePath}, cfg.ErasureShardPaths...)
	}
	replicationSettingsHandler := NewReplicationSettingsHandler(replicationConfigService, tenantManagementService)
	slog.Debug("replication settings handler initialized")

	// Initialize artifact handler
	artifactHandler := handlers.NewArtifactHandler(artifactService, scanService)

	// Initialize metrics handler
	metricsHandler := handlers.NewMetricsHandler(repository.NewMetricsRepository(db), healthChecker)

	// Initialize repository handler
	repositoryHandler := handlers.NewRepositoryHandler(repositoryService, artifactService)

	// Initialize upload/download handler
	uploadDownloadConfig := &handlers.UploadDownloadConfig{
		EncryptionEnabled:   cfg.EncryptionEnabled,
		EncryptionEnforced:  cfg.EncryptionEnforced,
		EncryptionMode:      cfg.EncryptionMode,
		AWSKMSKeyID:         cfg.AWSKMSKeyID,
		ErasureDataShards:   cfg.ErasureDataShards,
		ErasureParityShards: cfg.ErasureParityShards,
	}
	uploadDownloadHandler := handlers.NewUploadDownloadHandler(
		artifactService,
		repositoryService,
		encryptionService,
		tmkService,
		policyService,
		auditLogService,
		scanService,
		blobStorage,
		uploadDownloadConfig,
	)
	uploadDownloadHandler.SetDownloadGate(downloadgate.Chain(embeddedService.CheckDownload, downloadGate.CheckArtifact, g.workflowEnforcer.CheckDownload))
	uploadDownloadHandler.SetSignatureStore(embeddedService.StoreSignature)

	// Per-repository permissions and virtual repositories
	repoPermissions := repoaccess.NewStore(db)
	virtualRepos := virtualrepo.NewStore(db)
	repositoryAccessHandler := handlers.NewRepositoryAccessHandler(repositoryService, repoPermissions, virtualRepos)
	repositoryHandler.SetZones(p.zones)
	repositoryHandler.SetVirtualMembers(repositoryAccessHandler.SetVirtualMembers)
	uploadDownloadHandler.SetVirtualRepositories(virtualRepos)

	registryService := newRegistryService(cfg, db, p, sc, id, g, uploadDownloadHandler, remoteProxyHandler)
	registryService.Permissions = repoPermissions
	registryService.Virtual = virtualRepos
	registryService.Backend = registry.WithVirtual(registryService.Backend)
	scanService.SetScanSourceProvider(registryService.ScanSource)
	scanService.SetScanTypeProvider(registryService.ScanType)
	uploadDownloadHandler.SetRegistryContent(func(ctx context.Context, a *models.Artifact) (artifactdata.Reader, bool, bool, error) {
		return registryService.OpenContent(ctx, a)
	})
	helmHandler.SetDownloadGate(downloadgate.Chain(embeddedService.CheckDownload, downloadGate.CheckArtifact, g.workflowEnforcer.CheckDownload))
	// Charts pushed with the Helm API are stored, encrypted and scanned like every upload.
	helmHandler.SetContentStore(&artifactdata.Store{
		Blobs:      blobStorage,
		Encrypt:    cfg.EncryptionEnabled,
		Encryption: encryptionService,
		TMK:        tmkService,
		KMSKeyID:   cfg.AWSKMSKeyID,
	}, uploadDownloadHandler.TriggerScan)
	embeddedHandler := handlers.NewEmbeddedHandler(embeddedService, artifactRepo, scanService)
	embeddedHandler.SetAuditLogService(auditLogService)
	embeddedHandler.OnPolicyChanged(func(tenantID, repositoryID uuid.UUID) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if n, err := attestationStore.VerifyRepository(ctx, tenantID, repositoryID); err != nil {
			slog.WarnContext(ctx, "re-verifying repository provenance failed", "component", "provenance", "tenant_id", tenantID, "repository_id", repositoryID, "checked", n, "error", err)
		} else if n > 0 {
			slog.InfoContext(ctx, "repository provenance re-verified", "component", "provenance", "tenant_id", tenantID, "repository_id", repositoryID, "attestations", n)
		}
	})

	return &deliveryStage{
		cacheHandler:               cacheHandler,
		remoteProxyHandler:         remoteProxyHandler,
		encryptionAdminHandler:     encryptionAdminHandler,
		securityToolsHandler:       securityToolsHandler,
		workflowsHandler:           workflowsHandler,
		helmHandler:                helmHandler,
		replicationSettingsHandler: replicationSettingsHandler,
		artifactHandler:            artifactHandler,
		metricsHandler:             metricsHandler,
		repositoryHandler:          repositoryHandler,
		uploadDownloadHandler:      uploadDownloadHandler,
		registryService:            registryService,
		embeddedHandler:            embeddedHandler,
		repositoryAccessHandler:    repositoryAccessHandler,
		repoPermissions:            repoPermissions,
	}
}

// enableProxySharedCache puts the shared object-storage tier behind the proxy's
// local cache (PROXY_SHARED_CACHE: auto, on or off). With auto it is on when
// blob storage uses an object store, which every replica shares already;
// PROXY_SHARED_CACHE_BUCKET puts it in a bucket of its own on the same backend.
// Startup stops when the store refuses the settings, and with "on" also without
// an object store or when it does not answer. With auto the server then starts
// without the tier and enables it once the store answers.
func enableProxySharedCache(proxy *handlers.RemoteProxyHandler, blobObjects storage.ObjectStore, connected *storage.ObjectStoreCheck) {
	cfg := handlers.ProxySharedCacheConfigFromEnv()
	if cfg.Mode == "off" {
		slog.Info("proxy shared cache disabled (PROXY_SHARED_CACHE=off); each replica caches on its own", "component", "proxy")
		return
	}
	store := blobObjects
	if cfg.Bucket != "" {
		oc := storage.ObjectStoreConfigFromEnv()
		if !oc.Enabled() && connected == nil {
			slog.Error("PROXY_SHARED_CACHE_BUCKET needs an object store: set BLOB_BACKEND to s3, gcs or azure", "component", "proxy")
			os.Exit(1)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		var s storage.ObjectStore
		var err error
		if connected != nil {
			own := *connected
			own.Bucket = cfg.Bucket
			s, err = own.Open(ctx)
		} else {
			oc.Bucket = cfg.Bucket
			s, err = storage.NewObjectStore(ctx, oc)
		}
		cancel()
		if err != nil {
			slog.Error("failed to connect to the proxy shared cache bucket", "component", "proxy", "error", err)
			os.Exit(1)
		}
		store = s
	}
	if store == nil {
		if cfg.Mode == "on" {
			slog.Error("PROXY_SHARED_CACHE=on needs an object store: set BLOB_BACKEND to s3, gcs or azure", "component", "proxy")
			os.Exit(1)
		}
		slog.Info("proxy shared cache off: blob storage is not an object store, so each replica caches on its own", "component", "proxy")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	err := proxy.EnableSharedCache(ctx, store, cfg)
	cancel()
	if err != nil {
		slog.Error("failed to enable the proxy shared cache", "component", "proxy", "store", store.String(), "error", err)
		os.Exit(1)
	}
	if !proxy.SharedCacheReady() {
		return
	}
	slog.Info("proxy shared cache enabled: replicas share proxied artifacts through the object store", "component", "proxy",
		"store", store.String(), "prefix", cfg.Prefix, "max_bytes", cfg.MaxBytes, "sync_interval", cfg.SyncInterval,
		"signed_refs", len(cfg.HMACKey) > 0)
}
