package api

import (
	"context"
	"database/sql"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/backup"
	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/health"
	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/storage"
	"github.com/securestor/securestor/internal/validation"
	"github.com/securestor/securestor/internal/zones"
)

// platform is storage, keys, backups and the repositories and core
// services everything else is built on.
type platformStage struct {
	replicator             *replicate.UnifiedReplicator
	nodeMonitor            *replicate.ReplicationService
	healthChecker          *health.HealthChecker
	artifactRepo           *repository.ArtifactRepository
	complianceRepo         *repository.ComplianceRepository
	vulnerabilityRepo      *repository.VulnerabilityRepository
	scanRepo               *repository.ScanRepository
	artifactService        *service.ArtifactService
	repositoryService      *service.RepositoryService
	complianceService      *service.ComplianceService
	blobStorage            *storage.BlobStorage
	zones                  *zones.Manager
	connectedStore         *storage.ObjectStoreCheck // from the Storage page; nil: BLOB_ settings or local disk
	tmkService             *encrypt.TMKService
	encryptionService      *encrypt.EncryptionService
	encryptedBackupService *service.EncryptedBackupService
	backupScheduler        *backup.Scheduler
}

// wirePlatform builds storage, keys, backups, the replicator, the health checker
// and the core repositories and services.
func wirePlatform(cfg *config.Config, db *sql.DB) *platformStage {
	// Artifact replication to each tenant's configured targets
	replicator := replicate.NewUnifiedReplicator(db)

	// Health of the REPLICATION_BUCKETS storage nodes, when they are configured;
	// readiness depends on them only then
	var nodeMonitor *replicate.ReplicationService
	var replicationNodes health.ReplicationStatus
	if config.GetEnvWithFallback("REPLICATION_BUCKETS", "") != "" {
		nodeMonitor = replicate.NewNodeMonitor()
		replicationNodes = nodeMonitor
	}
	healthChecker := health.NewHealthChecker(db, replicationNodes)

	// Initialize repositories
	artifactRepo := repository.NewArtifactRepository(db)
	repositoryRepo := repository.NewRepositoryRepository(db)
	complianceRepo := repository.NewComplianceRepository(db)
	vulnerabilityRepo := repository.NewVulnerabilityRepository(db)
	scanRepo := repository.NewScanRepository(db)

	// Initialize services
	artifactService := service.NewArtifactService(artifactRepo, db)
	repositoryService := service.NewRepositoryService(repositoryRepo)
	complianceService := service.NewComplianceService(complianceRepo, vulnerabilityRepo)

	ctx := context.Background()
	kmsClient, err := NewKMSClient(ctx, cfg)
	if err != nil {
		slog.Error("failed to create KMS client", "error", err)
		os.Exit(1)
	}

	// Blob storage: an object store (BLOB_BACKEND=s3|gcs|azure, or connected in
	// the Storage page), which every replica shares, or erasure-coded local
	// disks (ERASURE_* settings).
	var objects storage.ObjectStore
	seal := zones.Sealer{KeyID: cfg.AWSKMSKeyID}
	if !strings.EqualFold(cfg.EncryptionMode, "mock") {
		seal.KMS = kmsClient
	}
	connected, err := zones.Active(ctx, db, seal)
	if err != nil {
		// Never fall back to the disk: artifacts would seem lost and new ones
		// would be stored in the wrong place
		slog.Error("the storage connected in Platform Admin > Storage cannot be used; the BLOB_ settings of the server override it", "error", err)
		os.Exit(1)
	}
	if connected != nil {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		store, serr := connected.Open(ctx)
		cancel()
		if serr != nil {
			slog.Error("failed to connect to the object store of the Storage page", "error", serr)
			os.Exit(1)
		}
		objects = store
	} else if oc := storage.ObjectStoreConfigFromEnv(); oc.Enabled() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		store, serr := storage.NewObjectStore(ctx, oc)
		cancel()
		if serr != nil {
			slog.Error("failed to connect to blob object store", "error", serr)
			os.Exit(1)
		}
		objects = store
	}
	storageConfig := storage.StorageConfig{
		BasePath:     cfg.StoragePath,
		DataShards:   cfg.ErasureDataShards,
		ParityShards: cfg.ErasureParityShards,
		ShardPaths:   cfg.ErasureShardPaths,
		Objects:      objects,
	}
	blobStorage, err := storage.NewBlobStorage(storageConfig)
	if err != nil {
		slog.Error("failed to initialize blob storage", "error", err)
		os.Exit(1)
	}
	if layout := blobStorage.Layout(); layout.ObjectStore != "" {
		slog.Info("blob storage uses an object store; durability and redundancy are the store's and every replica shares it", "object_store", layout.ObjectStore)
	} else if len(layout.Volumes) > 1 {
		slog.Info("erasure coding across volumes",
			"data_shards", layout.DataShards, "parity_shards", layout.ParityShards, "volumes", len(layout.Volumes), "volume_failures_tolerated", layout.DiskFailuresTolerated)
		for _, p := range layout.SharedDevice {
			slog.Warn("shard path is on the same filesystem as another shard path; they fail together", "shard_path", p)
		}
	} else {
		slog.Warn("erasure coding on one volume protects against corrupt shards, not disk loss; set ERASURE_SHARD_PATHS to spread shards over several disks",
			"data_shards", layout.DataShards, "parity_shards", layout.ParityShards, "volume", layout.Volumes[0])
	}

	// Set database for replication
	blobStorage.SetDatabase(db)

	// From here on every file goes to the storage zone of its repository
	zoneManager := &zones.Manager{DB: db, NodeID: uuid.New(), Default: blobStorage, DiskDir: cfg.StoragePath, Seal: seal, Folders: ZoneFolders(cfg),
		FolderStore: func(dir string) (*storage.BlobStorage, error) { return storage.InFolder(storageConfig, dir) }}
	if objects != nil {
		zoneManager.Disk = sync.OnceValues(func() (*storage.BlobStorage, error) { return storage.OnDisk(storageConfig) })
	}
	switch {
	case !cfg.EncryptionEnabled:
		zoneManager.NoObjectStores = "Encryption is off on this server (ENCRYPTION_ENABLED=false), so files cannot be protected in an object store. Turn it on first."
	case seal.KMS == nil:
		zoneManager.NoObjectStores = "This server runs with the test key service (ENCRYPTION_MODE=mock), whose key is public. Set up a key service first."
	}
	blobStorage.SetRouter(zoneManager)

	// Initialize TMK (Tenant Master Key) Service for encryption
	slog.Info("initializing tmk service", "component", "encryption", "mode", cfg.EncryptionMode)

	if !strings.EqualFold(cfg.EncryptionMode, "mock") {
		replicate.SetSecretKeys(kmsClient, cfg.AWSKMSKeyID)
		if err := replicate.SealStoredSecrets(ctx, db); err != nil {
			slog.Error("could not encrypt stored storage node secrets", "component", "replication", "error", err)
		}
	}

	tmkService := encrypt.NewTMKService(db, kmsClient)
	slog.Debug("tmk service initialized", "component", "encryption")

	// Initialize EncryptionService for artifact encryption/decryption
	encryptionService := encrypt.NewEncryptionService(kmsClient)
	slog.Debug("encryption service initialized", "component", "encryption")

	encryptedBackupService := service.NewEncryptedBackupService(db, cfg.BackupRetentionDays)
	slog.Debug("encrypted backup service initialized", "component", "backup")

	// Decompression-bomb check on every artifact before the scanners unpack it
	service.ArchiveCheck = func(path string) error {
		return validation.ValidateArchiveContent(path, validation.DefaultDecompressionLimits())
	}

	var backupScheduler *backup.Scheduler
	// Real backups: pg_dump and the blob store, encrypted under the KMS
	if engine, err := newBackupEngine(cfg, kmsClient, blobStorage.ObjectStore() != nil); err != nil {
		slog.Error("backups disabled", "component", "backup", "error", err)
		encryptedBackupService.SetOff(service.BackupsOffInvalid)
	} else if engine != nil {
		backupScheduler = backup.NewScheduler(engine, db, time.Duration(cfg.BackupIntervalHours)*time.Hour)
		encryptedBackupService.SetScheduler(backupScheduler)
		slog.Info("backups scheduled; one replica runs each", "component", "backup", "interval_hours", cfg.BackupIntervalHours, "dir", cfg.BackupDir, "retention_days", cfg.BackupRetentionDays)
	} else if strings.EqualFold(cfg.EncryptionMode, "mock") {
		encryptedBackupService.SetOff(service.BackupsOffTestKey)
	}

	return &platformStage{
		replicator:             replicator,
		nodeMonitor:            nodeMonitor,
		healthChecker:          healthChecker,
		artifactRepo:           artifactRepo,
		complianceRepo:         complianceRepo,
		vulnerabilityRepo:      vulnerabilityRepo,
		scanRepo:               scanRepo,
		artifactService:        artifactService,
		repositoryService:      repositoryService,
		complianceService:      complianceService,
		blobStorage:            blobStorage,
		zones:                  zoneManager,
		connectedStore:         connected,
		tmkService:             tmkService,
		encryptionService:      encryptionService,
		encryptedBackupService: encryptedBackupService,
		backupScheduler:        backupScheduler,
	}
}
