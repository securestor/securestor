package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/securestor/securestor/internal/products"
	"github.com/securestor/securestor/internal/zones"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/alerts"
	"github.com/securestor/securestor/internal/attestation"
	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/backup"
	"github.com/securestor/securestor/internal/builds"
	"github.com/securestor/securestor/internal/cache"
	"github.com/securestor/securestor/internal/ciauth"
	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/extension"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/health"
	"github.com/securestor/securestor/internal/leader"
	"github.com/securestor/securestor/internal/license"
	securelogger "github.com/securestor/securestor/internal/logger"
	"github.com/securestor/securestor/internal/metrics"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/monitoring"
	"github.com/securestor/securestor/internal/notify"
	"github.com/securestor/securestor/internal/openapi"
	"github.com/securestor/securestor/internal/posture"
	"github.com/securestor/securestor/internal/promotion"
	"github.com/securestor/securestor/internal/ratelimit"
	"github.com/securestor/securestor/internal/registry"
	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/repoaccess"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/scanworker"
	"github.com/securestor/securestor/internal/scanworkflow"
	"github.com/securestor/securestor/internal/scheduler"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/storage"
	"github.com/securestor/securestor/internal/tenant"
	"github.com/securestor/securestor/internal/vulndb"
)

type Server struct {
	registryService            *registry.Service
	config                     *config.Config
	db                         *sql.DB
	ginRouter                  *gin.Engine
	rateStore                  ratelimit.Store
	artifactService            *service.ArtifactService
	repositoryService          *service.RepositoryService
	complianceService          *service.ComplianceService
	compliancePolicyService    *service.CompliancePolicyService
	scanService                *service.ScanService
	cacheService               *cache.CacheService
	blobStorage                *storage.BlobStorage
	artifactRepo               *repository.ArtifactRepository
	policyService              *PolicyService
	propertyHandler            *handlers.PropertyHandler
	authBasicHandler           *handlers.AuthBasicHandler
	artifactHandler            *handlers.ArtifactHandler
	metricsHandler             *handlers.MetricsHandler
	repositoryHandler          *handlers.RepositoryHandler
	repositoryAccessHandler    *handlers.RepositoryAccessHandler
	repoPermissions            *repoaccess.Store
	uploadDownloadHandler      *handlers.UploadDownloadHandler
	tenantPolicyHandler        *handlers.TenantPolicyHandler
	tenantLifecycleHandler     *handlers.TenantLifecycleHandler
	tenantService              *service.TenantManagementService
	elector                    *leader.Elector
	singletonCancel            context.CancelFunc
	singletonWait              []func()
	auditChain                 *auditchain.Service
	alertNotifier              *alerts.Notifier
	auditIntegrityHandler      *handlers.AuditIntegrityHandler
	monitor                    *monitoring.Monitor
	monitorCancel              context.CancelFunc
	vulnDB                     *vulndb.DB
	vulnDBCancel               context.CancelFunc
	stopClamd                  func()
	workflowRunner             *scanworkflow.Runner
	workflowRunnerCancel       context.CancelFunc
	embeddedHandler            *handlers.EmbeddedHandler
	userManagementHandler      *handlers.UserManagementHandler
	apiKeyHandler              *handlers.APIKeyManagementHandler
	roleManagementHandler      *handlers.RoleManagementHandler
	tenantManagementHandler    *handlers.TenantManagementHandler
	complianceHandler          *handlers.ComplianceHandler
	complianceOverviewHandler  *handlers.ComplianceOverviewHandler
	posture                    *posture.Service
	notifications              *notify.Service
	notifyStore                *notify.Store
	retentionHandler           *handlers.RetentionHandler
	scanningHandler            *handlers.ScanningHandler
	securityFindingsHandler    *handlers.SecurityFindingsHandler
	pipelineHandler            *handlers.PipelineHandler
	promotionEngine            *promotion.Engine
	productHandler             *handlers.ProductHandler
	vexHandler                 *handlers.VEXHandler
	auditLogHandler            *handlers.AuditLogHandler
	cacheHandler               *handlers.CacheHandler
	remoteProxyHandler         *handlers.RemoteProxyHandler
	encryptionAdminHandler     *handlers.EncryptionAdminHandler
	securityToolsHandler       *handlers.SecurityToolsHandler
	workflowsHandler           *handlers.WorkflowsHandler
	platformHandler            *handlers.PlatformHandler
	nodeID                     uuid.UUID // this process, in cluster_nodes
	zones                      *zones.Manager
	ssoHandler                 *handlers.SSOHandler
	modules                    []extension.Module
	licenseHandler             *handlers.LicenseHandler
	licenseManager             *license.Manager
	smtpConfigurationHandler   *handlers.SMTPConfigurationHandler
	emailDeliveryHandler       *handlers.EmailDeliveryHandler
	emailOutbox                *service.EmailOutbox
	emailService               *service.EmailService
	emailOutboxCancel          context.CancelFunc
	passwordReset              *service.PasswordResetService
	helmHandler                *HelmHandler
	replicationSettingsHandler *ReplicationSettingsHandler
	jwtAuth                    *middleware.JWTAuth
	ginJWTAuth                 *middleware.GinJWTAuth
	ciTrustHandler             *handlers.CITrustHandler
	ginTenantMiddleware        *middleware.GinTenantMiddleware
	complianceScheduler        *scheduler.ComplianceScheduler
	contentRemover             *service.ContentRemover
	recalls                    *replicate.Recalls
	auditLogService            *service.AuditLogService
	userSessionService         *service.UserSessionService
	wsHub                      *Hub
	originPolicy               *middleware.OriginPolicy
	scannerManager             *scanner.ScannerManager
	scanWorkers                *scanworker.Server // nil: scanners run in this process
	tenantMiddleware           *tenant.Middleware
	tenantResolver             *tenant.TenantResolver
	tmkService                 *encrypt.TMKService
	encryptionService          *encrypt.EncryptionService
	encryptedBackupService     *service.EncryptedBackupService
	healthChecker              *health.HealthChecker
	nodeMonitor                *replicate.ReplicationService
	backupScheduler            *backup.Scheduler
	backgroundCancel           context.CancelFunc
	chunkSessions              *chunkSessions
}

// policyServiceAdapter adapts PolicyService to the handlers.PolicyEvaluator interface
type policyServiceAdapter struct {
	policyService *PolicyService
}

// EvaluateArtifactPolicyFromMap implements handlers.PolicyEvaluator
func (a *policyServiceAdapter) EvaluateArtifactPolicyFromMap(ctx context.Context, artifact *models.Artifact, repo *models.Repository, userID string) (*handlers.PolicyDecisionResult, error) {
	// Use the existing CreateArtifactPolicyInput from policy_service.go
	input := CreateArtifactPolicyInput(artifact, repo, userID)

	// Call the actual policy service
	decision, err := a.policyService.EvaluateArtifactPolicy(ctx, input)
	if err != nil {
		return nil, err
	}

	// Convert to the result type expected by handlers
	return &handlers.PolicyDecisionResult{
		Allow:     decision.Allow,
		Action:    decision.Action,
		RiskScore: decision.RiskScore,
		RiskLevel: decision.RiskLevel,
		Reason:    decision.Reason,
		Timestamp: decision.Timestamp,
	}, nil
}

// NewServer assembles the server. Construction runs in stages, one per
// domain (wire_*.go): each takes what earlier stages built and returns what
// later ones need. Nothing here starts background work; Start does that and
// Stop ends it. The factories make the features that plug in as modules.
func NewServer(cfg *config.Config, db *sql.DB, factories ...extension.Factory) *Server {
	p := wirePlatform(cfg, db)
	sc := wireScanning(cfg, db, p)
	id := wireIdentity(cfg, db, p, sc)
	g := wireGovernance(cfg, db, p, sc, id)
	d := wireDelivery(cfg, db, p, sc, id, g)

	server := &Server{
		config:                     cfg,
		db:                         db,
		ginRouter:                  gin.New(),
		rateStore:                  id.rateStore,
		artifactService:            p.artifactService,
		repositoryService:          p.repositoryService,
		complianceService:          p.complianceService,
		compliancePolicyService:    g.compliancePolicyService,
		scanService:                sc.scanService,
		cacheService:               sc.cacheService,
		blobStorage:                p.blobStorage,
		zones:                      p.zones,
		artifactRepo:               p.artifactRepo,
		policyService:              g.policyService,
		propertyHandler:            id.propertyHandler,
		authBasicHandler:           id.authBasicHandler,
		artifactHandler:            d.artifactHandler,
		metricsHandler:             d.metricsHandler,
		repositoryHandler:          d.repositoryHandler,
		repositoryAccessHandler:    d.repositoryAccessHandler,
		repoPermissions:            d.repoPermissions,
		uploadDownloadHandler:      d.uploadDownloadHandler,
		registryService:            d.registryService,
		tenantPolicyHandler:        id.tenantPolicyHandler,
		tenantLifecycleHandler:     id.tenantLifecycleHandler,
		tenantService:              id.tenantManagementService,
		embeddedHandler:            d.embeddedHandler,
		userManagementHandler:      id.userManagementHandler,
		apiKeyHandler:              id.apiKeyHandler,
		roleManagementHandler:      id.roleManagementHandler,
		tenantManagementHandler:    id.tenantManagementHandler,
		complianceHandler:          g.complianceHandler,
		complianceOverviewHandler:  g.complianceOverviewHandler,
		posture:                    g.posture,
		notifications:              sc.notifications,
		notifyStore:                sc.notifyStore,
		monitor:                    g.monitor,
		vulnDB:                     sc.vulnDB,
		workflowRunner:             sc.workflowRunner,
		retentionHandler:           g.retentionHandler,
		scanningHandler:            g.scanningHandler,
		securityFindingsHandler:    handlers.NewSecurityFindingsHandler(g.findingsStore),
		pipelineHandler:            g.pipelineHandler,
		promotionEngine:            g.promotionEngine,
		productHandler:             g.productHandler,
		vexHandler:                 g.vexHandler,
		auditLogHandler:            id.auditLogHandler,
		auditChain:                 g.auditChain,
		alertNotifier:              sc.alertNotifier,
		auditIntegrityHandler:      handlers.NewAuditIntegrityHandler(g.auditChain),
		cacheHandler:               d.cacheHandler,
		remoteProxyHandler:         d.remoteProxyHandler,
		encryptionAdminHandler:     d.encryptionAdminHandler,
		securityToolsHandler:       d.securityToolsHandler,
		workflowsHandler:           d.workflowsHandler,
		ssoHandler:                 id.ssoHandler,
		licenseHandler:             id.licenseHandler,
		licenseManager:             id.licenseManager,
		smtpConfigurationHandler:   id.smtpConfigurationHandler,
		emailDeliveryHandler:       id.emailDeliveryHandler,
		emailOutbox:                id.emailOutbox,
		emailService:               id.emailService,
		passwordReset:              id.passwordReset,
		helmHandler:                d.helmHandler,
		replicationSettingsHandler: d.replicationSettingsHandler,
		jwtAuth:                    id.jwtAuth,
		ginJWTAuth:                 id.ginJWTAuth,
		ciTrustHandler:             id.ciTrustHandler,
		ginTenantMiddleware:        middleware.NewGinTenantMiddleware(id.tenantMiddleware, db, strings.Split(cfg.CORSAllowedBaseDomains, ",")),
		complianceScheduler:        g.complianceScheduler,
		contentRemover:             g.contentRemover,
		recalls:                    newRecalls(db, p.blobStorage, g.auditSigner, id.auditLogService),
		auditLogService:            id.auditLogService,
		userSessionService:         id.userSessionService,
		wsHub:                      NewHub(id.sharedRedis),
		elector:                    leader.New(db),
		originPolicy:               newOriginPolicy(cfg),
		scannerManager:             sc.scannerManager,
		scanWorkers:                sc.scanWorkers,
		tenantMiddleware:           id.tenantMiddleware,
		tenantResolver:             id.tenantResolver,
		tmkService:                 p.tmkService,
		encryptionService:          p.encryptionService,
		encryptedBackupService:     p.encryptedBackupService,

		healthChecker:   p.healthChecker,
		nodeMonitor:     p.nodeMonitor,
		backupScheduler: p.backupScheduler,
		chunkSessions:   newChunkSessions(),
	}

	server.zones.RecallCopies = recallForZone(server.recalls)
	server.zones.RetireNode = server.recalls.Retire
	server.recalls.Zones = server.zones
	server.zones.OnMoved = recordZoneMove(server.auditLogService)
	server.zones.OnLeft = recordZoneException(server.auditLogService)
	server.zones.OnSameFile = reportSameFile(server.auditLogService, sc.notifications)
	p.artifactRepo.SetSameFileCheck(sameFileCheck(server.zones))
	server.wirePlatformAdmin()
	server.wireModules(p, sc, g, factories)
	server.tenantService.SetContentPurge(server.tenantContentPurge(p.blobStorage))
	server.setupRoutes()
	return server
}

// newOriginPolicy allows localhost only outside production; deployments add origins with CORS_ALLOWED_ORIGINS.
func newOriginPolicy(cfg *config.Config) *middleware.OriginPolicy {
	split := func(s string) []string {
		var out []string
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	return middleware.NewOriginPolicy(
		!strings.EqualFold(cfg.Environment, "production"),
		split(cfg.CORSAllowedOrigins),
		split(cfg.CORSAllowedBaseDomains),
	)
}

func (s *Server) setupRoutes() {
	// Configure Gin mode based on environment
	if s.config.Environment == "production" {
		gin.SetMode(gin.ReleaseMode)
	} else {
		gin.SetMode(gin.DebugMode)
	}
	// gin's own messages (route table in debug mode, warnings) as records too
	gin.DefaultWriter = securelogger.Std("gin").Writer()
	gin.DefaultErrorWriter = gin.DefaultWriter

	// Apply global middleware
	// Request and trace IDs first, so every later record carries them; one
	// structured access-log record per request (replaces gin's text logger);
	// panics are logged through slog with the request's IDs; no internal error
	// detail in 5xx JSON bodies (logged instead).
	s.ginRouter.Use(middleware.RequestID())
	s.ginRouter.Use(middleware.SafeContent())
	s.ginRouter.Use(middleware.AccessLog())
	s.ginRouter.Use(gin.CustomRecoveryWithWriter(io.Discard, middleware.LogPanic))
	s.ginRouter.Use(middleware.StorageOutage())
	s.ginRouter.Use(middleware.ScrubServerErrors())

	// Client IPs come from X-Forwarded-For only when the request arrives
	// through a trusted proxy; otherwise anyone could pick their own IP and
	// escape per-IP limits and lockout.
	if err := s.ginRouter.SetTrustedProxies(s.config.TrustedProxies); err != nil {
		slog.Error("invalid TRUSTED_PROXIES", "error", err)
		os.Exit(1)
	}
	// Per-IP limits, and the client IP in each request's context for lockout
	s.ginRouter.Use(middleware.ClientRateLimit(s.rateStore, s.rateLimits()))

	// RED metrics per route, and the scrape endpoint (METRICS_TOKEN, or
	// cluster peers only); registered before CORS and tenant resolution
	s.ginRouter.Use(middleware.PrometheusMiddleware())
	s.ginRouter.GET("/metrics", metrics.Handler(os.Getenv("METRICS_TOKEN")))

	// Setup CORS middleware - Allow subdomain-based multi-tenant origins
	corsConfig := cors.Config{
		AllowOriginFunc:  s.originPolicy.Allowed,
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"},
		AllowHeaders:     []string{"Content-Type", "Authorization", "Accept", "Origin", "X-Requested-With", "X-Tenant-ID", "X-Tenant-Slug", middleware.CSRFHeader},
		ExposeHeaders:    []string{"Content-Disposition", "X-Checksum", "X-Artifact-Type", "X-Total-Count", "X-License-Status", "X-License-Mode", "X-License-Days-Remaining"},
		AllowCredentials: true, // Enable credentials for auth
		MaxAge:           12 * time.Hour,
	}
	s.ginRouter.Use(cors.New(corsConfig))

	// Apply tenant middleware to all routes
	s.ginRouter.Use(s.ginTenantMiddleware.Handler())

	// Create auth group (public, no JWT required)
	authGroup := s.ginRouter.Group("/api/auth")
	s.authBasicHandler.SetTenantStatusLookup(s.tenantService.GetTenantStatus)
	s.authBasicHandler.RegisterRoutes(authGroup)
	// Invitees create their account here, without a session
	s.userManagementHandler.RegisterPublicInviteRoutes(authGroup)

	// Create auth group for protected routes (with JWT)
	authProtectedGroup := s.ginRouter.Group("/api/auth")
	authProtectedGroup.Use(s.ginJWTAuth.RequireAuth())
	authProtectedGroup.Use(middleware.UserRateLimit(s.rateStore, s.rateLimits().User))
	authProtectedGroup.Use(middleware.TenantDBScope())
	auditTrail := middleware.NewAuditTrail(s.auditLogService)
	authProtectedGroup.Use(auditTrail.Handler())
	s.authBasicHandler.RegisterProtectedRoutes(authProtectedGroup)
	s.authBasicHandler.RegisterMFARoutes(authGroup, authProtectedGroup)

	// Create API v1 group
	apiV1 := s.ginRouter.Group("/api/v1")

	// Apply JWT authentication to API routes
	apiV1.Use(s.ginJWTAuth.RequireAuth())
	apiV1.Use(middleware.UserRateLimit(s.rateStore, s.rateLimits().User))

	// Every state-changing request (allowed or refused) goes to the
	// tamper-evident audit log. Before AccessGuard so denials are recorded.
	apiV1.Use(auditTrail.Handler())

	// SECURITY: deny-by-default role check. Re-reads the account so disabled
	// or demoted users lose access within seconds, and allows changes only to
	// the roles listed in middleware/access_guard.go (admins for the rest).
	moduleRules := middleware.NewModuleRules(s.modules)
	accessGuard := middleware.NewAccessGuard(s.db)
	accessGuard.Modules = moduleRules
	apiV1.Use(accessGuard.Handler())

	if s.licenseManager != nil {
		licenseGate := middleware.NewFeatureGateMiddleware(
			s.licenseManager,
		)
		apiV1.Use(licenseGate.EnforceExpiredReadOnly())
	}

	// SECURITY: Apply tenant validation AFTER JWT auth
	apiV1.Use(s.ginTenantMiddleware.ValidateTenantAccess())

	// SECURITY: tenant isolation and role checks for tenant management/settings routes
	apiV1.Use(middleware.NewTenantGuard(s.db).Handler())

	// Suspended tenants are blocked; tenants pending deletion are read-only
	apiV1.Use(middleware.NewTenantStatusGuard(s.tenantService.GetTenantStatus).Handler())
	// The tenant's allowed networks (Tenant Settings); platform admins are exempt
	apiV1.Use(middleware.NewTenantNetworkGuard(nil).Handler())

	// Plan quotas (users, repositories) on creating routes
	apiV1.Use(middleware.NewQuotaGuard(s.db).Handler())

	// License entitlements: paid features need a plan that includes them, and
	// creating tenants, repositories or content respects the signed limits
	if s.licenseManager != nil {
		entitlements := middleware.NewEntitlementGuard(s.licenseManager, s.countLicensedResource)
		entitlements.Modules = moduleRules
		apiV1.Use(entitlements.Handler())
	}

	// Per-repository permissions: a restricted repository (or its artifacts)
	// is hidden from callers without a grant, and grants cap what they may do.
	// After TenantGuard, which scopes the database to the caller's tenant.
	if s.repoPermissions != nil {
		apiV1.Use(repoaccess.Middleware(s.repoPermissions))
	}

	// Tenant two-step verification policy (tenant admins: TenantGuard /tenant/)
	s.authBasicHandler.RegisterMFAPolicyRoutes(apiV1)

	// Register Property Management routes
	s.propertyHandler.RegisterRoutes(apiV1)

	// Register Upload/Download routes BEFORE Artifact Management to ensure /artifacts/:id/download takes precedence
	s.uploadDownloadHandler.RegisterRoutes(apiV1)
	s.embeddedHandler.RegisterRoutes(apiV1)

	// Register Artifact Management routes
	s.artifactHandler.RegisterRoutes(apiV1)

	// Register Repository Management routes
	s.repositoryHandler.RegisterRoutes(apiV1)
	if s.repositoryAccessHandler != nil {
		s.repositoryAccessHandler.RegisterRoutes(apiV1)
	}

	// Register User Management routes
	s.userManagementHandler.RegisterRoutes(apiV1)

	// Register SMTP Configuration routes (per-tenant SMTP settings)
	s.smtpConfigurationHandler.RegisterRoutes(apiV1)
	s.emailDeliveryHandler.RegisterRoutes(apiV1)

	// Register Setup/Onboarding routes
	setupHandler := handlers.NewSetupHandler(repository.NewSetupRepository(s.db))
	apiV1.GET("/auth/check-default-password", setupHandler.CheckDefaultPassword)
	apiV1.GET("/setup/status", setupHandler.GetSetupStatus)

	// Register API Key Management routes
	s.apiKeyHandler.RegisterRoutes(apiV1)
	// CI builds and CI sign-in (trusted publishing)
	s.ciTrustHandler.RegisterRoutes(apiV1)
	handlers.NewBuildsHandler(builds.NewStore(s.db), ciauth.NewStore(s.db), s.repoPermissions).RegisterRoutes(apiV1)
	// Lifecycles and promotion of builds between their stages
	handlers.NewPromotionHandler(s.promotionEngine, handlers.EvidenceSources{Builds: builds.NewStore(s.db), Attestations: attestation.NewStore(s.db)}).RegisterRoutes(apiV1)

	// Register Role Management routes
	s.roleManagementHandler.RegisterRoutes(apiV1)

	// Register Tenant Management routes
	s.tenantManagementHandler.RegisterRoutes(apiV1)

	// Versioned settings for the caller's own tenant (tenant comes from the token)
	s.tenantPolicyHandler.RegisterRoutes(apiV1)

	// Tenant lifecycle: suspend, reactivate, deletion with grace period, export (platform routes need super admin)
	s.tenantLifecycleHandler.RegisterRoutes(apiV1)

	// Register Compliance Management routes
	s.complianceHandler.RegisterRoutes(apiV1)
	s.complianceOverviewHandler.RegisterRoutes(apiV1)
	handlers.NewNotificationHandler(s.notifyStore).RegisterRoutes(apiV1)

	// Register Retention Management routes
	s.retentionHandler.RegisterRoutes(apiV1)

	// Register Scanning Management routes
	s.scanningHandler.RegisterRoutes(apiV1)

	// Findings across artifacts, grouped by vulnerability, and risk waivers
	s.securityFindingsHandler.RegisterRoutes(apiV1)

	// CI/CD policy check and provenance attestations
	s.pipelineHandler.RegisterRoutes(apiV1)

	// CRA products, releases and support periods
	s.productHandler.RegisterRoutes(apiV1)
	// OpenVEX statements
	s.vexHandler.RegisterRoutes(apiV1)

	// Installed scanners and the scan settings in use
	s.securityToolsHandler.RegisterRoutes(apiV1)

	// Tenant scan workflows
	s.workflowsHandler.RegisterRoutes(apiV1)

	// Register Audit Log routes
	s.auditLogHandler.RegisterRoutes(apiV1)
	s.auditIntegrityHandler.RegisterRoutes(apiV1)

	// Register Cache Management routes (under /proxy/cache)
	if s.cacheHandler != nil {
		proxyGroup := apiV1.Group("/proxy")
		s.cacheHandler.RegisterRoutes(proxyGroup)

		// Also register directly under /cache for frontend compatibility
		s.cacheHandler.RegisterRoutes(apiV1)
	}

	// Register Remote Proxy routes (npm, maven, pypi, docker, helm)
	if s.remoteProxyHandler != nil {
		proxyGroup := apiV1.Group("/proxy")
		s.remoteProxyHandler.RegisterRoutes(proxyGroup)
	} else {
		slog.Warn("remote proxy handler unavailable; proxy routes not registered", "component", "proxy")
	}

	// Register Encryption Admin routes (status, encrypted backups)
	if s.encryptionAdminHandler != nil {
		encryptionGroup := apiV1.Group("/encryption")
		s.encryptionAdminHandler.RegisterRoutes(encryptionGroup)
	}

	// Register Helm routes for Helm chart repository
	if s.helmHandler != nil {
		helmGroup := apiV1.Group("/helm")
		s.helmHandler.RegisterRoutes(helmGroup)

		// Native Helm repository for the Helm CLI and the push plugin, which
		// sign in with Basic auth (password or API key) rather than a session:
		//   helm repo add my https://<host>/helm/<repo> --username <user> --password <api-key>
		if s.registryService != nil {
			var writeGate func(context.Context, uuid.UUID) error
			if refuse := s.registryService.RefuseWrites; refuse != "" {
				writeGate = func(context.Context, uuid.UUID) error { return errors.New(refuse) }
			} else {
				writeGate = s.registryService.WriteGate
			}
			nativeHelm := s.ginRouter.Group("/helm")
			nativeHelm.Use(helmNativeAuth(s.registryService.Auth, s.tenantService.GetTenantStatus, writeGate))
			if s.repoPermissions != nil {
				nativeHelm.Use(repoaccess.Middleware(s.repoPermissions))
			}
			nativeHelm.Use(auditTrail.Handler())
			s.helmHandler.RegisterRoutes(nativeHelm)
		}
	}

	// Register Replication Settings routes
	if s.replicationSettingsHandler != nil {
		replicationGroup := apiV1.Group("/settings/replication")
		s.replicationSettingsHandler.RegisterRoutes(replicationGroup)
	}

	// Whether files are copied, and taking copies back: in every edition, unlike
	// the settings above, because every edition makes copies
	copies := handlers.NewCopiesHandler(s.db, s.recalls, s.auditLogService)
	copies.Targets = s.zones.CopyTargets
	copies.RegisterRoutes(apiV1)
	handlers.NewZonesHandler(s.zones, s.auditLogService).RegisterRoutes(apiV1)

	// Platform administration; the tenant guard admits platform administrators only
	s.platformHandler.RegisterRoutes(apiV1)

	// Native package-manager protocols (they do their own client authentication)
	if s.registryService != nil {
		s.registryService.RegisterDocker(s.ginRouter)
		s.registryService.RegisterNPM(s.ginRouter)
		s.registryService.RegisterPyPI(s.ginRouter)
		s.registryService.RegisterMaven(s.ginRouter)
		s.registryService.RegisterNuGet(s.ginRouter)
		s.registryService.RegisterGo(s.ginRouter)
		s.registryService.RegisterCargo(s.ginRouter)
		s.registryService.RegisterAPT(s.ginRouter)
		s.registryService.RegisterRPM(s.ginRouter)
		s.registryService.RegisterConan(s.ginRouter)
		s.registryService.RegisterHuggingFace(s.ginRouter)
		s.registryService.RegisterTerraform(s.ginRouter)
		slog.Info("native registries mounted", "component", "registry", "docker", "/v2/", "npm", "/npm/<repo>/", "pypi", "/pypi/<repo>/", "maven", "/maven/<repo>/", "nuget", "/nuget/<repo>/v3/index.json", "go", "/go/<repo>/", "cargo", "/cargo/<repo>/index/", "apt", "/apt/<repo>/", "rpm", "/rpm/<repo>/", "conan", "/conan/<repo>/", "hugging face", "/hf/<repo>/", "terraform", "/terraform/<repo>/")
	}

	// Register SSO routes (Enterprise SSO)
	if s.ssoHandler != nil {
		s.ssoHandler.RegisterRoutes(s.ginRouter, apiV1)
	}

	// Features that plug in as modules, among them the paid ones
	middleware.MountModules(s.ginRouter, apiV1, middleware.UserRateLimit(s.rateStore, s.rateLimits().User), s.modules)

	// Register License Management routes (Enterprise Licensing System)
	if s.licenseHandler != nil {
		s.licenseHandler.RegisterRoutes(apiV1)
	}

	// Register Metrics and Health routes

	// Public health endpoints (no JWT required - for K8s/Docker health checks)
	publicGroup := s.ginRouter.Group("/api/v1")
	publicGroup.GET("/health/live", s.metricsHandler.GetLiveness)
	publicGroup.GET("/health/ready", s.metricsHandler.GetReadiness)
	// OpenAPI 3.1 contract, built from the live route table on first request
	// (so every route registered anywhere appears) plus the hand-written overlay
	publicGroup.GET("/openapi.json", openapi.Handler(s.documentedRoutes, openapi.Info{
		Version: getEnvWithDefault("SECURESTOR_VERSION", securelogger.BuildVersion()),
	}))

	// Public tenant validation endpoints (no JWT required - for frontend tenant resolution)
	// Note: These must be registered separately from protected tenant management routes
	publicGroup.GET("/tenants/validate/:slug", s.tenantManagementHandler.ValidateTenant)
	publicGroup.GET("/tenants/resolve/:slug", s.tenantManagementHandler.GetTenantBySlug)
	// CI jobs trade their OIDC identity token for a short-lived SecureStor token
	s.ciTrustHandler.RegisterPublicRoutes(publicGroup)

	// Protected metrics endpoints (require JWT)
	apiV1.GET("/metrics/cache", s.metricsHandler.GetCacheMetrics)
	apiV1.GET("/metrics/performance", s.metricsHandler.GetPerformanceMetrics)
	apiV1.GET("/health/repositories", s.metricsHandler.GetRepositoryHealth)
	apiV1.GET("/alerts", s.metricsHandler.GetAlerts)
	apiV1.GET("/health", s.metricsHandler.GetHealth)

	// WebSocket route for real-time updates
	s.ginRouter.GET("/ws/updates", s.handleWebSocket)

	// Public vulnerability disclosure contact (CRA Annex I Part II); 404 until SECURITY_CONTACT is set
	securityTxt := handlers.NewSecurityTxtHandler(handlers.SecurityTxtConfig{
		Contact:       s.config.SecurityContact,
		PolicyURL:     s.config.SecurityPolicyURL,
		EncryptionURL: s.config.SecurityEncryptionURL,
		CanonicalURL:  s.config.SecurityCanonicalURL,
		Languages:     s.config.SecurityLanguages,
	})
	for _, m := range s.modules {
		if m.AdvisoryMetadata != nil {
			securityTxt.CSAF = m.AdvisoryMetadata
		}
	}
	if err := securityTxt.Validate(); err != nil {
		slog.Warn("security.txt is not published", "path", "/.well-known/security.txt", "error", err)
	}
	securityTxt.RegisterRoutes(s.ginRouter)

	slog.Debug("all routes registered")
}

// countLicensedResource counts installation-wide resources that a license can limit.
func (s *Server) countLicensedResource(ctx context.Context, resource string) (int64, error) {
	return repository.NewServerMaintenanceRepository(s.db).CountLicensedResource(ctx, resource)
}

func (s *Server) Start() error {
	// First: the other servers must know that this one stores by zone
	if err := s.zones.Start(context.Background()); err != nil {
		return fmt.Errorf("register with the storage zones: %w", err)
	}
	zonesCtx, stopZones := context.WithCancel(context.Background())
	defer stopZones()
	go s.zones.Run(zonesCtx)
	if s.scanWorkers != nil {
		if err := s.scanWorkers.Start(); err != nil {
			return err
		}
	}
	s.startSingletonJobs()
	s.startBackgroundLoops()
	if q := s.scanService.Queue(); q != nil {
		q.Start()
	}
	if s.emailOutbox != nil {
		ctx, cancel := context.WithCancel(context.Background())
		s.emailOutboxCancel = cancel
		go s.emailOutbox.Run(ctx, 10*time.Second)
	}
	if s.monitor != nil {
		ctx, cancel := context.WithCancel(context.Background())
		s.monitorCancel = cancel
		go s.monitor.Run(ctx)
	}
	s.stopClamd = scanner.StartClamd()
	if s.vulnDB.Enabled() {
		ctx, cancel := context.WithCancel(context.Background())
		s.vulnDBCancel = cancel
		go s.vulnDB.Run(ctx)
	}
	if s.workflowRunner != nil {
		ctx, cancel := context.WithCancel(context.Background())
		s.workflowRunnerCancel = cancel
		go s.workflowRunner.Run(ctx)
	}

	slog.Info("starting http server", "port", s.config.Port, "auth", "/api/auth/*", "api", "/api/v1/*", "health", "/api/v1/health/*")

	// No read/write timeouts: uploads and pulls of large artifacts can take
	// long. ReadHeaderTimeout and IdleTimeout stop slow or idle clients from
	// holding connections open.
	srv := &http.Server{
		Addr:              ":" + s.config.Port,
		Handler:           s.ginRouter,
		ReadHeaderTimeout: 20 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	// On SIGTERM/SIGINT (docker stop, Kubernetes) stop accepting connections,
	// let in-flight uploads and downloads finish, then stop background jobs.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(stop)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ListenAndServe() }()

	select {
	case err := <-serveErr:
		s.Stop()
		return err
	case sig := <-stop:
		grace := shutdownGrace()
		slog.Info("shutdown signal received; waiting for in-flight requests", "signal", sig.String(), "grace", grace.String())
		ctx, cancel := context.WithTimeout(context.Background(), grace)
		defer cancel()
		// Drain running scans while in-flight requests finish; scans still
		// running after SCAN_DRAIN_SECONDS go back to the queue for another replica.
		scansDrained := make(chan struct{})
		go func() {
			defer close(scansDrained)
			if q := s.scanService.Queue(); q != nil {
				q.Stop()
			}
		}()
		err := srv.Shutdown(ctx)
		<-scansDrained
		s.Stop()
		if err != nil {
			slog.Error("shutdown did not finish in time", "error", err)
			return err
		}
		slog.Info("shutdown complete")
		return nil
	}
}

// shutdownGrace is how long in-flight requests may run after a stop signal
// (SHUTDOWN_GRACE_SECONDS, default 50; keep it below the container stop timeout).
func shutdownGrace() time.Duration {
	if v, err := strconv.Atoi(os.Getenv("SHUTDOWN_GRACE_SECONDS")); err == nil && v > 0 {
		return time.Duration(v) * time.Second
	}
	return 50 * time.Second
}

// startSingletonJobs starts the jobs that must run on one replica at a time.
// Every replica campaigns for each job; the one holding the job's lock runs
// it (see internal/leader), and another takes over if it stops or fails.
func (s *Server) startSingletonJobs() {
	ctx, cancel := context.WithCancel(context.Background())
	s.singletonCancel = cancel
	for name, job := range s.singletonJobs() {
		s.singletonWait = append(s.singletonWait, s.elector.Go(ctx, name, job))
	}
}

// singletonJobs is the list of those jobs for this configuration.
func (s *Server) singletonJobs() map[string]func(context.Context) {
	jobs := map[string]func(context.Context){
		"tenant-purge":     s.tenantPurgeLoop,
		"audit-checkpoint": s.auditCheckpointLoop(),
		"storage-zones":    s.zones.RunMaintenance,
		"node-copies":      s.zones.Default.RetryNodeCopies,
	}
	if s.complianceScheduler != nil {
		jobs["compliance"] = s.complianceScheduler.Run
	}
	if s.contentRemover != nil {
		jobs["content-removal"] = s.contentRemover.Run
	}
	if s.posture != nil {
		jobs["compliance-posture-snapshot"] = func(ctx context.Context) { s.posture.Run(ctx, 6*time.Hour) }
	}
	if s.notifyStore != nil {
		jobs["support-end-messages"] = (&products.SupportMessages{DB: s.db, Deliver: s.notifications.Deliver}).Run
		jobs["notification-retention"] = func(ctx context.Context) { notify.RunRetention(ctx, s.notifyStore, 6*time.Hour) }
	}
	if s.recalls != nil {
		jobs["copy-recall"] = s.recalls.Run
	}
	if s.nodeMonitor != nil {
		jobs["replication-health"] = s.nodeMonitor.RunHealthChecks
	}
	if s.promotionEngine != nil {
		// Completes pending promotions and promotes automatically
		jobs["promotions"] = func(ctx context.Context) { s.promotionEngine.Run(ctx, 30*time.Second) }
		// Makes product releases and device updates of the builds in their stages
		jobs["stage-publications"] = func(ctx context.Context) { s.promotionEngine.RunPublications(ctx, 30*time.Second) }
		// Checks what is released again as new vulnerabilities become known
		jobs["released-build-checks"] = func(ctx context.Context) { s.promotionEngine.RunRechecks(ctx, time.Minute) }
	}
	if s.remoteProxyHandler != nil && s.remoteProxyHandler.SharedCacheEnabled() {
		jobs["proxy-shared-cache-gc"] = s.remoteProxyHandler.RunSharedCacheJanitor
	}
	return jobs
}

// tenantPurgeLoop periodically deletes tenants whose deletion grace period has ended.
func (s *Server) tenantPurgeLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		if sessions := middleware.CurrentSessions(); sessions != nil {
			if n, err := sessions.PurgeExpired(ctx); err != nil {
				slog.WarnContext(ctx, "purge of expired session revocations failed", "component", "sessions", "error", err)
			} else if n > 0 {
				slog.InfoContext(ctx, "expired session revocations removed", "component", "sessions", "count", n)
			}
		}
		if s.passwordReset != nil {
			if err := s.passwordReset.Purge(ctx); err != nil {
				slog.WarnContext(ctx, "purge of old password reset tokens failed", "component", "password_reset", "error", err)
			}
		}
		purged, errs := s.tenantService.PurgeDueTenants(ctx)
		if purged > 0 {
			slog.InfoContext(ctx, "tenants past their deletion grace period purged", "component", "tenant", "count", purged)
		}
		for _, err := range errs {
			slog.ErrorContext(ctx, "tenant purge failed", "component", "tenant", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// auditCheckpointLoop signs every tenant's audit chain head on a
// schedule (AUDIT_CHAIN_CHECKPOINT_INTERVAL, default 1h). Tampering with
// entries older than the last checkpoint is detectable even by someone who
// can rewrite the whole database.
// auditCheckpointInterval is AUDIT_CHAIN_CHECKPOINT_INTERVAL, default one hour.
func auditCheckpointInterval() time.Duration {
	interval := time.Hour
	if v := config.GetEnvWithFallback("AUDIT_CHAIN_CHECKPOINT_INTERVAL", ""); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= time.Minute {
			interval = d
		} else {
			slog.Warn("AUDIT_CHAIN_CHECKPOINT_INTERVAL ignored; need a duration of at least 1m", "component", "audit", "value", v, "using", interval.String())
		}
	}
	return interval
}

func (s *Server) auditCheckpointLoop() func(context.Context) {
	interval := auditCheckpointInterval()
	return func(ctx context.Context) {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			made, errs := s.auditChain.CheckpointAll(ctx)
			if made > 0 {
				slog.InfoContext(ctx, "audit chain checkpoints signed", "component", "audit", "count", made)
			}
			errs = append(errs, s.auditChain.CheckTails(ctx)...)
			for _, err := range errs {
				slog.ErrorContext(ctx, "audit log integrity check failed", "component", "audit", "error", err)
				if s.alertNotifier != nil && s.alertNotifier.Enabled() {
					s.alertNotifier.SendAsync(alerts.Event{Type: alerts.EventAuditIntegrity, Reason: err.Error()})
				}
				var te *auditchain.TenantError
				if errors.As(err, &te) {
					s.notifications.Publish(notify.Event{
						TenantID: te.TenantID, Category: notify.CategoryAudit, Severity: notify.SeverityCritical,
						Title:   "The audit log failed its integrity check",
						Message: err.Error() + ". Entries may have been changed or deleted: run the integrity verification and compare with your SIEM copy.",
						Link:    "tab:audit-logs", DedupeKey: "audit:" + err.Error(),
					})
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}
}

// startBackgroundLoops runs the loops that live as long as the server: the
// WebSocket hub, health and replication-node checks, and scheduled backups.
func (s *Server) startBackgroundLoops() {
	ctx, cancel := context.WithCancel(context.Background())
	s.backgroundCancel = cancel
	go s.wsHub.Run(ctx)
	go s.runHeartbeat(ctx)
	// Inboxes changed: browsers refetch their own count. The message carries
	// nothing about the event or who received it.
	s.notifications.SetBroadcaster(func(tenantID uuid.UUID) {
		s.wsHub.Broadcast(tenantID, "notification", "changed", nil)
	})
	go s.notifications.Run(ctx)
	for _, m := range s.modules {
		if m.Run != nil {
			go m.Run(ctx)
		}
	}
	if s.healthChecker != nil {
		go s.healthChecker.Run(ctx)
	}
	if s.backupScheduler != nil {
		go s.backupScheduler.Run(database.WithSystemScope(ctx))
	}
	if s.registryService != nil {
		go func() {
			if n, err := s.registryService.RecordEncryption(database.WithSystemScope(ctx)); err != nil && ctx.Err() == nil {
				slog.WarnContext(ctx, "could not record which pushed files are encrypted", "component", "registry", "error", err)
			} else if n > 0 {
				slog.InfoContext(ctx, "recorded which pushed files are encrypted", "component", "registry", "files", n)
			}
		}()
		go s.registryService.RunReferrerActivation(database.WithSystemScope(ctx))
	}
}

// Stop gracefully shuts down the server
func (s *Server) Stop() error {
	if s.scanService != nil {
		if q := s.scanService.Queue(); q != nil {
			q.Stop()
		}
	}
	s.scanWorkers.Stop()
	if s.backgroundCancel != nil {
		s.backgroundCancel()
	}
	if s.emailOutboxCancel != nil {
		s.emailOutboxCancel()
	}
	if s.workflowRunnerCancel != nil {
		s.workflowRunnerCancel()
	}
	if s.stopClamd != nil {
		s.stopClamd()
	}
	if s.vulnDBCancel != nil {
		s.vulnDBCancel()
	}
	if s.monitorCancel != nil {
		s.monitorCancel()
	}
	// Stop the singleton jobs and release their locks so another replica
	// takes over at once.
	if s.singletonCancel != nil {
		s.singletonCancel()
		for _, wait := range s.singletonWait {
			wait()
		}
	}
	return nil
}

// initializeArtifactScans triggers automatic security scans for a newly uploaded artifact
func (s *Server) initializeArtifactScans(artifactID string) {
	slog.Debug("initializing security scans", "component", "scan", "artifact_id", artifactID)

	// Parse artifact ID
	id, err := uuid.Parse(artifactID)
	if err != nil {
		slog.Error("invalid artifact id", "component", "scan", "artifact_id", artifactID, "error", err)
		return
	}

	// Get artifact details
	artifact, err := s.artifactService.GetByID(id)
	if err != nil {
		slog.Error("artifact lookup for scan failed", "component", "scan", "artifact_id", artifactID, "error", err)
		return
	}

	// Check if scan is already in progress
	if existingScan, err := s.scanService.GetActiveScan(id); err == nil && existingScan != nil {
		slog.Info("scan already in progress", "component", "scan", "artifact_id", artifactID, "scan_id", existingScan.ID)
		return
	}

	// Create scan record with automatic configuration
	scan := &models.SecurityScan{
		ArtifactID:        id,
		Status:            "initiated",
		ScanType:          "full",
		Priority:          "normal",
		VulnerabilityScan: true,
		MalwareScan:       true,
		LicenseScan:       true,
		DependencyScan:    true,
		InitiatedBy:       nil, // Automatic scan
		StartedAt:         time.Now(),
	}

	if err := s.scanService.CreateScan(scan); err != nil {
		slog.Error("scan record creation failed", "component", "scan", "artifact_id", artifactID, "error", err)
		return
	}

	slog.Info("scan initiated", "component", "scan", "artifact_id", artifactID, "scan_id", scan.ID)

	// Queue the scan for the worker pool
	if err := s.scanService.Submit(context.Background(), artifact, scan); err != nil {
		slog.Error("scan not scheduled", "component", "scan", "artifact_id", artifactID, "scan_id", scan.ID, "error", err)
	}
}

// handleValidateTenant validates if a tenant exists by slug (public endpoint)
func (s *Server) handleValidateTenant(c *gin.Context) {
	slug := c.Param("slug")

	if slug == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"exists": false,
			"error":  "Tenant slug is required",
		})
		return
	}

	// Resolve tenant by slug
	tenantInfo, err := s.tenantResolver.ResolveBySlug(c.Request.Context(), slug)
	if err != nil {
		slog.DebugContext(c.Request.Context(), "tenant validation lookup failed", "component", "tenant", "tenant_slug", slug, "error", err)
		c.JSON(http.StatusOK, gin.H{
			"exists": false,
			"slug":   slug,
		})
		return
	}

	// Tenant exists
	c.JSON(http.StatusOK, gin.H{
		"exists":      true,
		"slug":        tenantInfo.Slug,
		"tenant_id":   tenantInfo.ID,
		"tenant_name": tenantInfo.Name,
	})
}

// handleResolveTenant resolves full tenant data by slug (public endpoint)
func (s *Server) handleResolveTenant(c *gin.Context) {
	slug := c.Param("slug")

	if slug == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Tenant slug is required",
		})
		return
	}

	// Resolve tenant by slug
	tenantInfo, err := s.tenantResolver.ResolveBySlug(c.Request.Context(), slug)
	if err != nil {
		slog.DebugContext(c.Request.Context(), "tenant resolve lookup failed", "component", "tenant", "tenant_slug", slug, "error", err)
		c.JSON(http.StatusNotFound, gin.H{
			"error": "Tenant not found",
		})
		return
	}

	// Return full tenant data
	c.JSON(http.StatusOK, gin.H{
		"id":        tenantInfo.ID,
		"name":      tenantInfo.Name,
		"slug":      tenantInfo.Slug,
		"is_active": tenantInfo.IsActive,
		"plan":      tenantInfo.Plan,
	})
}

// getEnvWithDefault gets environment variable with a default value
func getEnvWithDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// registryMaxBlobMB is the largest single upload the native registries accept
// (REGISTRY_MAX_BLOB_MB, default 1024). Uploads are held in memory while being
// erasure-coded, so keep this below the container's memory limit.
func registryMaxBlobMB() int {
	if v, err := strconv.Atoi(os.Getenv("REGISTRY_MAX_BLOB_MB")); err == nil && v > 0 {
		return v
	}
	return 1024
}

// rateLimits turns the RATE_LIMIT_* settings into limits; all are off when
// RATE_LIMIT_ENABLED=false. Bursts allow short spikes (a page load, a CI job
// starting) without raising the sustained rate.
func (s *Server) rateLimits() middleware.RateLimits {
	if !s.config.RateLimitEnabled {
		return middleware.RateLimits{}
	}
	perMinute := func(n int) ratelimit.Limit {
		if n <= 0 {
			return ratelimit.Limit{}
		}
		burst := n / 4
		if burst < 10 {
			burst = n
		}
		return ratelimit.PerMinute(n, burst)
	}
	return middleware.RateLimits{
		Auth:     ratelimit.PerMinute(s.config.RateLimitAuthPerMinute, max(1, s.config.RateLimitAuthPerMinute/2)),
		IP:       perMinute(s.config.RateLimitIPPerMinute),
		Registry: perMinute(s.config.RateLimitRegistryPerMinute),
		Public:   perMinute(s.config.RateLimitPublicPerMinute),
		User:     perMinute(s.config.RateLimitUserPerMinute),
	}
}

// newBackupEngine builds the backup engine from configuration. It returns
// nil, nil when backups are turned off.
func newBackupEngine(cfg *config.Config, kms encrypt.KMSClient, objectStore bool) (*backup.Engine, error) {
	if !cfg.BackupEnabled {
		if strings.EqualFold(cfg.EncryptionMode, "mock") {
			slog.Info("backups off; the key of ENCRYPTION_MODE=mock is public, so backups would not be protected (set BACKUP_ENABLED=true to override)", "component", "backup")
		} else {
			slog.Info("backups off (BACKUP_ENABLED=false)", "component", "backup")
		}
		return nil, nil
	}
	return backup.New(BackupConfig(cfg, kms, objectStore))
}

// BackupConfig maps configuration to the backup engine's settings. The CLI
// uses it too, so scheduled and manual backups are the same. objectStore: the
// blobs are in an object store, not under STORAGE_PATH.
func BackupConfig(cfg *config.Config, kms encrypt.KMSClient, objectStore bool) backup.Config {
	dbURL := cfg.BackupDatabaseURL
	if dbURL == "" {
		dbURL = cfg.DatabaseURL
	}
	bc := backup.Config{
		DatabaseURL: dbURL,
		Dir:         cfg.BackupDir,
		KMS:         kms,
		KEKID:       cfg.BackupKEKID,
		Retention:   time.Duration(cfg.BackupRetentionDays) * 24 * time.Hour,
	}
	// Unfinished uploads and scans' working copies: of no use after a restore
	bc.Exclude = append(bc.Exclude, filepath.Join(cfg.StoragePath, "temp"), filepath.Join(cfg.StoragePath, "registry-uploads"))
	if cfg.LocalKMSKeyFile != "" {
		bc.Exclude = append(bc.Exclude, cfg.LocalKMSKeyFile)
	}
	var skip func(zone uuid.UUID) func(context.Context, time.Time, string) bool
	if cfg.BackupIncludeBlobs {
		db, err := database.Open(dbURL) // does not connect yet
		if err != nil {
			slog.Error("backups cannot look up copies, so they include them", "component", "backup", "error", err)
		} else {
			db.SetMaxOpenConns(1)
			db.SetConnMaxIdleTime(time.Minute)
		}
		folders := ZoneFolders(cfg)
		skip = func(zone uuid.UUID) func(context.Context, time.Time, string) bool {
			if err != nil {
				return nil
			}
			return zones.SkipCopies(db, zone)
		}
		bc.More = func(ctx context.Context) ([]backup.Root, error) {
			db, err := sql.Open("postgres", dbURL)
			if err != nil {
				return nil, err
			}
			defer db.Close()
			list, err := zones.BackupFolders(ctx, db, folders)
			var out []backup.Root
			for _, f := range list {
				out = append(out, backup.Root{Name: f.Name, Path: f.Path, Skip: skip(f.Zone)})
			}
			return out, err
		}
		bc.Locate = func(name string) (string, bool, error) { return zones.FolderOfBackup(folders, name) }
	}
	if cfg.BackupIncludeBlobs && objectStore {
		// Blobs are in the object store, not under STORAGE_PATH. Protect them
		// there: bucket versioning, cross-region replication and object lock.
		// Only a storage zone on the disks is backed up
		for i, dir := range zones.DiskRoots(append([]string{cfg.StoragePath}, cfg.ErasureShardPaths...)...) {
			bc.Roots = append(bc.Roots, backup.Root{Name: fmt.Sprintf("diskzone%d", i), Path: dir, Optional: true, Skip: skip(uuid.Nil)})
		}
		slog.Info("backups hold the database only; blobs live in the object store, so use bucket versioning and replication for them", "component", "backup")
	} else if cfg.BackupIncludeBlobs {
		bc.Roots = append(bc.Roots, backup.Root{Name: "storage", Path: cfg.StoragePath, Skip: skip(zones.DefaultID)})
		base, _ := filepath.Abs(cfg.StoragePath)
		for i, p := range cfg.ErasureShardPaths {
			// Shard directories under STORAGE_PATH are archived with it
			if abs, err := filepath.Abs(p); err == nil && (abs == base || strings.HasPrefix(abs, base+string(filepath.Separator))) {
				continue
			}
			bc.Roots = append(bc.Roots, backup.Root{Name: fmt.Sprintf("shards%d", i), Path: p, Skip: skip(zones.DefaultID)})
		}
	}
	return bc
}

// ZoneFolders are the folders that the administrator has approved for zones.
func ZoneFolders(cfg *config.Config) []zones.Folder {
	out := make([]zones.Folder, len(cfg.ZoneFolders))
	for i, f := range cfg.ZoneFolders {
		out[i] = zones.Folder(f)
	}
	return out
}

// NewKMSClient returns the key management client for ENCRYPTION_MODE.
func NewKMSClient(ctx context.Context, cfg *config.Config) (encrypt.KMSClient, error) {
	switch cfg.EncryptionMode {
	case "mock":
		slog.Warn("using mock kms client; development only, keys are not protected", "component", "kms")
		return encrypt.NewMockKMSClient(), nil
	case "local":
		c, err := encrypt.NewLocalKMSClientFromFile(cfg.LocalKMSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize local KMS: %w", err)
		}
		slog.Info("using local kms", "component", "kms", "key_file", cfg.LocalKMSKeyFile)
		return c, nil
	case "aws":
		c, err := encrypt.NewAWSKMSClient(ctx, cfg.AWSRegion)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize AWS KMS client: %w", err)
		}
		slog.Info("using aws kms client", "component", "kms", "region", cfg.AWSRegion)
		return c, nil
	default:
		return nil, fmt.Errorf("unsupported encryption mode: %s (supported: local, aws, mock)", cfg.EncryptionMode)
	}
}
