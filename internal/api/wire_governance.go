package api

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/alerts"
	"github.com/securestor/securestor/internal/attestation"
	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/auditforward"
	"github.com/securestor/securestor/internal/builds"
	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/findings"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/monitoring"
	"github.com/securestor/securestor/internal/notify"
	"github.com/securestor/securestor/internal/posture"
	"github.com/securestor/securestor/internal/products"
	"github.com/securestor/securestor/internal/productvex"
	"github.com/securestor/securestor/internal/promotion"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanworkflow"
	"github.com/securestor/securestor/internal/scheduler"
	"github.com/securestor/securestor/internal/service"
)

// governance is compliance policy, retention, the tamper-evident audit
// chain, the download gate, CI/CD provenance, products, VEX and the
// watch for exploited vulnerabilities.
type governanceStage struct {
	compliancePolicyService   *service.CompliancePolicyService
	complianceHandler         *handlers.ComplianceHandler
	complianceOverviewHandler *handlers.ComplianceOverviewHandler
	posture                   *posture.Service
	auditSigner               *auditchain.Signer
	policyService             *PolicyService
	scanningHandler           *handlers.ScanningHandler
	retentionHandler          *handlers.RetentionHandler
	auditChain                *auditchain.Service
	downloadGate              *downloadgate.Gate
	workflowEnforcer          *scanworkflow.Enforcer
	findingsStore             *findings.Store
	attestationStore          *attestation.Store
	pipelineHandler           *handlers.PipelineHandler
	promotionEngine           *promotion.Engine
	productHandler            *handlers.ProductHandler
	vexHandler                *handlers.VEXHandler
	monitor                   *monitoring.Monitor
	complianceScheduler       *scheduler.ComplianceScheduler
	contentRemover            *service.ContentRemover
}

// wireGovernance builds compliance and retention, the audit chain and its forwarding,
// the download gate, provenance, products, VEX and monitoring.
func wireGovernance(cfg *config.Config, db *sql.DB, p *platformStage, sc *scanningStage, id *identityStage) *governanceStage {
	artifactRepo := p.artifactRepo
	artifactService := p.artifactService
	repositoryService := p.repositoryService
	scanService := sc.scanService
	alertNotifier := sc.alertNotifier
	embeddedService := sc.embeddedService
	emailOutbox := id.emailOutbox
	auditLogService := id.auditLogService

	// Initialize compliance policy service
	compliancePolicyService := service.NewCompliancePolicyService(db)

	// Initialize compliance handler
	complianceHandler := handlers.NewComplianceHandler(compliancePolicyService, db)

	// Initialize OPA policy service
	policyService := NewPolicyService()

	// Create a policy evaluator adapter for the scanning handler
	policyEvaluator := &policyServiceAdapter{policyService: policyService}

	// Initialize scanning handler
	scanningHandler := handlers.NewScanningHandler(
		scanService,
		artifactService,
		repositoryService,
		policyEvaluator,
		db,
	)

	// Initialize notification service first (without retention service)
	notificationConfig := service.DefaultNotificationConfig()
	notificationService := service.NewNotificationService(db, notificationConfig)

	// Initialize retention service with notification service
	retentionService := service.NewRetentionService(db, notificationService)

	// Initialize retention handler for retention policy management
	retentionHandler := handlers.NewRetentionHandler(retentionService, notificationService, repository.NewRetentionRepository(db))
	slog.Debug("retention handler initialized")

	// Tamper-evident audit log: signed checkpoints of each tenant's hash chain
	auditSigner, auditKeyCreated, err := auditchain.SignerFromEnv(config.GetEnvWithFallback, cfg.StoragePath)
	if err != nil {
		slog.Error("audit chain signing key unavailable", "component", "audit", "error", err)
		os.Exit(1)
	}
	if auditKeyCreated {
		slog.Warn("created audit checkpoint signing key; back it up and record its public key (GET /api/v1/audit/integrity/public-key)", "component", "audit", "key_id", auditSigner.KeyID())
	}
	auditTrusted, err := auditchain.ParsePublicKeys(config.GetEnvWithFallback("AUDIT_CHAIN_TRUSTED_KEYS", ""))
	if err != nil {
		slog.Error("invalid AUDIT_CHAIN_TRUSTED_KEYS", "component", "audit", "error", err)
		os.Exit(1)
	}
	auditChain := auditchain.NewService(db, auditSigner, auditTrusted...)
	// A copy of every checkpoint outside the database makes deleting the newest
	// entries detectable (AUDIT_CHAIN_ANCHOR_FILE; put it on separate storage)
	anchorPath := config.GetEnvWithFallback("AUDIT_CHAIN_ANCHOR_FILE", filepath.Join(cfg.StoragePath, "audit", "checkpoints.jsonl"))
	if strings.ToLower(anchorPath) != "off" {
		anchor, err := auditchain.NewFileAnchor(anchorPath)
		if err != nil {
			slog.Error("audit checkpoint anchor unavailable", "component", "audit", "error", err)
			os.Exit(1)
		}
		auditChain.SetAnchor(anchor)
	}
	// Copy every audit event and checkpoint to a SIEM (AUDIT_FORWARD_SYSLOG)
	auditForwarder, err := auditforward.FromEnv(config.GetEnvWithFallback)
	if err != nil {
		slog.Error("audit forwarding setup failed", "component", "audit", "error", err)
		os.Exit(1)
	}
	if auditForwarder != nil {
		auditLogService.SetForwarder(func(e *service.AuditLogEntry) { auditForwarder.Forward(e) })
		auditChain.OnCheckpoint(func(cp auditchain.Checkpoint) {
			auditForwarder.Forward(map[string]interface{}{"event_type": "audit.checkpoint", "checkpoint": cp})
		})
		slog.Info("audit events are forwarded to syslog", "component", "audit", "target", config.GetEnvWithFallback("AUDIT_FORWARD_SYSLOG", ""))
	}

	// Vulnerability policy applied to every download path (DOWNLOAD_GATE_* settings)
	downloadPolicy := downloadgate.PolicyFromEnv(config.GetEnvWithFallback)
	downloadGate := downloadgate.New(db, downloadPolicy)
	// Findings accepted by a risk waiver do not count against the policy
	findingsStore := findings.NewStore(db)
	downloadGate.SetWaivers(findingsStore.WaivedFor)

	// CI/CD: one policy decision per artifact, and build provenance attestations
	// whose signatures are checked against each repository's trust policy
	attestationStore := attestation.NewStore(db)
	cosignVerifier := attestation.NewCosignVerifier()
	if info := cosignVerifier.Info(context.Background()); info.Supported {
		slog.Info("provenance verification available", "component", "provenance", "cosign_version", info.Version, "post_quantum", info.PostQuantum)
	} else {
		slog.Warn("provenance signatures cannot be verified", "component", "provenance", "problem", info.Problem)
	}
	attestationStore.SetVerification(cosignVerifier,
		func(ctx context.Context, tenantID, repositoryID uuid.UUID) (attestation.Trust, error) {
			p, err := embeddedService.GetPolicy(ctx, tenantID, repositoryID)
			if err != nil {
				return attestation.Trust{}, err
			}
			return p.ProvenanceTrust(), nil
		})
	workflowEnforcer := workflowGates(sc.workflowResolver, downloadGate)
	pipelineHandler := handlers.NewPipelineHandler(handlers.PipelineDeps{
		RepositoryID: repository.NewPipelineRepository(db).RepositoryIDByName,
		GetArtifact:  artifactRepo.GetByIDAndTenant,
		FindArtifact: artifactRepo.GetByNameVersionRepo,
		ScanRunning: func(id uuid.UUID) bool {
			active, err := scanService.GetActiveScan(id)
			return err == nil && active != nil
		},
		Gate:         downloadGate,
		Trust:        embeddedService,
		Attestations: attestationStore,
		Verifier:     cosignVerifier,
		Workflows:    workflowEnforcer,
		Builds:       handlers.BuildEvidence(builds.NewStore(db)),
	})
	promotionEngine := newPromotionEngine(db, pipelineHandler, sc)
	productStore := products.NewStore(db)
	productHandler := handlers.NewProductHandler(productStore, pipelineHandler.Evaluate)
	vexHandler := handlers.NewVEXHandler(productvex.NewLoader(db), productStore, artifactRepo.GetByIDAndTenant)
	reportDownloadBlocks(downloadGate, sc.notifications, alertNotifier)
	slog.Info("download gate configured", "component", "download_gate",
		"mode", downloadPolicy.Mode, "max_critical", downloadPolicy.MaxCritical,
		"max_high", downloadPolicy.MaxHigh, "block_unscanned", downloadPolicy.BlockUnscanned)

	// Post-release monitoring: KEV catalog sync and matching, and re-scans of
	// artifacts whose last scan is old (MONITORING_*, KEV_*, SCAN_REFRESH_* settings)
	monitor := monitoring.New(db, monitoring.ConfigFromEnv(config.GetEnvWithFallback))
	monitor.SetRescanner(scanService.RefreshScan)
	monitor.SetAlerter(func(ctx context.Context, e monitoring.Exposure) {
		ev := alerts.Event{
			Type: alerts.EventExploitedVulnerability, TenantID: e.TenantID.String(),
			ArtifactID: e.ArtifactID.String(), ArtifactName: e.ArtifactName, Version: e.ArtifactVersion,
			ArtifactType: e.ArtifactType, CVE: e.CVEID, Reason: e.VulnerabilityName,
		}
		alertNotifier.SendAsync(ev)
		sc.notifications.Publish(notify.Event{
			TenantID: e.TenantID, Category: notify.CategoryExploited, Severity: notify.SeverityCritical,
			Title: fmt.Sprintf("Actively exploited %s in %s %s", e.CVEID, e.ArtifactName, e.ArtifactVersion),
			Message: e.VulnerabilityName + ". It is in the CISA Known Exploited Vulnerabilities catalog. " +
				"If the product is affected, the Cyber Resilience Act (Art. 14) requires an early warning within 24 hours: " +
				"open a CRA report or dismiss it with a justification.",
			Link: "tab:cra-reporting", ResourceType: "artifact", ResourceID: e.ArtifactID.String(),
			DedupeKey: "kev:" + e.ArtifactID.String() + ":" + e.CVEID,
		})
		// The tenant's own administrators are told too: the reporting duty is theirs.
		contacts, err := monitor.Store().TenantSecurityContacts(ctx, e.TenantID)
		if err != nil {
			slog.ErrorContext(ctx, "tenant security contacts lookup failed", "component", "monitoring", "tenant_id", e.TenantID, "error", err)
			return
		}
		for _, addr := range contacts {
			if err := emailOutbox.Enqueue(ctx, service.Message{
				TenantID: e.TenantID, To: addr, Subject: alerts.EmailSubject(ev), Text: alerts.PlainText(ev),
				Kind: alerts.EventExploitedVulnerability,
			}); err != nil {
				slog.ErrorContext(ctx, "alert email enqueue failed", "component", "monitoring", "tenant_id", e.TenantID, "error", err)
			}
		}
	})

	// Initialize compliance scheduler
	schedulerConfig := complianceSchedulerConfig()
	complianceScheduler := scheduler.NewComplianceScheduler(retentionService, notificationService, schedulerConfig)

	contentRemover := newContentRemover(db, p.blobStorage, cfg.StoragePath)
	wireCompliance(db, p, id, auditLogService, auditSigner, auditChain, complianceHandler, complianceScheduler, contentRemover)

	// The Compliance Dashboard: controls computed from the data above, cached
	// per replica and snapshotted daily for the history.
	postureService := posture.NewService(posture.NewStore(db))
	postureService.CheckpointStale = 3 * auditCheckpointInterval()

	return &governanceStage{
		compliancePolicyService:   compliancePolicyService,
		complianceHandler:         complianceHandler,
		complianceOverviewHandler: handlers.NewComplianceOverviewHandler(postureService),
		posture:                   postureService,
		auditSigner:               auditSigner,
		policyService:             policyService,
		scanningHandler:           scanningHandler,
		retentionHandler:          retentionHandler,
		auditChain:                auditChain,
		downloadGate:              downloadGate,
		workflowEnforcer:          workflowEnforcer,
		findingsStore:             findingsStore,
		attestationStore:          attestationStore,
		pipelineHandler:           pipelineHandler,
		promotionEngine:           promotionEngine,
		productHandler:            productHandler,
		vexHandler:                vexHandler,
		monitor:                   monitor,
		complianceScheduler:       complianceScheduler,
		contentRemover:            contentRemover,
	}
}

// reportDownloadBlocks tells the people who can act, in the app, and the
// configured alert destinations when the download gate refuses an artifact.
func reportDownloadBlocks(gate *downloadgate.Gate, notifications *notify.Service, alertNotifier *alerts.Notifier) {
	gate.OnBlock(func(ev downloadgate.BlockEvent) {
		// Keyed on artifact and reason: a CI job retrying the same download
		// does not fill everyone's inbox.
		link := "" // proxied artifacts are identified by a cache key, not a page
		if _, err := uuid.Parse(ev.ArtifactID); err == nil {
			link = "artifact:" + ev.ArtifactID
		}
		notifications.Publish(notify.Event{
			TenantID: ev.TenantID, Category: notify.CategoryDownloads, Severity: notify.SeverityMedium,
			Title:   "Download of " + ev.ArtifactName + " " + ev.Version + " was blocked",
			Message: ev.Reason, Link: link,
			ResourceType: "artifact", ResourceID: ev.ArtifactID,
			DedupeKey: "download:" + ev.ArtifactID + ":" + ev.Reason,
		})
		if alertNotifier.Enabled() {
			alertNotifier.SendAsync(alerts.Event{
				Type:         alerts.EventDownloadBlocked,
				TenantID:     ev.TenantID.String(),
				ArtifactID:   ev.ArtifactID,
				ArtifactName: ev.ArtifactName,
				Version:      ev.Version,
				ArtifactType: ev.ArtifactType,
				Reason:       ev.Reason,
			})
		}
	})
}

// workflowGates builds the download and promotion gates of tenants' scan
// workflows, which apply on top of the server-wide download gate. It returns
// nil when scan workflows are unavailable.
func workflowGates(resolver *scanworkflow.Resolver, gate *downloadgate.Gate) *scanworkflow.Enforcer {
	if resolver == nil {
		return nil
	}
	e := scanworkflow.NewEnforcer(resolver, func(ctx context.Context, a *models.Artifact) (downloadgate.ScanState, error) {
		state, _, err := gate.Assess(ctx, a)
		return state, err
	})
	e.OnBlock(gate.ReportBlocked)
	return e
}
