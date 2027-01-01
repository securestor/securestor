package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/artifactdata"
	"github.com/securestor/securestor/internal/extension"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/registry"
	"github.com/securestor/securestor/internal/service"
)

// wireModules builds the features that plug in as modules, checks that each
// states who may use it, and tells the license which paid features this build
// does not contain. A mistake stops the server.
func (s *Server) wireModules(p *platformStage, sc *scanningStage, g *governanceStage, factories []extension.Factory) {
	var secrets registry.Secrets
	if s.config.EncryptionEnabled && p.encryptionService != nil {
		secrets.Sealer = &registry.EnvelopeSealer{Encryption: p.encryptionService, TMK: p.tmkService, KMSKeyID: s.config.AWSKMSKeyID}
	}
	modules, err := extension.Build(extension.Core{
		DB:          s.db,
		StoragePath: s.config.StoragePath,
		Artifacts:   s.artifactService,
		Content: &artifactdata.Store{
			Blobs:      p.blobStorage,
			Encrypt:    s.config.EncryptionEnabled,
			Encryption: p.encryptionService,
			TMK:        p.tmkService,
			KMSKeyID:   s.config.AWSKMSKeyID,
		},
		Secrets:        secrets,
		ScanImported:   s.uploadDownloadHandler.ScanImported,
		Posture:        g.posture,
		AuditSigner:    g.auditSigner,
		SBOM:           sc.embeddedService.GetSBOMDocument,
		PolicyCheck:    policyCheck(g.pipelineHandler),
		Licensed:       s.licensed,
		TenantStatus:   s.tenantService.GetTenantStatus,
		CallerIsAdmin:  middleware.CallerIsAdmin,
		MayLeave:       s.zones.MayLeave,
		Audit:          s.auditModule,
		Remind:         sc.notifications.Remind,
		Mail:           s.emailService,
		RevokeSessions: revokeSessions,
		SignIn:         s.ssoHandler,
	}, factories)
	if err != nil {
		slog.Error("a feature module cannot be used", "error", err)
		os.Exit(1)
	}
	s.modules = modules

	missing := []string{}
	for _, area := range extension.Missing(modules) {
		if !slices.Contains(missing, area.Feature) { // a feature can have several areas
			missing = append(missing, area.Feature)
		}
	}
	if s.licenseManager != nil {
		s.licenseManager.SetNotInstalled(missing...)
	}
	names := []string{}
	for _, m := range modules {
		if m.ReportDeadlines != nil {
			g.posture.Reports = m.ReportDeadlines
		}
		if m.SignIn != nil {
			s.ssoHandler.AddProtocol(m.SignIn.ProviderType, m.SignIn.SSOProtocol)
		}
		if m.PromotionGate != nil {
			s.promotionEngine.Gates = append(s.promotionEngine.Gates, m.PromotionGate)
		}
		names = append(names, m.Name)
	}
	slog.Info("feature modules", "component", "modules", "installed", names, "not_in_this_build", missing)
}

// licensed implements extension.Core.Licensed.
func (s *Server) licensed(feature string) error {
	if s.licenseManager == nil {
		return nil
	}
	r := s.licenseManager.CheckFeature(feature)
	switch {
	case r != nil && r.Allowed:
		return nil
	case r != nil && r.Reason != "":
		return errors.New(r.Reason)
	}
	return errors.New("not included in this license")
}

// auditModule implements extension.Core.Audit.
func (s *Server) auditModule(ctx context.Context, e extension.AuditEvent) {
	if s.auditLogService == nil {
		return
	}
	entry := &service.AuditLogEntry{
		TenantID: e.TenantID.String(), EventType: e.EventType, Action: e.Action,
		ResourceType: e.ResourceType, ResourceID: e.ResourceID, Success: e.Error == "", ErrorMessage: e.Error,
		IPAddress: e.IPAddress, UserAgent: e.UserAgent, Metadata: e.Details,
	}
	if e.UserID != "" {
		entry.UserID = &e.UserID
	}
	if err := s.auditLogService.LogEvent(ctx, entry); err != nil {
		slog.WarnContext(ctx, "audit event not recorded", "action", e.Action, "error", err)
	}
}

// policyCheck implements extension.Core.PolicyCheck.
func policyCheck(pipeline *handlers.PipelineHandler) func(context.Context, uuid.UUID, uuid.UUID) (string, []byte, error) {
	return func(ctx context.Context, tenantID, artifactID uuid.UUID) (string, []byte, error) {
		result, err := pipeline.Evaluate(ctx, tenantID, artifactID)
		if err != nil {
			return "", nil, err
		}
		document, err := json.MarshalIndent(result, "", "  ")
		return result.Decision, document, err
	}
}

// documentedRoutes are the routes of the API description: all but those that
// only say a paid feature is not in this build.
func (s *Server) documentedRoutes() []gin.RouteInfo {
	missing := extension.Missing(s.modules)
	return slices.DeleteFunc(s.ginRouter.Routes(), func(r gin.RouteInfo) bool {
		return slices.ContainsFunc(missing, func(a extension.Area) bool {
			return !a.Protocol && slices.Contains(a.Endpoints(), extension.Endpoint{Method: r.Method, Path: strings.TrimPrefix(r.Path, "/api/v1")})
		})
	})
}

// revokeSessions implements extension.Core.RevokeSessions.
func revokeSessions(ctx context.Context, userID uuid.UUID) error {
	if sessions := middleware.CurrentSessions(); sessions != nil {
		return sessions.RevokeAll(ctx, userID)
	}
	return nil
}
