package api

import (
	"context"
	"log/slog"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/notify"
	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/zones"
)

// zoneLimits gives scans the rules of the storage zones.
func zoneLimits(m *zones.Manager) func(ctx context.Context, tenantID, repositoryID uuid.UUID) (scanner.Limits, error) {
	return func(ctx context.Context, tenantID, repositoryID uuid.UUID) (scanner.Limits, error) {
		l, err := m.ScanLimits(ctx, tenantID, repositoryID)
		return scanner.Limits(l), err
	}
}

// recordZoneException puts in the audit log that files may leave their zone.
func recordZoneException(audit *service.AuditLogService) func(ctx context.Context, l zones.Leaving) error {
	return func(ctx context.Context, l zones.Leaving) error {
		e := &service.AuditLogEntry{TenantID: l.TenantID.String(), EventType: "storage_zones", ResourceType: "tenant", ResourceID: l.TenantID.String(),
			Action: "storage_zone_exception", NewValue: l.To, Success: true,
			Metadata: map[string]interface{}{"repositories": l.Confined, "reason": l.Reason, "by": l.By}}
		if l.UserID != nil {
			id := l.UserID.String()
			e.UserID = &id
		}
		return audit.LogEvent(ctx, e)
	}
}

// reportSameFile tells the administrators that a file of a confined zone was
// uploaded to another zone.
func reportSameFile(audit *service.AuditLogService, notifications *notify.Service) func(ctx context.Context, s zones.SameFile) {
	return func(ctx context.Context, s zones.SameFile) {
		action, what := "storage_zone_same_file", "was also uploaded to a repository in another zone"
		if s.Blocked {
			action, what = "storage_zone_same_file_refused", "was refused in a repository of another zone"
		}
		file := s.Name + " " + s.Version
		e := &service.AuditLogEntry{TenantID: s.TenantID.String(), EventType: "storage_zones", ResourceType: "repository", ResourceID: s.RepositoryID.String(),
			Action: action, NewValue: file, Success: !s.Blocked,
			Metadata: map[string]interface{}{"checksum": s.Checksum, "confined_repository": s.ConfinedRepository, "confined_zone": s.ConfinedZone}}
		if s.UploadedBy != nil {
			id := s.UploadedBy.String()
			e.UserID = &id
		}
		if err := audit.LogEvent(database.WithTenantScope(ctx, s.TenantID), e); err != nil {
			slog.ErrorContext(ctx, "audit event record failed", "component", "audit", "action", action, "error", err)
		}
		notifications.Publish(notify.Event{TenantID: s.TenantID, Category: notify.CategoryStorage, Severity: notify.SeverityMedium,
			Title: "A file of a confined storage zone " + what,
			Message: "The file " + file + " has the same content as a file in the repository " + s.ConfinedRepository +
				". Files may not leave its storage zone, " + s.ConfinedZone + ".",
			ResourceType: "repository", ResourceID: s.RepositoryID.String(),
			DedupeKey: "same-file:" + s.RepositoryID.String() + ":" + s.Checksum + ":" + action})
	}
}

func sameFileCheck(m *zones.Manager) func(*models.Artifact) (bool, error) {
	return func(a *models.Artifact) (bool, error) {
		s := zones.SameFile{TenantID: a.TenantID, RepositoryID: a.RepositoryID, Name: a.Name, Version: a.Version, Checksum: a.Checksum}
		if a.UploadedBy != nil {
			if id, err := uuid.Parse(*a.UploadedBy); err == nil && id != uuid.Nil {
				s.UploadedBy = &id
			}
		}
		return m.CheckSameFile(context.Background(), s)
	}
}
