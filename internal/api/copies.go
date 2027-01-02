package api

import (
	"errors"
	"time"

	"context"
	"database/sql"
	"github.com/google/uuid"
	"log/slog"

	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/storage"
	"github.com/securestor/securestor/internal/zones"
)

// newRecalls takes back copies from the replication targets, signs receipts
// with the installation's key and records the outcome in the audit log.
func newRecalls(db *sql.DB, blobs *storage.BlobStorage, signer *auditchain.Signer, audit *service.AuditLogService) *replicate.Recalls {
	r := &replicate.Recalls{DB: db, Copies: blobs.Copies()}
	if signer != nil {
		r.Signer = signer
	}
	r.OnDone = func(ctx context.Context, done *replicate.Recall) {
		files, versions := 0, 0
		for _, t := range done.Targets {
			files, versions = files+t.FilesRemoved, versions+t.VersionsRemoved
		}
		e := &service.AuditLogEntry{TenantID: done.TenantID.String(), EventType: "copies", ResourceType: "copy_recall",
			ResourceID: done.ID.String(), Action: "copies_recalled", Success: true,
			Metadata: map[string]interface{}{"targets": len(done.Targets), "files_removed": files, "older_versions_removed": versions}}
		if done.RepositoryID != nil {
			e.Metadata["repository_id"] = done.RepositoryID.String()
		}
		if err := audit.LogEvent(ctx, e); err != nil {
			slog.ErrorContext(ctx, "audit event record failed", "component", "audit", "action", e.Action, "error", err)
		}
	}
	return r
}

// recallForZone removes the copies of a repository that has moved to a storage
// zone whose files are not copied (zones.Manager.RecallCopies). A recall that
// somebody has cancelled is not started again.
func recallForZone(recalls *replicate.Recalls) func(ctx context.Context, tenantID, repositoryID uuid.UUID, since time.Time) (bool, error) {
	return func(ctx context.Context, tenantID, repositoryID uuid.UUID, since time.Time) (bool, error) {
		latest, err := recalls.List(ctx, tenantID, repositoryID, 1)
		if err != nil {
			return false, err
		}
		if len(latest) > 0 && (latest[0].State == "open" || !latest[0].CreatedAt.Before(since)) {
			return latest[0].State == "done", nil
		}
		_, err = recalls.RequestNodes(ctx, tenantID, repositoryID)
		if errors.Is(err, replicate.ErrCopiesOn) || errors.Is(err, replicate.ErrNoRepository) {
			err = nil // moved again, or deleted
		}
		return false, err
	}
}

// recordZoneMove puts in the audit log that the last file of a repository has
// left its former storage zone.
func recordZoneMove(audit *service.AuditLogService) func(ctx context.Context, m *zones.Move) {
	return func(ctx context.Context, m *zones.Move) {
		e := &service.AuditLogEntry{TenantID: m.TenantID.String(), EventType: "storage_zones", ResourceType: "repository",
			ResourceID: m.RepositoryID.String(), Action: "repository_zone_move_finished", OldValue: m.FromName, NewValue: m.ToName, Success: true,
			Metadata: map[string]interface{}{"files_moved": m.FilesMoved, "bytes_moved": m.BytesMoved, "requested_by": m.CreatedBy}}
		if err := audit.LogEvent(ctx, e); err != nil {
			slog.ErrorContext(ctx, "audit event record failed", "component", "audit", "action", e.Action, "error", err)
		}
	}
}
