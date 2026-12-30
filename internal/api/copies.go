package api

import (
	"context"
	"database/sql"
	"log/slog"

	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/storage"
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
