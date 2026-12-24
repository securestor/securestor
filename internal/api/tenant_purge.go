package api

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/storage"
)

// tenantContentPurge removes what is stored outside the database of a tenant
// whose deletion grace period has ended: its files, Helm charts kept in the
// old layout, what feature modules keep, and the copies on its replication
// nodes. If a node cannot be reached the tenant stays and the purge runs again.
func (s *Server) tenantContentPurge(blobs *storage.BlobStorage) service.PurgeHook {
	return func(ctx context.Context, tenantID uuid.UUID) error {
		for _, m := range s.modules {
			if m.PurgeTenant == nil {
				continue
			}
			if err := m.PurgeTenant(ctx, tenantID); err != nil {
				return fmt.Errorf("%s: %w", m.Name, err)
			}
		}
		// Charts from before they were stored like other artifacts are kept by
		// repository. The rows are still visible here: the purge has not
		// committed yet.
		repositories, err := repository.TenantContentRepositories(ctx, s.db, tenantID)
		if err != nil {
			return err
		}
		for _, id := range repositories {
			if err := os.RemoveAll(filepath.Join(s.config.StoragePath, "helm", id.String())); err != nil {
				return fmt.Errorf("remove helm charts: %w", err)
			}
		}
		if err := blobs.DeleteTenant(ctx, tenantID); err != nil {
			return err
		}
		if copies := blobs.Copies(); copies != nil {
			return copies.RemoveRepositories(ctx, tenantID, repositories...)
		}
		return nil
	}
}

// newContentRemover removes the stored files of what is deleted, and their
// copies on the replication nodes.
func newContentRemover(db *sql.DB, blobs *storage.BlobStorage, storagePath string) *service.ContentRemover {
	return &service.ContentRemover{
		Queue: repository.NewContentDeletionRepository(db), Storage: blobs,
		Repository: func(ctx context.Context, tenantID, repositoryID uuid.UUID) error {
			if err := blobs.DeleteRepository(ctx, tenantID, repositoryID); err != nil {
				return err
			}
			if err := os.RemoveAll(filepath.Join(storagePath, "helm", repositoryID.String())); err != nil {
				return fmt.Errorf("remove helm charts: %w", err)
			}
			if copies := blobs.Copies(); copies != nil {
				return copies.RemoveRepositories(ctx, tenantID, repositoryID)
			}
			return nil
		},
	}
}
