package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/repository"
)

// ContentStorage is where stored files and their copies are.
type ContentStorage interface {
	// DeleteBlob removes a file, but not its copies.
	DeleteBlob(ctx context.Context, tenantID, repositoryID uuid.UUID, storageID string) error
	// DeleteCopies removes a file's copies from the replication nodes.
	DeleteCopies(ctx context.Context, tenantID, repositoryID uuid.UUID, storageID string, artifactID uuid.UUID) error
	// Exists reports whether the file is stored, and since when.
	Exists(ctx context.Context, tenantID, repositoryID uuid.UUID, storageID string) (time.Time, bool, error)
}

// ContentRemover removes the stored files of deleted artifacts and
// repositories. Every delete queues them in its own transaction; Run works the
// queue off and tries again until the file and all its copies are gone.
type ContentRemover struct {
	Queue   *repository.ContentDeletionRepository
	Storage ContentStorage
	// Repository removes everything of a deleted repository.
	Repository func(ctx context.Context, tenantID, repositoryID uuid.UUID) error
	// ErasureDone is told when the last file of an erasure request is gone
	// after the request itself had to finish without it.
	ErasureDone func(ctx context.Context, tenantID, requestID uuid.UUID)
}

const (
	contentLease    = 15 * time.Minute
	contentBatch    = 100
	contentInterval = 15 * time.Second
	contentMaxWait  = time.Hour
)

// Run removes queued content until ctx ends. It may run on several replicas.
func (r *ContentRemover) Run(ctx context.Context) {
	ctx = database.WithSystemScope(ctx)
	ticker := time.NewTicker(contentInterval)
	defer ticker.Stop()
	for {
		if _, err := r.RunDue(ctx); err != nil && ctx.Err() == nil {
			slog.ErrorContext(ctx, "removal of stored content failed", "component", "storage", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// RunDue works off what is due now and reports how many entries it finished.
func (r *ContentRemover) RunDue(ctx context.Context) (done int, err error) {
	ctx = database.WithSystemScope(ctx)
	for ctx.Err() == nil {
		batch, err := r.Queue.Claim(ctx, contentBatch, contentLease)
		if err != nil {
			return done, err
		}
		for _, d := range batch {
			if r.process(ctx, d) == nil {
				done++
			}
		}
		if len(batch) < contentBatch {
			break
		}
	}
	return done, ctx.Err()
}

// Purge removes content that was queued by the caller's delete now, and
// reports whether it is gone. If not, it stays queued. It is a
// repository.ContentPurger.
func (r *ContentRemover) Purge(ctx context.Context, c repository.StoredContent) error {
	d, err := r.Queue.ClaimContent(ctx, c, contentLease)
	if errors.Is(err, repository.ErrNotFound) {
		return nil // already removed
	}
	if err != nil {
		return err
	}
	return r.process(ctx, *d)
}

func (r *ContentRemover) process(ctx context.Context, d repository.ContentDeletion) error {
	err := r.remove(ctx, d)
	if errors.Is(err, repository.ErrRemovalPostponed) {
		return err
	}
	if err != nil {
		wait := min(time.Minute<<min(d.Attempts-1, 9), contentMaxWait)
		slog.WarnContext(ctx, "stored content not removed yet, will try again", "component", "storage", "tenant_id", d.TenantID,
			"repository_id", d.RepositoryID, "storage_id", d.StorageID, "attempts", d.Attempts, "retry_in", wait.String(), "error", err)
		if rerr := r.Queue.Retry(ctx, d, err, wait); rerr != nil {
			slog.ErrorContext(ctx, "removal retry not recorded", "component", "storage", "error", rerr) // the lease still expires
		}
		return err
	}
	complete, err := r.Queue.Done(ctx, d)
	if err != nil {
		return fmt.Errorf("record removal: %w", err) // removing it again is harmless
	}
	if complete && r.ErasureDone != nil {
		r.ErasureDone(ctx, d.TenantID, d.ErasureRequestID)
	}
	return nil
}

func (r *ContentRemover) remove(ctx context.Context, d repository.ContentDeletion) error {
	if d.StorageID == "" {
		return r.Repository(ctx, d.TenantID, d.RepositoryID)
	}
	again := false
	used, err := r.Queue.RemoveUnused(ctx, d, func(ctx context.Context) error {
		// The same content may have been stored again since: Docker images
		// keep theirs under its digest.
		stored, exists, err := r.Storage.Exists(ctx, d.TenantID, d.RepositoryID, d.StorageID)
		if err != nil {
			return err
		}
		if again = exists && stored.After(d.CreatedAt); again {
			return nil
		}
		return r.Storage.DeleteBlob(ctx, d.TenantID, d.RepositoryID, d.StorageID)
	})
	if err != nil || used || again {
		return err
	}
	return r.Storage.DeleteCopies(ctx, d.TenantID, d.RepositoryID, d.StorageID, d.ArtifactID)
}
