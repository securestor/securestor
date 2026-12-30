package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/securestor/securestor/internal/replicate"
)

// ReplicationMixin provides reusable replication functionality for all handler types
// This implements the Mixin pattern to avoid code duplication
type ReplicationMixin struct {
	replicator *replicate.UnifiedReplicator
}

// NewReplicationMixin creates a new replication mixin
func NewReplicationMixin(replicator *replicate.UnifiedReplicator) *ReplicationMixin {
	return &ReplicationMixin{
		replicator: replicator,
	}
}

// ReplicateAsync performs asynchronous artifact replication
// This is the recommended method for most use cases to avoid blocking the upload response
func (rm *ReplicationMixin) ReplicateAsync(req *replicate.ReplicationRequest) {
	if rm.replicator == nil {
		slog.Warn("replicator not configured, skipping replication", "component", "replication")
		return
	}

	go rm.replicateWithRecovery(req)
}

// ReplicateSync performs synchronous artifact replication
// Use this when you need to ensure replication completes before returning
func (rm *ReplicationMixin) ReplicateSync(ctx context.Context, req *replicate.ReplicationRequest) (*replicate.ReplicationResult, error) {
	if rm.replicator == nil {
		return nil, fmt.Errorf("replicator not configured")
	}

	return rm.replicator.ReplicateArtifact(ctx, req)
}

// replicateWithRecovery performs replication with panic recovery
func (rm *ReplicationMixin) replicateWithRecovery(req *replicate.ReplicationRequest) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("replication panic recovered", "component", "replication", "artifact_type", req.ArtifactType, "artifact_id", req.ArtifactID, "panic", r)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	result, err := rm.replicator.ReplicateArtifact(ctx, req)
	if errors.Is(err, replicate.ErrCopiesOff) {
		return
	}
	if err != nil {
		slog.ErrorContext(ctx, "replication failed", "component", "replication", "artifact_type", req.ArtifactType, "artifact_id", req.ArtifactID, "error", err)
		return
	}

	if result != nil && result.Success && result.ActualReplicas > 0 {
		slog.InfoContext(ctx, "replication succeeded", "component", "replication",
			"artifact_type", req.ArtifactType, "artifact_id", req.ArtifactID,
			"replicas", result.ActualReplicas, "required_replicas", result.RequiredReplicas, "checksum", result.Checksum)
	} else {
		replicas := 0
		if result != nil {
			replicas = result.ActualReplicas
		}
		slog.WarnContext(ctx, "replication partial or failed", "component", "replication",
			"artifact_type", req.ArtifactType, "artifact_id", req.ArtifactID, "replicas", replicas)
	}
}

// IsEnabled returns whether replication is enabled
func (rm *ReplicationMixin) IsEnabled() bool {
	return rm.replicator != nil
}
