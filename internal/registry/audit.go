package registry

import (
	"context"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/models"
)

// AuditEvent is one registry action for the audit log: a push, a delete or
// a refused write. Reads are covered by the download audit.
type AuditEvent struct {
	TenantID   uuid.UUID
	UserID     uuid.UUID
	Username   string
	APIKey     bool
	Action     string // registry.push, registry.delete, registry.denied
	Format     string // docker, npm, pypi
	Repository string
	Name       string
	Version    string
	Digest     string
	ArtifactID uuid.UUID
	ClientIP   string
	UserAgent  string
	Success    bool
	Reason     string
}

func (s *Service) audit(c *gin.Context, p *Principal, action, format string, repo *models.Repository, a *models.Artifact, success bool, reason string) {
	if s.Audit == nil || p == nil {
		return
	}
	ev := AuditEvent{
		TenantID: p.TenantID, UserID: p.UserID, Username: p.Username, APIKey: p.APIKey,
		Action: action, Format: format, ClientIP: c.ClientIP(), UserAgent: c.GetHeader("User-Agent"),
		Success: success, Reason: reason,
	}
	if repo != nil {
		ev.Repository = repo.Name
	}
	if a != nil {
		ev.Name, ev.Version, ev.Digest, ev.ArtifactID = a.Name, a.Version, a.Checksum, a.ID
	}
	// Detached from the request: a client hanging up must not cancel the record
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.Audit(ctx, ev)
}
