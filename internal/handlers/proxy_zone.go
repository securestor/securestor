package handlers

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/scanner"
)

// ZoneLimits returns the rules of the storage zone that a repository is in.
type ZoneLimits func(ctx context.Context, tenantID, repositoryID uuid.UUID) (scanner.Limits, error)

// withLimits makes the scans that ctx is used for obey the zones of the
// repositories. If a zone cannot be looked up, nothing is scanned.
func (z ZoneLimits) withLimits(ctx context.Context, tenantID uuid.UUID, repositories ...uuid.UUID) (context.Context, error) {
	if z == nil {
		return ctx, nil
	}
	var all scanner.Limits
	for _, id := range repositories {
		if id == uuid.Nil {
			continue
		}
		l, err := z(ctx, tenantID, id)
		if err != nil {
			return ctx, fmt.Errorf("look up the storage zone before the scan: %w", err)
		}
		all.Confined, all.Offline = all.Confined || l.Confined, all.Offline || l.Offline
	}
	return scanner.WithLimits(ctx, all), nil
}

// confined reports whether files of a repository may not leave their zone. If
// that cannot be found out, they may not.
func (z ZoneLimits) confined(ctx context.Context, tenantID, repositoryID uuid.UUID) bool {
	if z == nil {
		return false
	}
	l, err := z(ctx, tenantID, repositoryID)
	return err != nil || l.Confined
}

// proxyOwner is the remote repository that a request was made to. Everything
// that is fetched for the request follows the rules of its storage zone.
type proxyOwner struct {
	repositoryID uuid.UUID
	thisServer   bool // keep what is fetched out of the shared tier
}

type proxyOwnerKey struct{}

func withProxyOwner(ctx context.Context, o proxyOwner) context.Context {
	return context.WithValue(ctx, proxyOwnerKey{}, o)
}

// ownedBy makes a spec follow the repository of the request.
func (s *proxySpec) ownedBy(ctx context.Context) {
	if o, ok := ctx.Value(proxyOwnerKey{}).(proxyOwner); ok {
		s.repositoryID, s.thisServer = o.repositoryID, o.thisServer
	}
}
