package registry

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/remoteupstream"
)

// RemoteReader serves reads on remote repositories: the proxy, which fetches
// from the public registry, caches, checks integrity and applies the download
// policy. See handlers.RemoteProxyHandler.ServeRemote. repositoryID is the
// remote repository read, so what it caches is counted against it.
type RemoteReader interface {
	ServeRemote(c *gin.Context, format, path, mount string, tenantID, repositoryID uuid.UUID)
}

// IsRemote reports whether the repository reads from an upstream instead of
// holding its own artifacts.
func IsRemote(repo *models.Repository) bool {
	switch strings.ToLower(repo.RepositoryType) {
	case "remote", "proxy":
		return true
	case "":
		return repo.RemoteURL != ""
	}
	return false
}

// serveRemote hands a read on a remote repository to the proxy. It returns a
// status and message when it cannot, for the caller to answer in its
// protocol's error format.
func (s *Service) serveRemote(c *gin.Context, p *Principal, repo *models.Repository, path, mount string) (int, string) {
	if s.Remote == nil {
		return http.StatusServiceUnavailable, "remote repositories are not available: the proxy is turned off"
	}
	if err := remoteupstream.Check(repo.Type, repo.RemoteURL); err != nil {
		return http.StatusBadGateway, err.Error()
	}
	s.Remote.ServeRemote(c, repo.Type, path, mount, p.TenantID, repo.ID)
	return 0, ""
}
