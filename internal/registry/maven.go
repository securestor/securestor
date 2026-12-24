package registry

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// Maven on /maven/<repository>/: reads for remote Maven repositories, which
// come from Maven Central through the proxy.
//
//	<mirror><url>https://<host>/maven/<repository>/</url></mirror>  (with an API key as the password)
//
// Hosted Maven repositories are uploaded to and downloaded from through the
// REST API; this endpoint does not serve them.

// RegisterMaven mounts the Maven read endpoint.
func (s *Service) RegisterMaven(r gin.IRoutes) {
	r.GET("/maven/:repo/*path", s.maven)
	r.HEAD("/maven/:repo/*path", s.maven)
}

func mavenError(c *gin.Context, status int, msg string) {
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Basic realm="SecureStor Maven"`)
	}
	c.AbortWithStatus(status)
	c.Writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	c.Writer.WriteString(msg + "\n")
}

func (s *Service) maven(c *gin.Context) {
	repoName := c.Param("repo")
	p, repo, status, msg := s.access(c, repoName, "maven", false)
	if status != 0 {
		mavenError(c, status, msg)
		return
	}
	upstream := repo
	if !IsRemote(repo) {
		// A virtual repository reads through its remote member
		if upstream = remoteMember(c.Request.Context(), repo); upstream == nil {
			mavenError(c, http.StatusNotFound, "maven repository "+repoName+" is hosted: download its artifacts through /api/v1/artifacts")
			return
		}
	}
	path := strings.TrimPrefix(c.Param("path"), "/")
	if path == "" {
		mavenError(c, http.StatusNotFound, "not found")
		return
	}
	if status, msg := s.serveRemote(c, p, upstream, path, "/maven/"+repo.Name); status != 0 {
		mavenError(c, status, msg)
	}
}
