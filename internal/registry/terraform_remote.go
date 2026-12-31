package registry

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
)

// Modules and providers of the public Terraform or OpenTofu registry, through a remote
// repository. Their addresses have no place for the name of a repository, so the clients are told
// in their configuration where to find the public registry:
//
//	host "registry.terraform.io" {
//	  services = {
//	    "modules.v1"   = "https://<host>/terraform/<repository>/"
//	    "providers.v1" = "https://<host>/terraform/<repository>/-/providers/"
//	  }
//	}
//
// Files are at /terraform/<repository>/-/files/..., with a permission in the address, since the
// clients send no credentials for them.

// RemoteLinkKey is where the request's context has the RemoteLink for the proxy.
const RemoteLinkKey = "registry.remote_link"

// RemoteLink makes the address at which a client can download a file of a remote repository.
type RemoteLink func(path string) string

const (
	tfRemoteFiles     = "-/files/"
	tfRemoteProviders = "-/providers/"
)

// tfRemotePath turns the path of a request for a public module or provider into the proxy's.
func tfRemotePath(path string) (string, bool) {
	if rest, ok := strings.CutPrefix(path, tfRemoteProviders); ok {
		return "providers/" + rest, true
	}
	parts := strings.Split(path, "/")
	return "modules/" + path, len(parts) == 4 && parts[3] == "versions" || len(parts) == 5 && parts[4] == "download"
}

// tfRemote answers for the public registry.
func (s *Service) tfRemote(c *gin.Context, p *Principal, repo *models.Repository, path string) {
	m := repo
	if !IsRemote(repo) {
		m = remoteMember(c.Request.Context(), repo)
	}
	if m == nil {
		tfError(c, http.StatusNotFound, "repository "+repo.Name+" does not read from a public registry")
		return
	}
	upstream, err := url.Parse(m.RemoteURL)
	if err != nil {
		tfError(c, http.StatusBadGateway, "the repository's remote URL is not valid")
		return
	}
	if len(s.DownloadKey) == 0 {
		tfError(c, http.StatusServiceUnavailable, "the server has no key to sign download addresses with")
		return
	}
	c.Set(RemoteLinkKey, RemoteLink(func(file string) string {
		expires := strconv.FormatInt(time.Now().Add(tfPermission).Unix(), 10)
		plain, err := url.PathUnescape(file)
		if err != nil {
			plain = file
		}
		q := url.Values{"tenant": {m.TenantID.String()}, "repository": {m.ID.String()}, "expires": {expires},
			"signature": {s.tfSignRemote(m, plain, expires)}}
		return "/terraform/" + url.PathEscape(repo.Name) + "/" + tfRemoteFiles + file + "?" + q.Encode()
	}))
	if status, msg := s.serveRemote(c, p, m, strings.ToLower(upstream.Hostname())+"/"+path, ""); status != 0 {
		tfError(c, status, msg)
	}
}

func (s *Service) tfSignRemote(repo *models.Repository, path, expires string) string {
	mac := hmac.New(sha256.New, s.DownloadKey)
	fmt.Fprintf(mac, "terraform-remote\n%s\n%s\n%s\n%s", repo.TenantID, repo.ID, path, expires)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// tfRemoteFile serves a file to a client that has the permission from a RemoteLink in the address.
func (s *Service) tfRemoteFile(c *gin.Context, path string) {
	tenant, err1 := uuid.Parse(c.Query("tenant"))
	repository, err2 := uuid.Parse(c.Query("repository"))
	repo := &models.Repository{ID: repository, TenantID: tenant}
	valid := err1 == nil && err2 == nil && len(s.DownloadKey) > 0 &&
		hmac.Equal([]byte(c.Query("signature")), []byte(s.tfSignRemote(repo, path, c.Query("expires"))))
	if !s.tfPermitted(c, tenant, valid) {
		return
	}
	if s.Remote == nil {
		tfError(c, http.StatusServiceUnavailable, "remote repositories are not available: the proxy is turned off")
		return
	}
	s.Remote.ServeRemote(c, tfFormat, path, "", tenant, repository)
}

// tfPermitted checks when a download permission ends, and the tenant that it belongs to, or answers.
func (s *Service) tfPermitted(c *gin.Context, tenant uuid.UUID, valid bool) bool {
	expires, err := strconv.ParseInt(c.Query("expires"), 10, 64)
	if err != nil || !valid {
		tfError(c, http.StatusForbidden, "this download address is not valid; get a new one from <version>/download")
		return false
	}
	if time.Now().Unix() > expires {
		tfError(c, http.StatusForbidden, "this download address has expired; run init again")
		return false
	}
	ctx := database.WithTenantScope(c.Request.Context(), tenant)
	c.Request = c.Request.WithContext(ctx)
	if s.TenantStatus != nil {
		if status, err := s.TenantStatus(ctx, tenant); err != nil {
			tfError(c, http.StatusServiceUnavailable, "could not check the status of your organization, try again")
			return false
		} else if status == "suspended" {
			tfError(c, http.StatusForbidden, "your organization is suspended; contact your platform administrator")
			return false
		}
	}
	return true
}
