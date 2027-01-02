package registry

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/tfmodule"
	"github.com/securestor/securestor/internal/validation"
)

// Terraform and OpenTofu modules on /terraform/<repository>/: the module registry protocol, and
// an upload, since neither program can publish.
//
//	module "vpc" {
//	  source  = "<host>/<repository>/vpc/aws"
//	  version = "~> 1.0"
//	}
//	curl -u ci:<key_id>:<secret> -T vpc.tar.gz https://<host>/terraform/<repository>/vpc/aws/1.0.0.tar.gz
//
// An address has no place for a path before the repository, so the clients find the registry
// through /.well-known/terraform.json. They send the API key when they ask for a version, but not
// when they download the file: its address holds a permission that is valid for a short time.

const (
	tfFormat     = "terraform"
	tfArchive    = "module.tar.gz"
	tfPermission = 5 * time.Minute
)

// RegisterTerraform mounts the registry of modules and providers and its discovery document.
func (s *Service) RegisterTerraform(r gin.IRoutes) {
	r.GET("/.well-known/terraform.json", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"modules.v1": "/terraform/", "providers.v1": "/terraform/-/" + tfProviders})
	})
	r.Any("/terraform/:repo/*path", s.terraform)
}

func tfError(c *gin.Context, status int, msg string) {
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Basic realm="SecureStor Terraform registry"`)
	}
	c.AbortWithStatusJSON(status, gin.H{"errors": []string{msg}})
}

func (s *Service) terraform(c *gin.Context) {
	repoName, path := c.Param("repo"), strings.Trim(c.Param("path"), "/")
	parts := strings.Split(path, "/")
	switch c.Request.Method {
	case http.MethodPut:
		if len(parts) == 1 && parts[0] != "" {
			s.tfPublishProvider(c, repoName, parts[0])
			return
		}
		if len(parts) != 3 {
			tfError(c, http.StatusBadRequest, "publish a module with PUT <name>/<system>/<version>.tar.gz, and a provider with PUT terraform-provider-<type>_<version>_<os>_<arch>.zip")
			return
		}
		s.tfPublish(c, repoName, parts[0]+"/"+parts[1], strings.TrimSuffix(parts[2], ".tar.gz"))
	case http.MethodGet, http.MethodHead:
		if len(parts) == 4 && parts[3] == tfArchive {
			s.tfDownload(c, parts[0]+"/"+parts[1], parts[2])
			return
		}
		if file, ok := strings.CutPrefix(path, tfRemoteFiles); ok {
			s.tfRemoteFile(c, file)
			return
		}
		if file, ok := strings.CutPrefix(path, tfProviderFiles); ok {
			s.tfProviderFile(c, file)
			return
		}
		if rest, ok := strings.CutPrefix(path, tfProviders); ok && repoName == "-" {
			s.tfProvider(c, strings.Split(rest, "/"))
			return
		}
		p, repo, status, msg := s.access(c, repoName, tfFormat, false)
		public, ok := tfRemotePath(path)
		switch {
		case status != 0:
			tfError(c, status, msg)
		case ok:
			s.tfRemote(c, p, repo, public)
		case IsRemote(repo):
			tfError(c, http.StatusNotFound, "this repository reads from a public registry: keep the public address of the module, and set up the host in the CLI configuration as the repository's Set me up tab shows")
		case len(parts) < 3 || !tfmodule.ValidName(parts[0]+"/"+parts[1]):
			tfError(c, http.StatusNotFound, "not found")
		case len(parts) == 3 && parts[2] == "versions":
			s.tfVersions(c, repo, parts[0]+"/"+parts[1])
		case len(parts) == 4 && parts[3] == "download":
			s.tfLocate(c, repo, parts[0]+"/"+parts[1], parts[2])
		default:
			tfError(c, http.StatusNotFound, "not found")
		}
	default:
		c.Header("Allow", "GET, HEAD, PUT")
		tfError(c, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Service) tfVersions(c *gin.Context, repo *models.Repository, name string) {
	ctx := c.Request.Context()
	all, err := s.Backend.ListRecords(ctx, repo, name)
	if err != nil {
		slog.ErrorContext(ctx, "terraform module lookup failed", "component", "registry", "repository_id", repo.ID, "module", name, "error", err)
		tfError(c, http.StatusInternalServerError, "failed to look up the module")
		return
	}
	versions := []gin.H{}
	for _, a := range all {
		versions = append(versions, gin.H{"version": a.Version})
	}
	if len(versions) == 0 {
		tfError(c, http.StatusNotFound, "module "+name+" not found")
		return
	}
	c.Header("Cache-Control", "no-cache")
	c.JSON(http.StatusOK, gin.H{"modules": []gin.H{{"versions": versions}}})
}

// tfLocate answers with the address of a version's file. The download policy is checked here
// too, because the clients show the reason of this answer.
func (s *Service) tfLocate(c *gin.Context, repo *models.Repository, name, version string) {
	a, ok := s.tfFind(c, repo, name, version)
	if !ok {
		return
	}
	member := *repo
	member.ID = a.RepositoryID // of a virtual repository
	expires := strconv.FormatInt(time.Now().Add(tfPermission).Unix(), 10)
	q := url.Values{
		"archive": {"tar.gz"}, "tenant": {member.TenantID.String()}, "repository": {member.ID.String()},
		"expires": {expires}, "signature": {s.tfSign(&member, name, version, expires)},
	}
	c.Header("Cache-Control", "no-store")
	c.Header("X-Terraform-Get", "./"+tfArchive+"?"+q.Encode())
	c.Status(http.StatusNoContent)
}

func (s *Service) tfSign(repo *models.Repository, name, version, expires string) string {
	mac := hmac.New(sha256.New, s.DownloadKey)
	fmt.Fprintf(mac, "terraform\n%s\n%s\n%s\n%s\n%s", repo.TenantID, repo.ID, name, version, expires)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// tfDownload serves the file to a client that has the permission from tfLocate in the address.
func (s *Service) tfDownload(c *gin.Context, name, version string) {
	tenant, err1 := uuid.Parse(c.Query("tenant"))
	repository, err2 := uuid.Parse(c.Query("repository"))
	repo := &models.Repository{ID: repository, TenantID: tenant, Type: tfFormat, RepositoryType: "local"}
	valid := errors.Join(err1, err2) == nil && len(s.DownloadKey) > 0 &&
		hmac.Equal([]byte(c.Query("signature")), []byte(s.tfSign(repo, name, version, c.Query("expires"))))
	if !s.tfPermitted(c, tenant, valid) {
		return
	}
	s.tfServe(c, repo, name, version, tfArchive, "application/gzip")
}

// tfServe sends the file of a version.
func (s *Service) tfServe(c *gin.Context, repo *models.Repository, name, version, file, contentType string) {
	ctx := c.Request.Context()
	a, ok := s.tfFind(c, repo, name, version)
	if !ok {
		return
	}
	blob, err := s.openArtifact(ctx, repo, a)
	if err != nil {
		slog.ErrorContext(ctx, "terraform content not readable", "component", "registry", "repository_id", repo.ID, "name", name, "version", version, "error", err)
		tfError(c, http.StatusInternalServerError, "failed to read the file")
		return
	}
	defer blob.Close()
	c.Header("Cache-Control", "no-store")
	serveBlob(c, file, contentType, blob)
}

// tfFind looks up a version that may be downloaded, or answers the request.
func (s *Service) tfFind(c *gin.Context, repo *models.Repository, name, version string) (*models.Artifact, bool) {
	ctx := c.Request.Context()
	a, err := s.Backend.FindArtifact(ctx, repo, name, version)
	if errors.Is(err, ErrNotFound) {
		tfError(c, http.StatusNotFound, name+" "+version+" not found")
		return nil, false
	}
	if err != nil {
		slog.ErrorContext(ctx, "terraform module lookup failed", "component", "registry", "repository_id", repo.ID, "module", name, "version", version, "error", err)
		tfError(c, http.StatusInternalServerError, "failed to look up the module")
		return nil, false
	}
	if err := s.checkDownload(ctx, a); err != nil {
		c.Header("X-SecureStor-Policy", "blocked")
		tfError(c, http.StatusForbidden, "blocked by SecureStor security policy: "+err.Error())
		return nil, false
	}
	return a, true
}

// tfPublish stores the .tar.gz file sent as the body.
func (s *Service) tfPublish(c *gin.Context, repoName, name, version string) {
	p, repo, status, msg := s.access(c, repoName, tfFormat, true)
	if status != 0 {
		tfError(c, status, msg)
		return
	}
	if !tfmodule.ValidNamespace(repo.Name) {
		tfError(c, http.StatusBadRequest, "Terraform cannot use the repository name "+repo.Name+" in a module address. Create one with only letters, digits, - and _, up to 64 characters")
		return
	}
	if err := tfmodule.CheckID(name, version); err != nil {
		tfError(c, http.StatusBadRequest, err.Error())
		return
	}
	if err := validation.ArtifactFields(name, version, "", nil); err != nil {
		tfError(c, http.StatusBadRequest, "invalid module: "+err.Error())
		return
	}
	if s.tfStore(c, p, repo, tfUpload{
		kind: "module", name: name, version: version, file: strings.ReplaceAll(name, "/", "-") + "-" + version + ".tar.gz",
		limit: min(s.maxBlob(), tfmodule.MaxArchive),
		check: func(f io.ReaderAt, size int64) error { return tfmodule.Check(io.NewSectionReader(f, 0, size)) },
	}) {
		c.JSON(http.StatusCreated, gin.H{"source": c.Request.Host + "/" + repo.Name + "/" + name, "version": version})
	}
}

// tfUpload is a module or a provider that is published.
type tfUpload struct {
	kind, name, version string
	file                string // its name when it is downloaded in the UI
	limit               int64
	meta                map[string]interface{}
	check               func(f io.ReaderAt, size int64) error
}

// tfStore stores the request's body as a new version, or answers the request.
func (s *Service) tfStore(c *gin.Context, p *Principal, repo *models.Repository, u tfUpload) bool {
	ctx := c.Request.Context()
	exists := u.kind + " " + u.name + " " + u.version + " already exists; versions are immutable"
	if existing, err := s.Backend.FindArtifact(ctx, repo, u.name, u.version); err == nil && existing != nil {
		tfError(c, http.StatusConflict, exists)
		return false
	}
	upload, err := tempFile("tf-upload-*")
	if err != nil {
		tfError(c, http.StatusInternalServerError, "failed to store the upload")
		return false
	}
	defer removeTemp(upload)
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(upload, h), http.MaxBytesReader(c.Writer, c.Request.Body, u.limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			tfError(c, http.StatusRequestEntityTooLarge, "the "+u.kind+" is larger than the limit")
			return false
		}
		tfError(c, http.StatusBadRequest, "failed to read the upload")
		return false
	}
	if err := u.check(upload, size); err != nil {
		tfError(c, http.StatusBadRequest, "invalid "+u.kind+": "+err.Error())
		return false
	}
	storageID := "terraform-" + uuid.NewString()
	if err := s.putStream(ctx, repo, storageID, io.NewSectionReader(upload, 0, size)); err != nil {
		slog.ErrorContext(ctx, "terraform store failed", "component", "registry", "repository_id", repo.ID, "name", u.name, "version", u.version, "error", err)
		tfError(c, http.StatusInternalServerError, "failed to store the "+u.kind)
		return false
	}
	a := s.newArtifact(p, repo, u.name, u.version, size, "sha256:"+hex.EncodeToString(h.Sum(nil)), storageID, u.meta)
	a.Metadata["original_filename"] = u.file
	if err := s.publish(ctx, repo, a, storageID); err != nil {
		if errors.Is(err, repository.ErrSameFile) {
			tfError(c, http.StatusForbidden, err.Error())
			return false
		}
		if errors.Is(err, ErrExists) { // published by someone else since the check above
			tfError(c, http.StatusConflict, exists)
			return false
		}
		slog.ErrorContext(ctx, "terraform save failed", "component", "registry", "repository_id", repo.ID, "name", u.name, "version", u.version, "error", err)
		tfError(c, http.StatusInternalServerError, "failed to record the "+u.kind)
		return false
	}
	s.audit(c, p, "registry.push", tfFormat, repo, a, true, "")
	s.scan(a)
	return true
}
