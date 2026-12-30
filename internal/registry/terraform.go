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
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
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

// RegisterTerraform mounts the module registry and its discovery document.
func (s *Service) RegisterTerraform(r gin.IRoutes) {
	r.GET("/.well-known/terraform.json", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"modules.v1": "/terraform/"})
	})
	r.Any("/terraform/:repo/*path", s.terraform)
}

func tfError(c *gin.Context, status int, msg string) {
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Basic realm="SecureStor Terraform modules"`)
	}
	c.AbortWithStatusJSON(status, gin.H{"errors": []string{msg}})
}

func (s *Service) terraform(c *gin.Context) {
	repoName := c.Param("repo")
	parts := strings.Split(strings.Trim(c.Param("path"), "/"), "/")
	switch c.Request.Method {
	case http.MethodPut:
		if len(parts) != 3 {
			tfError(c, http.StatusBadRequest, "publish with PUT <name>/<system>/<version>.tar.gz")
			return
		}
		s.tfPublish(c, repoName, parts[0]+"/"+parts[1], strings.TrimSuffix(parts[2], ".tar.gz"))
	case http.MethodGet, http.MethodHead:
		if len(parts) == 4 && parts[3] == tfArchive {
			s.tfDownload(c, parts[0]+"/"+parts[1], parts[2])
			return
		}
		_, repo, status, msg := s.access(c, repoName, tfFormat, false)
		switch {
		case status != 0:
			tfError(c, status, msg)
		case IsRemote(repo):
			tfError(c, http.StatusNotFound, "remote Terraform repositories are not supported")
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
	expires, err3 := strconv.ParseInt(c.Query("expires"), 10, 64)
	repo := &models.Repository{ID: repository, TenantID: tenant, Type: tfFormat, RepositoryType: "local"}
	if len(s.DownloadKey) == 0 || errors.Join(err1, err2, err3) != nil ||
		!hmac.Equal([]byte(c.Query("signature")), []byte(s.tfSign(repo, name, version, c.Query("expires")))) {
		tfError(c, http.StatusForbidden, "this download address is not valid; get a new one from <version>/download")
		return
	}
	if time.Now().Unix() > expires {
		tfError(c, http.StatusForbidden, "this download address has expired; run init again")
		return
	}
	ctx := database.WithTenantScope(c.Request.Context(), tenant)
	c.Request = c.Request.WithContext(ctx)
	if s.TenantStatus != nil {
		if status, err := s.TenantStatus(ctx, tenant); err != nil {
			tfError(c, http.StatusServiceUnavailable, "could not check the status of your organization, try again")
			return
		} else if status == "suspended" {
			tfError(c, http.StatusForbidden, "your organization is suspended; contact your platform administrator")
			return
		}
	}
	a, ok := s.tfFind(c, repo, name, version)
	if !ok {
		return
	}
	blob, err := s.openArtifact(ctx, repo, a)
	if err != nil {
		slog.ErrorContext(ctx, "terraform module content not readable", "component", "registry", "repository_id", repo.ID, "module", name, "version", version, "error", err)
		tfError(c, http.StatusInternalServerError, "failed to read the module")
		return
	}
	defer blob.Close()
	c.Header("Cache-Control", "no-store")
	serveBlob(c, tfArchive, "application/gzip", blob)
}

// tfFind looks up a version that may be downloaded, or answers the request.
func (s *Service) tfFind(c *gin.Context, repo *models.Repository, name, version string) (*models.Artifact, bool) {
	ctx := c.Request.Context()
	a, err := s.Backend.FindArtifact(ctx, repo, name, version)
	if errors.Is(err, ErrNotFound) {
		tfError(c, http.StatusNotFound, "module "+name+" "+version+" not found")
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
	ctx := c.Request.Context()
	exists := "module " + name + " " + version + " already exists; versions are immutable"
	if existing, err := s.Backend.FindArtifact(ctx, repo, name, version); err == nil && existing != nil {
		tfError(c, http.StatusConflict, exists)
		return
	}
	upload, err := tempFile("tf-module-*.tar.gz")
	if err != nil {
		tfError(c, http.StatusInternalServerError, "failed to store the upload")
		return
	}
	defer removeTemp(upload)
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(upload, h), http.MaxBytesReader(c.Writer, c.Request.Body, min(s.maxBlob(), tfmodule.MaxArchive)))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			tfError(c, http.StatusRequestEntityTooLarge, "the module is larger than the limit")
			return
		}
		tfError(c, http.StatusBadRequest, "failed to read the upload")
		return
	}
	if err := tfmodule.Check(io.NewSectionReader(upload, 0, size)); err != nil {
		tfError(c, http.StatusBadRequest, "invalid module: "+err.Error())
		return
	}
	storageID := "terraform-" + uuid.NewString()
	if err := s.putStream(ctx, repo, storageID, io.NewSectionReader(upload, 0, size)); err != nil {
		slog.ErrorContext(ctx, "terraform module store failed", "component", "registry", "repository_id", repo.ID, "module", name, "version", version, "error", err)
		tfError(c, http.StatusInternalServerError, "failed to store the module")
		return
	}
	a := s.newArtifact(p, repo, name, version, size, "sha256:"+hex.EncodeToString(h.Sum(nil)), storageID, map[string]interface{}{
		"original_filename": strings.ReplaceAll(name, "/", "-") + "-" + version + ".tar.gz",
	})
	if err := s.publish(ctx, repo, a, storageID); err != nil {
		if errors.Is(err, ErrExists) { // published by someone else since the check above
			tfError(c, http.StatusConflict, exists)
			return
		}
		slog.ErrorContext(ctx, "terraform module save failed", "component", "registry", "repository_id", repo.ID, "module", name, "version", version, "error", err)
		tfError(c, http.StatusInternalServerError, "failed to record the module")
		return
	}
	s.audit(c, p, "registry.push", tfFormat, repo, a, true, "")
	s.scan(a)
	c.JSON(http.StatusCreated, gin.H{"source": c.Request.Host + "/" + repo.Name + "/" + name, "version": version})
}
