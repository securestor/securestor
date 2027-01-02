package registry

import (
	"bytes"
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/tfmodule"
	"github.com/securestor/securestor/internal/validation"
)

// Own providers for Terraform and OpenTofu: the provider registry protocol, and an upload.
//
//	terraform {
//	  required_providers {
//	    acme = { source = "<host>/<repository>/acme" }
//	  }
//	}
//	curl -u ci:<key_id>:<secret> -T terraform-provider-acme_1.0.0_linux_amd64.zip https://<host>/terraform/<repository>/
//
// The clients ask at /terraform/-/providers/<repository>/<type>/..., and get signed addresses of
// files at /terraform/<repository>/-/provider-files/<file>, since they send no credentials for
// those. The list of checksums is made here and signed with the repository's key.

const (
	tfProviders     = "providers/" // of the repository "-"
	tfProviderFiles = "-/provider-files/"
	tfProtocolsKey  = "protocols" // in the metadata of an artifact
	tfProtocols     = "X-Terraform-Protocols"
)

// tfProvider answers requests for /terraform/-/providers/<repository>/<type>/...
func (s *Service) tfProvider(c *gin.Context, parts []string) {
	_, repo, status, msg := s.access(c, parts[0], tfFormat, false)
	switch {
	case status != 0:
		tfError(c, status, msg)
	case IsRemote(repo) || len(parts) < 3 || !tfmodule.ValidProviderPart(parts[1]):
		tfError(c, http.StatusNotFound, "not found")
	case len(parts) == 3 && parts[2] == "versions":
		s.tfProviderVersions(c, repo, parts[1])
	case len(parts) == 6 && parts[3] == "download" && tfmodule.ValidPlatform(parts[4]+"_"+parts[5]):
		s.tfProviderLocate(c, repo, parts[1], parts[2], parts[4], parts[5])
	default:
		tfError(c, http.StatusNotFound, "not found")
	}
}

// tfPlatforms lists the artifacts of a provider: one for each version and platform.
func (s *Service) tfPlatforms(ctx context.Context, repo *models.Repository, kind string) ([]*models.Artifact, error) {
	names, err := s.Backend.ListNames(ctx, repo, kind+"/")
	if err != nil {
		return nil, err
	}
	var out []*models.Artifact
	for _, name := range names {
		if k, _, ok := tfmodule.SplitProvider(name); !ok || k != kind { // a module
			continue
		}
		list, err := s.Backend.ListRecords(ctx, repo, name)
		if err != nil {
			return nil, err
		}
		out = append(out, list...)
	}
	return out, nil
}

// tfProtocolsOf returns the plugin protocols that the upload named.
func tfProtocolsOf(a *models.Artifact) []string {
	var out []string
	list, _ := a.Metadata[tfProtocolsKey].([]interface{})
	if own, ok := a.Metadata[tfProtocolsKey].([]string); ok { // not read from the database
		out = append(out, own...)
	}
	for _, v := range list { // other values can come from an upload through the API
		if p, ok := v.(string); ok && tfmodule.ValidProtocol(p) {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return []string{tfmodule.DefaultProtocol}
	}
	return out
}

func (s *Service) tfProviderVersions(c *gin.Context, repo *models.Repository, kind string) {
	ctx := c.Request.Context()
	all, err := s.tfPlatforms(ctx, repo, kind)
	if err != nil {
		slog.ErrorContext(ctx, "terraform provider lookup failed", "component", "registry", "repository_id", repo.ID, "provider", kind, "error", err)
		tfError(c, http.StatusInternalServerError, "failed to look up the provider")
		return
	}
	type platform struct {
		OS   string `json:"os"`
		Arch string `json:"arch"`
	}
	type version struct {
		Version   string     `json:"version"`
		Protocols []string   `json:"protocols"`
		Platforms []platform `json:"platforms"`
	}
	versions, index := []*version{}, map[string]*version{}
	for _, a := range all {
		v := index[a.Version]
		if v == nil {
			v = &version{Version: a.Version, Protocols: tfProtocolsOf(a)}
			index[a.Version], versions = v, append(versions, v)
		}
		_, name, _ := tfmodule.SplitProvider(a.Name)
		system, arch, _ := strings.Cut(name, "_")
		v.Platforms = append(v.Platforms, platform{system, arch})
	}
	if len(versions) == 0 {
		tfError(c, http.StatusNotFound, "provider "+kind+" not found")
		return
	}
	c.Header("Cache-Control", "no-cache")
	c.JSON(http.StatusOK, gin.H{"versions": versions})
}

// tfProviderLocate describes the file for one platform. The download policy is checked when the
// file is fetched: the clients take a refusal here for a wrong API key.
func (s *Service) tfProviderLocate(c *gin.Context, repo *models.Repository, kind, version, system, arch string) {
	ctx := c.Request.Context()
	name := kind + "/" + system + "_" + arch
	a, err := s.Backend.FindArtifact(ctx, repo, name, version)
	if errors.Is(err, ErrNotFound) {
		tfError(c, http.StatusNotFound, "provider "+name+" "+version+" not found")
		return
	}
	failed := func(what string, err error) {
		slog.ErrorContext(ctx, "terraform provider lookup failed", "component", "registry", "repository_id", repo.ID, "provider", name, "version", version, "step", what, "error", err)
		tfError(c, http.StatusInternalServerError, "failed to look up the provider")
	}
	if err != nil {
		failed("find", err)
		return
	}
	if len(s.DownloadKey) == 0 {
		tfError(c, http.StatusServiceUnavailable, "the server has no key to sign download addresses with")
		return
	}
	member := *repo
	if member.ID = a.RepositoryID; a.Repository != "" { // of a virtual repository
		member.Name = a.Repository
	}
	key, err := s.signingKey(ctx, &member)
	if err != nil {
		failed("signing key", err)
		return
	}
	public, err := publicKey(key)
	if err != nil {
		failed("public key", err)
		return
	}
	expires := strconv.FormatInt(time.Now().Add(tfPermission).Unix(), 10)
	link := func(file string) string {
		q := url.Values{"tenant": {member.TenantID.String()}, "repository": {member.ID.String()}, "expires": {expires},
			"signature": {s.tfSign(&member, tfProviderFiles+file, "", expires)}}
		return "/terraform/" + url.PathEscape(repo.Name) + "/" + tfProviderFiles + file + "?" + q.Encode()
	}
	file, sums := tfmodule.ProviderFile(kind, version, system+"_"+arch), tfmodule.ProviderSums(kind, version)
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"protocols": tfProtocolsOf(a), "os": system, "arch": arch, "filename": file,
		"download_url": link(file), "shasum": strings.TrimPrefix(a.Checksum, "sha256:"),
		"shasums_url": link(sums), "shasums_signature_url": link(sums + ".sig"),
		"signing_keys": gin.H{"gpg_public_keys": []gin.H{{
			"key_id": key.PrimaryKey.KeyIdString(), "ascii_armor": string(public), "trust_signature": "",
			"source": "SecureStor repository " + member.Name, "source_url": nil,
		}}},
	})
}

// tfProviderFile serves a file to a client that has the permission from tfProviderLocate.
func (s *Service) tfProviderFile(c *gin.Context, file string) {
	tenant, err1 := uuid.Parse(c.Query("tenant"))
	repository, err2 := uuid.Parse(c.Query("repository"))
	repo := &models.Repository{ID: repository, TenantID: tenant, Type: tfFormat, RepositoryType: "local"}
	valid := errors.Join(err1, err2) == nil && len(s.DownloadKey) > 0 &&
		hmac.Equal([]byte(c.Query("signature")), []byte(s.tfSign(repo, tfProviderFiles+file, "", c.Query("expires"))))
	if !s.tfPermitted(c, tenant, valid) {
		return
	}
	c.Header("Cache-Control", "no-store")
	if kind, version, ok := tfmodule.ParseProviderSums(strings.TrimSuffix(file, ".sig")); ok {
		s.tfProviderSums(c, repo, kind, version, strings.HasSuffix(file, ".sig"))
		return
	}
	kind, version, platform, err := tfmodule.ParseProviderFile(file)
	if err != nil {
		tfError(c, http.StatusNotFound, "not found")
		return
	}
	s.tfServe(c, repo, kind+"/"+platform, version, file, "application/zip")
}

// tfProviderSums serves the checksums of a version's files for all platforms, or their signature.
// Clients put all of them into the lock file, so that it is valid on the other platforms too.
func (s *Service) tfProviderSums(c *gin.Context, repo *models.Repository, kind, version string, signature bool) {
	ctx := c.Request.Context()
	out, err := s.tfSums(ctx, repo, kind, version)
	contentType := "text/plain; charset=utf-8"
	if err == nil && signature {
		contentType = "application/octet-stream"
		var key *openpgp.Entity
		if key, err = s.signingKey(ctx, repo); err == nil {
			var b bytes.Buffer
			err = openpgp.DetachSign(&b, key, bytes.NewReader(out), signingAt(time.Now()))
			out = b.Bytes()
		}
	}
	if err != nil {
		slog.ErrorContext(ctx, "terraform provider checksums failed", "component", "registry", "repository_id", repo.ID, "provider", kind, "version", version, "error", err)
		tfError(c, http.StatusInternalServerError, "failed to make the list of checksums")
		return
	}
	c.Data(http.StatusOK, contentType, out)
}

func (s *Service) tfSums(ctx context.Context, repo *models.Repository, kind, version string) ([]byte, error) {
	all, err := s.tfPlatforms(ctx, repo, kind)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, a := range all {
		if a.Version == version {
			_, platform, _ := tfmodule.SplitProvider(a.Name)
			lines = append(lines, strings.TrimPrefix(a.Checksum, "sha256:")+"  "+tfmodule.ProviderFile(kind, version, platform)+"\n")
		}
	}
	sort.Strings(lines)
	return []byte(strings.Join(lines, "")), nil
}

// tfPublishProvider stores the .zip file for one platform.
func (s *Service) tfPublishProvider(c *gin.Context, repoName, file string) {
	p, repo, status, msg := s.access(c, repoName, tfFormat, true)
	if status != 0 {
		tfError(c, status, msg)
		return
	}
	if !tfmodule.ValidProviderPart(repo.Name) {
		tfError(c, http.StatusBadRequest, "Terraform cannot use the repository name "+repo.Name+" in a provider address. Create one with only lower-case letters, digits and single hyphens, up to 64 characters")
		return
	}
	kind, version, platform, err := tfmodule.ParseProviderFile(file)
	if err != nil {
		tfError(c, http.StatusBadRequest, err.Error())
		return
	}
	name := kind + "/" + platform
	if err := validation.ArtifactFields(name, version, "", nil); err != nil {
		tfError(c, http.StatusBadRequest, "invalid provider: "+err.Error())
		return
	}
	protocols := []string{tfmodule.DefaultProtocol}
	if v := c.GetHeader(tfProtocols); v != "" {
		protocols = strings.Split(strings.ReplaceAll(v, " ", ""), ",")
		for _, protocol := range protocols {
			if !tfmodule.ValidProtocol(protocol) || len(protocols) > 5 {
				tfError(c, http.StatusBadRequest, fmt.Sprintf("%s is a list of plugin protocols such as 5.0 or 6.0", tfProtocols))
				return
			}
		}
	}
	if s.tfStore(c, p, repo, tfUpload{
		kind: "provider", name: name, version: version, file: file, limit: s.maxBlob(), meta: map[string]interface{}{tfProtocolsKey: protocols},
		check: func(f io.ReaderAt, size int64) error { return tfmodule.CheckProvider(f, size, kind) },
	}) {
		c.JSON(http.StatusCreated, gin.H{"source": c.Request.Host + "/" + repo.Name + "/" + kind, "version": version, "platform": platform})
	}
}
