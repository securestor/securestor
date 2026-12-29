package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/deb"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/validation"
)

// Debian packages on /apt/<repository>/, for apt:
//
//	/apt/<repository>/key.asc                             the key that signs the index
//	/apt/<repository>/dists/<suite>/InRelease, …          the index, made from the database
//	/apt/<repository>/pool/<name>/<epoch>/<file>.deb      a package
//
//	curl -u ci:<key_id>:<secret> -T hello_1.0_amd64.deb \
//	    https://<host>/apt/<repository>/pool/<suite>/<component>/
//
// An artifact is named by its package, with the version "<version>_<architecture>". It can be
// in several suites: sending the same file for another suite adds it there.

const (
	aptFormat  = "apt"
	debControl = "deb_control"
	debSuites  = "deb_suites" // ["<suite>/<component>", …]

	aptClockSkew = time.Minute
)

// RegisterAPT mounts the APT repositories.
func (s *Service) RegisterAPT(r gin.IRoutes) {
	r.Any("/apt/:repo/*path", s.apt)
}

func aptError(c *gin.Context, status int, msg string) {
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Basic realm="SecureStor APT"`)
	}
	textError(c, status, msg)
}

func (s *Service) aptFailed(c *gin.Context, repo *models.Repository, msg string, err error) {
	slog.ErrorContext(c.Request.Context(), "apt request failed", "component", "registry", "repository_id", repo.ID, "path", c.Param("path"), "step", msg, "error", err)
	aptError(c, http.StatusInternalServerError, "failed to "+msg)
}

func (s *Service) apt(c *gin.Context) {
	repoName := c.Param("repo")
	rel := strings.TrimPrefix(c.Param("path"), "/")
	switch c.Request.Method {
	case http.MethodPut:
		s.aptPublish(c, repoName, rel)
		return
	case http.MethodGet, http.MethodHead:
	default:
		c.Header("Allow", "GET, HEAD, PUT")
		aptError(c, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	_, repo, status, msg := s.access(c, repoName, aptFormat, false)
	if status != 0 {
		aptError(c, status, msg)
		return
	}
	switch {
	case IsRemote(repo):
		aptError(c, http.StatusNotFound, "remote APT repositories are not supported")
	case rel == "key.asc":
		s.aptKey(c, repo)
	case strings.HasPrefix(rel, "dists/"):
		s.aptIndexFile(c, repo, strings.TrimPrefix(rel, "dists/"))
	case strings.HasPrefix(rel, "pool/"):
		s.aptDownload(c, repo, rel)
	default:
		aptError(c, http.StatusNotFound, "not found")
	}
}

func (s *Service) aptKey(c *gin.Context, repo *models.Repository) {
	e, err := s.signingKey(c.Request.Context(), repo)
	if err != nil {
		s.aptFailed(c, repo, "read the signing key", err)
		return
	}
	key, err := publicKey(e)
	if err != nil {
		s.aptFailed(c, repo, "write the public key", err)
		return
	}
	c.Data(http.StatusOK, "application/pgp-keys", key)
}

// stringList reads a list from artifact metadata, which is []interface{} after JSON.
func stringList(v interface{}) []string {
	switch l := v.(type) {
	case []string:
		return l
	case []interface{}:
		out := make([]string, 0, len(l))
		for _, x := range l {
			if str, ok := x.(string); ok {
				out = append(out, str)
			}
		}
		return out
	}
	return nil
}

func (s *Service) aptIndex(ctx context.Context, repo *models.Repository, suite string) (*deb.Index, error) {
	all, err := s.Backend.ListRecords(ctx, repo)
	if err != nil {
		return nil, err
	}
	var entries []deb.Entry
	state := sha256.New()
	for _, a := range all {
		control, _ := a.Metadata[debControl].(string)
		if control == "" {
			continue
		}
		for _, place := range stringList(a.Metadata[debSuites]) {
			if in, component, ok := strings.Cut(place, "/"); ok && in == suite {
				e := deb.Entry{Component: component, Name: a.Name, Version: a.Version, Control: control, Size: a.Size, SHA256: strings.TrimPrefix(a.Checksum, "sha256:")}
				entries = append(entries, e)
				fmt.Fprintf(state, "%s %s %s %s\n", e.Component, e.Name, e.Version, e.SHA256)
			}
		}
	}
	if len(entries) == 0 {
		return nil, ErrNotFound
	}
	key := aptIndexKey{repo: repo.ID, suite: suite, state: [32]byte(state.Sum(nil))}
	if x := s.aptIndexes.get(key); x != nil {
		return x, nil
	}
	x, err := deb.Build(entries)
	if err != nil {
		return nil, err
	}
	s.aptIndexes.add(key, x)
	return x, nil
}

func (s *Service) aptIndexFile(c *gin.Context, repo *models.Repository, rel string) {
	suite, file, _ := strings.Cut(rel, "/")
	if !deb.ValidPlace(suite) {
		aptError(c, http.StatusNotFound, "not found")
		return
	}
	// A client reads InRelease and then the files it names. Those stay available by their hash
	// when a package is published in between.
	if strings.Contains(file, "/by-hash/") {
		if data := s.aptIndexes.file(repo.ID, suite, file); data != nil {
			c.Data(http.StatusOK, "application/octet-stream", data)
			return
		}
	}
	ctx := c.Request.Context()
	x, err := s.aptIndex(ctx, repo, suite)
	if errors.Is(err, ErrNotFound) {
		aptError(c, http.StatusNotFound, "repository "+repo.Name+" has no packages for the suite "+suite)
		return
	}
	if err != nil {
		s.aptFailed(c, repo, "make the package index", err)
		return
	}
	// Not cached by proxies: a stale file does not match the others
	c.Header("Cache-Control", "no-cache")
	switch file {
	case "InRelease", "Release", "Release.gpg":
		s.aptRelease(c, repo, suite, file, x)
		return
	}
	data, ok := x.Get(file)
	if !ok {
		aptError(c, http.StatusNotFound, "not found")
		return
	}
	contentType := "text/plain; charset=utf-8"
	if !strings.HasSuffix(file, "/Packages") {
		contentType = "application/octet-stream"
	}
	c.Data(http.StatusOK, contentType, data)
}

func (s *Service) aptRelease(c *gin.Context, repo *models.Repository, suite, file string, x *deb.Index) {
	// Always the current time: apt ignores an index that is older than the one it has, also
	// after a package was deleted. It refuses one from the future, so a client's clock may be
	// a little behind.
	now := time.Now().Add(-aptClockSkew)
	if file != "InRelease" { // two requests that must see the same date
		now = now.Truncate(time.Minute)
	}
	release := x.Release(repo.Name, suite, now)
	if file == "Release" {
		c.Data(http.StatusOK, "text/plain; charset=utf-8", release)
		return
	}
	key, err := s.signingKey(c.Request.Context(), repo)
	if err != nil {
		s.aptFailed(c, repo, "read the signing key", err)
		return
	}
	sign := signInline
	if file == "Release.gpg" {
		sign = signDetached
	}
	signed, err := sign(key, release, now)
	if err != nil {
		s.aptFailed(c, repo, "sign the package index", err)
		return
	}
	c.Data(http.StatusOK, "text/plain; charset=utf-8", signed)
}

func (s *Service) aptDownload(c *gin.Context, repo *models.Repository, rel string) {
	name, version, ok := deb.ParsePoolPath(rel)
	if !ok {
		aptError(c, http.StatusNotFound, "not found")
		return
	}
	ctx := c.Request.Context()
	a, err := s.Backend.FindArtifact(ctx, repo, name, version)
	if errors.Is(err, ErrNotFound) {
		aptError(c, http.StatusNotFound, "package "+name+" "+version+" not found")
		return
	}
	if err != nil {
		s.aptFailed(c, repo, "look up the package", err)
		return
	}
	if err := s.checkDownload(ctx, a); err != nil {
		c.Header("X-SecureStor-Policy", "blocked")
		aptError(c, http.StatusForbidden, "blocked by SecureStor security policy: "+err.Error())
		return
	}
	blob, err := s.openArtifact(ctx, repo, a)
	if err != nil {
		s.aptFailed(c, repo, "read the package", err)
		return
	}
	defer blob.Close()
	serveBlob(c, "package.deb", "application/vnd.debian.binary-package", blob)
}

// aptPublish stores the .deb sent as the body of PUT pool/<suite>/<component>/<file>.deb.
func (s *Service) aptPublish(c *gin.Context, repoName, rel string) {
	p, repo, status, msg := s.access(c, repoName, aptFormat, true)
	if status != 0 {
		aptError(c, status, msg)
		return
	}
	segs := strings.Split(rel, "/")
	if len(segs) != 4 || segs[0] != "pool" || !strings.HasSuffix(segs[3], ".deb") || !deb.ValidPlace(segs[1]) || !deb.ValidPlace(segs[2]) {
		aptError(c, http.StatusBadRequest, "publish with PUT pool/<suite>/<component>/<file>.deb, for example pool/stable/main/hello_1.0_amd64.deb")
		return
	}
	place := segs[1] + "/" + segs[2]

	upload, err := tempFile("apt-upload-*.deb")
	if err != nil {
		s.aptFailed(c, repo, "store the upload", err)
		return
	}
	defer removeTemp(upload)
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(upload, h), http.MaxBytesReader(c.Writer, c.Request.Body, s.maxBlob()))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			aptError(c, http.StatusRequestEntityTooLarge, "the package is larger than the limit")
			return
		}
		aptError(c, http.StatusBadRequest, "failed to read the upload")
		return
	}
	pkg, err := deb.Read(upload, size)
	if err != nil {
		aptError(c, http.StatusBadRequest, "invalid package: "+err.Error())
		return
	}
	version, checksum := pkg.ArtifactVersion(), "sha256:"+hex.EncodeToString(h.Sum(nil))
	if err := validation.ArtifactFields(pkg.Name, version, "", nil); err != nil {
		aptError(c, http.StatusBadRequest, "invalid package: "+err.Error())
		return
	}

	ctx := c.Request.Context()
	title := pkg.Name + " " + pkg.Version + " (" + pkg.Arch + ")"
	_, err = s.Backend.FindArtifact(ctx, repo, pkg.Name, version)
	if err == nil {
		s.aptAddSuite(c, p, repo, pkg.Name, version, place, checksum, title)
		return
	}
	if !errors.Is(err, ErrNotFound) {
		s.aptFailed(c, repo, "look up the package", err)
		return
	}
	storageID := "apt-" + uuid.NewString()
	if err := s.putStream(ctx, repo, storageID, io.NewSectionReader(upload, 0, size)); err != nil {
		s.aptFailed(c, repo, "store the package", err)
		return
	}
	a := s.newArtifact(p, repo, pkg.Name, version, size, checksum, storageID, map[string]interface{}{
		debControl:          pkg.Control,
		debSuites:           []string{place},
		"description":       pkg.Field("Description"),
		"original_filename": pkg.Name + "_" + version[strings.IndexByte(version, ':')+1:] + ".deb",
	})
	if err := s.publish(ctx, repo, a, storageID); err != nil {
		if errors.Is(err, ErrExists) { // published by someone else since the check above
			s.aptAddSuite(c, p, repo, pkg.Name, version, place, checksum, title)
			return
		}
		s.aptFailed(c, repo, "record the package", err)
		return
	}
	s.audit(c, p, "registry.push", aptFormat, repo, a, true, "")
	s.scan(a)
	c.String(http.StatusCreated, "published %s in %s\n", title, place)
}

// aptAddSuite answers a publish of a version the repository has.
func (s *Service) aptAddSuite(c *gin.Context, p *Principal, repo *models.Repository, name, version, place, checksum, title string) {
	// One at a time: two requests would each save a list without the other's suite
	s.aptPublishing.Lock()
	defer s.aptPublishing.Unlock()
	a, err := s.Backend.FindArtifact(c.Request.Context(), repo, name, version)
	if err != nil {
		s.aptFailed(c, repo, "look up the package", err)
		return
	}
	if a.Checksum != checksum {
		aptError(c, http.StatusConflict, title+" already exists with other content; versions are immutable. Give the new build another version, such as one that ends in ~deb12u1")
		return
	}
	suites := stringList(a.Metadata[debSuites])
	if slices.Contains(suites, place) {
		c.String(http.StatusOK, "%s is already in %s\n", title, place)
		return
	}
	a.Metadata[debSuites] = append(slices.Clone(suites), place)
	err = s.Backend.SaveArtifact(c.Request.Context(), a)
	if errors.Is(err, repository.ErrUnderLegalHold) || errors.Is(err, repository.ErrPromoted) || errors.Is(err, repository.ErrReleased) {
		aptError(c, http.StatusConflict, "cannot add "+title+" to "+place+": "+err.Error())
		return
	}
	if err != nil {
		s.aptFailed(c, repo, "add the package to the suite", err)
		return
	}
	s.audit(c, p, "registry.push", aptFormat, repo, a, true, "added to "+place)
	c.String(http.StatusOK, "added %s to %s\n", title, place)
}

// ---------------------------------------------------------------------------

type aptIndexKey struct {
	repo  uuid.UUID
	suite string
	state [32]byte
}

// aptIndexCache keeps recent indexes, the latest used last.
type aptIndexCache struct {
	mu   sync.Mutex
	list []aptCached
}

type aptCached struct {
	key   aptIndexKey
	index *deb.Index
}

const maxAPTCache = 128 << 20

func (c *aptIndexCache) get(key aptIndexKey) *deb.Index {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, x := range c.list {
		if x.key == key {
			c.list = append(slices.Delete(c.list, i, i+1), x)
			return x.index
		}
	}
	return nil
}

func (c *aptIndexCache) add(key aptIndexKey, index *deb.Index) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.list = append(c.list, aptCached{key, index})
	size := 0
	for i := len(c.list) - 1; i >= 0; i-- {
		if size += c.list[i].index.Size(); size > maxAPTCache && i < len(c.list)-1 {
			c.list = slices.Delete(c.list, 0, i+1)
			return
		}
	}
}

// file returns an index file by its hash, also from an index that is not the latest.
func (c *aptIndexCache) file(repo uuid.UUID, suite, path string) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, x := range c.list {
		if x.key.repo == repo && x.key.suite == suite {
			if data, ok := x.index.Get(path); ok {
				return data
			}
		}
	}
	return nil
}
