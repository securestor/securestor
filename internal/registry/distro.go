package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/validation"
)

// What the repositories for packages of Linux distributions (APT and RPM) share. A package is
// sent with curl to a place in the repository, such as an APT suite. It can be in several:
// sending the same file for another place adds it there. The index of a place is made from the
// database and signed with the repository's key.

// distroClockSkew is how much a client's clock may be behind.
const distroClockSkew = time.Minute

func distroError(c *gin.Context, status int, msg string) {
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Basic realm="SecureStor"`)
	}
	textError(c, status, msg)
}

func (s *Service) distroFailed(c *gin.Context, repo *models.Repository, msg string, err error) {
	slog.ErrorContext(c.Request.Context(), "package repository request failed", "component", "registry", "type", repo.Type, "repository_id", repo.ID, "path", c.Param("path"), "step", msg, "error", err)
	distroError(c, http.StatusInternalServerError, "failed to "+msg)
}

// distro serves a repository of the given format: publish answers PUT, read GET and HEAD.
func (s *Service) distro(format string, publish func(*gin.Context, *Principal, *models.Repository, string), read func(*gin.Context, *models.Repository, string)) gin.HandlerFunc {
	return func(c *gin.Context) {
		write := c.Request.Method == http.MethodPut
		if !write && c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			c.Header("Allow", "GET, HEAD, PUT")
			distroError(c, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		p, repo, status, msg := s.access(c, c.Param("repo"), format, write)
		if status != 0 {
			distroError(c, status, msg)
			return
		}
		rel := strings.TrimPrefix(c.Param("path"), "/")
		switch {
		case write:
			publish(c, p, repo, rel)
		case IsRemote(repo):
			distroError(c, http.StatusNotFound, "remote repositories of this type are not supported")
		case rel == "key.asc":
			s.distroKey(c, repo)
		default:
			read(c, repo, rel)
		}
	}
}

func (s *Service) distroKey(c *gin.Context, repo *models.Repository) {
	e, err := s.signingKey(c.Request.Context(), repo)
	if err != nil {
		s.distroFailed(c, repo, "read the signing key", err)
		return
	}
	key, err := publicKey(e)
	if err != nil {
		s.distroFailed(c, repo, "write the public key", err)
		return
	}
	c.Data(http.StatusOK, "application/pgp-keys", key)
}

func (s *Service) distroDownload(c *gin.Context, repo *models.Repository, name, version, contentType string) {
	ctx := c.Request.Context()
	a, err := s.Backend.FindArtifact(ctx, repo, name, version)
	if errors.Is(err, ErrNotFound) {
		distroError(c, http.StatusNotFound, "package "+name+" "+version+" not found")
		return
	}
	if err != nil {
		s.distroFailed(c, repo, "look up the package", err)
		return
	}
	if err := s.checkDownload(ctx, a); err != nil {
		c.Header("X-SecureStor-Policy", "blocked")
		distroError(c, http.StatusForbidden, "blocked by SecureStor security policy: "+err.Error())
		return
	}
	blob, err := s.openArtifact(ctx, repo, a)
	if err != nil {
		s.distroFailed(c, repo, "read the package", err)
		return
	}
	defer blob.Close()
	serveBlob(c, "package", contentType, blob)
}

// distroUpload is a package that was sent to a repository.
type distroUpload struct {
	file     *os.File
	size     int64
	checksum string // sha256:<hex>

	name, version string
	title         string // for messages
	place         string
	places        string // the metadata key of the places
	hint          string // what to do when the version exists with other content
	metadata      map[string]interface{}
}

// receive stores the body in a temporary file, which the caller removes. It answers the request
// and returns nil if that fails.
func (s *Service) receive(c *gin.Context, repo *models.Repository) *distroUpload {
	file, err := tempFile("package-upload-*")
	if err != nil {
		s.distroFailed(c, repo, "store the upload", err)
		return nil
	}
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(file, h), http.MaxBytesReader(c.Writer, c.Request.Body, s.maxBlob()))
	if err != nil {
		removeTemp(file)
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			distroError(c, http.StatusRequestEntityTooLarge, "the package is larger than the limit")
			return nil
		}
		distroError(c, http.StatusBadRequest, "failed to read the upload")
		return nil
	}
	return &distroUpload{file: file, size: size, checksum: "sha256:" + hex.EncodeToString(h.Sum(nil))}
}

// distroPublish stores the package, or adds its place if the repository has it. stored, if set,
// is called with a new package.
func (s *Service) distroPublish(c *gin.Context, p *Principal, repo *models.Repository, u *distroUpload, stored func(*models.Artifact)) {
	if err := validation.ArtifactFields(u.name, u.version, "", nil); err != nil {
		distroError(c, http.StatusBadRequest, "invalid package: "+err.Error())
		return
	}
	ctx := c.Request.Context()
	_, err := s.Backend.FindArtifact(ctx, repo, u.name, u.version)
	if err == nil {
		s.distroAddPlace(c, p, repo, u)
		return
	}
	if !errors.Is(err, ErrNotFound) {
		s.distroFailed(c, repo, "look up the package", err)
		return
	}
	storageID := repo.Type + "-" + uuid.NewString()
	if err := s.putStream(ctx, repo, storageID, io.NewSectionReader(u.file, 0, u.size)); err != nil {
		s.distroFailed(c, repo, "store the package", err)
		return
	}
	u.metadata[u.places] = []string{u.place}
	a := s.newArtifact(p, repo, u.name, u.version, u.size, u.checksum, storageID, u.metadata)
	if err := s.publish(ctx, repo, a, storageID); err != nil {
		if errors.Is(err, repository.ErrSameFile) {
			distroError(c, http.StatusForbidden, err.Error())
			return
		}
		if errors.Is(err, ErrExists) { // published by someone else since the check above
			s.distroAddPlace(c, p, repo, u)
			return
		}
		s.distroFailed(c, repo, "record the package", err)
		return
	}
	if stored != nil {
		stored(a)
	}
	s.audit(c, p, "registry.push", repo.Type, repo, a, true, "")
	s.scan(a)
	c.String(http.StatusCreated, "published %s in %s\n", u.title, u.place)
}

// distroAddPlace answers a publish of a version the repository has.
func (s *Service) distroAddPlace(c *gin.Context, p *Principal, repo *models.Repository, u *distroUpload) {
	// One at a time: two requests would each save a list without the other's place
	s.distroPublishing.Lock()
	defer s.distroPublishing.Unlock()
	a, err := s.Backend.FindArtifact(c.Request.Context(), repo, u.name, u.version)
	if err != nil {
		s.distroFailed(c, repo, "look up the package", err)
		return
	}
	if a.Checksum != u.checksum {
		distroError(c, http.StatusConflict, u.title+" already exists with other content; versions are immutable. "+u.hint)
		return
	}
	places := stringList(a.Metadata[u.places])
	if slices.Contains(places, u.place) {
		c.String(http.StatusOK, "%s is already in %s\n", u.title, u.place)
		return
	}
	a.Metadata[u.places] = append(slices.Clone(places), u.place)
	err = s.Backend.SaveArtifact(c.Request.Context(), a)
	if errors.Is(err, repository.ErrUnderLegalHold) || errors.Is(err, repository.ErrPromoted) || errors.Is(err, repository.ErrReleased) {
		distroError(c, http.StatusConflict, "cannot add "+u.title+" to "+u.place+": "+err.Error())
		return
	}
	if err != nil {
		s.distroFailed(c, repo, "add the package to "+u.place, err)
		return
	}
	s.audit(c, p, "registry.push", repo.Type, repo, a, true, "added to "+u.place)
	c.String(http.StatusOK, "added %s to %s\n", u.title, u.place)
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

// ---------------------------------------------------------------------------

// indexKey names the index of a place for one state of its packages.
type indexKey struct {
	repo  uuid.UUID
	place string
	state [32]byte
}

type packageIndex interface {
	Get(path string) ([]byte, bool)
	Size() int
}

// indexCache keeps recent indexes, the latest used last.
type indexCache[T packageIndex] struct {
	mu   sync.Mutex
	list []cachedIndex[T]
}

type cachedIndex[T packageIndex] struct {
	key   indexKey
	index T
}

const maxIndexCache = 128 << 20

func (c *indexCache[T]) get(key indexKey) (index T, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, x := range c.list {
		if x.key == key {
			c.list = append(slices.Delete(c.list, i, i+1), x)
			return x.index, true
		}
	}
	return index, false
}

func (c *indexCache[T]) add(key indexKey, index T) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.list = append(c.list, cachedIndex[T]{key, index})
	size := 0
	for i := len(c.list) - 1; i >= 0; i-- {
		if size += c.list[i].index.Size(); size > maxIndexCache && i < len(c.list)-1 {
			c.list = slices.Delete(c.list, 0, i+1)
			return
		}
	}
}

// file returns an index file with a hash in its name, also from an index that is not the
// latest: a client first reads the file that names the others, and a package may be published
// in between.
func (c *indexCache[T]) file(repo uuid.UUID, place, path string) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, x := range c.list {
		if x.key.repo == repo && x.key.place == place {
			if data, ok := x.index.Get(path); ok {
				return data
			}
		}
	}
	return nil
}
