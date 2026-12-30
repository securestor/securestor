package registry

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/validation"
)

// Docker Registry HTTP API v2 (OCI Distribution Spec) on /v2/.
//
// Image references are <host>/<repository>/<image>[:tag], where <repository> is
// a SecureStor repository of type "docker" and <image> may contain slashes.

const (
	mtDockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	mtDockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
	mtOCIManifest    = "application/vnd.oci.image.manifest.v1+json"
	mtOCIIndex       = "application/vnd.oci.image.index.v1+json"

	maxManifestBytes = 4 << 20
	uploadSessionTTL = 24 * time.Hour
)

var (
	digestRe         = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	tagRe            = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	imageComponentRe = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
)

// RegisterDocker mounts the Docker Registry v2 API.
func (s *Service) RegisterDocker(r gin.IRoutes) {
	r.Any("/v2/*path", s.docker)
}

type dockerPath struct {
	repo, image, kind, ref string
}

// parseDockerPath splits /<repo>/<image...>/<kind>/<ref>.
func parseDockerPath(p string) (dockerPath, bool) {
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return dockerPath{kind: "base"}, true
	}
	var name string
	var d dockerPath
	switch {
	case strings.HasSuffix(p, "/tags/list"):
		name, d.kind = strings.TrimSuffix(p, "/tags/list"), "tags"
	case strings.Contains(p, "/manifests/"):
		i := strings.LastIndex(p, "/manifests/")
		name, d.kind, d.ref = p[:i], "manifest", p[i+len("/manifests/"):]
	case strings.Contains(p, "/blobs/uploads"):
		i := strings.LastIndex(p, "/blobs/uploads")
		name, d.kind, d.ref = p[:i], "upload", strings.TrimPrefix(p[i+len("/blobs/uploads"):], "/")
	case strings.Contains(p, "/blobs/"):
		i := strings.LastIndex(p, "/blobs/")
		name, d.kind, d.ref = p[:i], "blob", p[i+len("/blobs/"):]
	case strings.Contains(p, "/referrers/"):
		i := strings.LastIndex(p, "/referrers/")
		name, d.kind, d.ref = p[:i], "referrers", p[i+len("/referrers/"):]
	default:
		return d, false
	}
	if strings.Contains(d.ref, "/") {
		return d, false
	}
	d.repo, d.image, _ = strings.Cut(name, "/")
	if d.repo == "" || d.image == "" {
		return d, false
	}
	for _, comp := range strings.Split(d.image, "/") {
		if !imageComponentRe.MatchString(comp) {
			return d, false
		}
	}
	return d, true
}

// dockerRemote serves an image from a remote repository through the proxy:
// <host>/<repo>/<image> pulls <image> from the upstream registry (Docker Hub
// short names such as "alpine" mean library/alpine).
func (s *Service) dockerRemote(c *gin.Context, p *Principal, repo *models.Repository, d dockerPath) {
	var path string
	switch d.kind {
	case "tags":
		path = "v2/" + d.image + "/tags/list"
	case "manifest":
		path = "v2/" + d.image + "/manifests/" + d.ref
	case "blob":
		path = "v2/" + d.image + "/blobs/" + d.ref
	case "referrers":
		dockerError(c, http.StatusNotFound, "UNSUPPORTED", "the referrers API is not available for remote repositories; use the fallback tag")
		return
	default:
		dockerError(c, http.StatusMethodNotAllowed, "UNSUPPORTED", "a remote repository cannot be pushed to")
		return
	}
	if status, msg := s.serveRemote(c, p, repo, path, ""); status != 0 {
		dockerError(c, status, "UNAVAILABLE", msg)
	}
}

func dockerError(c *gin.Context, status int, code, message string) {
	c.Header("Docker-Distribution-API-Version", "registry/2.0")
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Basic realm="SecureStor Registry"`)
	}
	c.AbortWithStatusJSON(status, gin.H{"errors": []gin.H{{"code": code, "message": message}}})
}

// dockerCodes are the error codes for a request that is refused before it is looked at.
var dockerCodes = map[int]string{401: "UNAUTHORIZED", 403: "DENIED", 404: "NAME_UNKNOWN", 405: "UNSUPPORTED", 503: "UNAVAILABLE"}

func (s *Service) docker(c *gin.Context) {
	c.Header("Docker-Distribution-API-Version", "registry/2.0")
	d, ok := parseDockerPath(c.Param("path"))
	if !ok {
		dockerError(c, http.StatusNotFound, "NAME_INVALID", "use <host>/<repository>/<image>, with lowercase image names")
		return
	}
	if d.kind == "base" {
		if _, status, msg := s.authenticate(c.Request, false); status != 0 {
			dockerError(c, status, dockerCodes[status], msg)
			return
		}
		c.JSON(http.StatusOK, gin.H{})
		return
	}

	write := c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead
	p, repo, status, msg := s.access(c, d.repo, "docker", write)
	if status != 0 {
		dockerError(c, status, dockerCodes[status], msg)
		return
	}
	// Refused at the first layer, not after all of them were pushed
	if write && len(d.image) > validation.MaxArtifactName {
		dockerError(c, http.StatusBadRequest, "NAME_INVALID", fmt.Sprintf("the image name is longer than %d characters", validation.MaxArtifactName))
		return
	}

	if !write && IsRemote(repo) {
		s.dockerRemote(c, p, repo, d)
		return
	}
	if !write && localThenRemote(c, repo, func() { s.dockerLocal(c, p, repo, d) }, func(m *models.Repository) {
		c.Header("Docker-Distribution-API-Version", "registry/2.0")
		s.dockerRemote(c, p, m, d)
	}) {
		return
	}
	s.dockerLocal(c, p, repo, d)
}

// dockerLocal serves a hosted (or virtual) repository.
func (s *Service) dockerLocal(c *gin.Context, p *Principal, repo *models.Repository, d dockerPath) {
	switch d.kind {
	case "tags":
		if c.Request.Method != http.MethodGet {
			dockerError(c, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
			return
		}
		s.dockerTags(c, repo, d)
	case "manifest":
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead:
			s.dockerGetManifest(c, repo, d)
		case http.MethodPut:
			s.dockerPutManifest(c, p, repo, d)
		case http.MethodDelete:
			s.dockerDeleteManifest(c, p, repo, d)
		default:
			dockerError(c, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		}
	case "blob":
		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			dockerError(c, http.StatusMethodNotAllowed, "UNSUPPORTED", "blob deletion is not supported")
			return
		}
		s.dockerGetBlob(c, repo, d)
	case "referrers":
		if c.Request.Method != http.MethodGet {
			dockerError(c, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
			return
		}
		s.dockerReferrers(c, repo, d)
	case "upload":
		s.dockerUpload(c, repo, d)
	}
}

// --- blobs -----------------------------------------------------------------

func blobID(digest string) string { return "docker-blob-" + strings.TrimPrefix(digest, "sha256:") }
func manifestID(digest string) string {
	return "docker-manifest-" + strings.TrimPrefix(digest, "sha256:")
}

func sha256Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (s *Service) dockerGetBlob(c *gin.Context, repo *models.Repository, d dockerPath) {
	if !digestRe.MatchString(d.ref) {
		dockerError(c, http.StatusBadRequest, "DIGEST_INVALID", "only sha256 digests are supported")
		return
	}
	ctx := c.Request.Context()
	if c.Request.Method == http.MethodHead {
		// A push asks this and skips the upload if the layer is here: keep it
		if _, err := s.Backend.HoldBlobs(ctx, repo, []string{blobID(d.ref)}, false); err != nil {
			slog.WarnContext(ctx, "docker blob not held", "component", "registry", "repository_id", repo.ID, "digest", d.ref, "error", err)
		}
	}
	blob, err := s.openBlob(ctx, repo, blobID(d.ref))
	if errors.Is(err, ErrNotFound) {
		// Clients may fetch manifests through the blob endpoint
		blob, err = s.openBlob(ctx, repo, manifestID(d.ref))
	}
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			slog.ErrorContext(ctx, "docker blob open failed", "component", "registry", "repository_id", repo.ID, "reference", d.ref, "error", err)
		}
		dockerError(c, http.StatusNotFound, "BLOB_UNKNOWN", "blob unknown to registry")
		return
	}
	defer blob.Close()
	if c.Request.Method == http.MethodGet {
		if reason, blocked := s.blobBlocked(ctx, repo, d.ref); blocked {
			c.Header("X-SecureStor-Policy", "blocked")
			dockerError(c, http.StatusForbidden, "DENIED", "blocked by SecureStor security policy: "+reason)
			return
		}
	}
	// Streamed; Range requests let clients resume interrupted layer pulls
	c.Header("Docker-Content-Digest", d.ref)
	c.Header("ETag", `"`+d.ref+`"`)
	serveBlob(c, "", "application/octet-stream", blob)
}

// blobBlocked applies the download policy to a layer or config blob fetched
// by digest, so the layers of a blocked image cannot be pulled one by one.
// A blob is served if at least one image that uses it passes the policy (a
// shared base layer is not blocked because another image is), and blobs no
// pushed image uses yet are served (they are mid-push and unscanned). HEAD
// stays open: pushes use it to skip blobs the registry already has.
func (s *Service) blobBlocked(ctx context.Context, repo *models.Repository, digest string) (string, bool) {
	if s.Gate == nil {
		return "", false
	}
	images, err := s.Backend.ImagesUsingBlob(ctx, repo, digest)
	if err != nil {
		slog.ErrorContext(ctx, "download policy image lookup failed", "component", "registry", "repository_id", repo.ID, "digest", digest, "error", err)
		return "download policy could not be evaluated", true // fail closed
	}
	images = slices.DeleteFunc(images, func(a *models.Artifact) bool { return !pushedImage(a) })
	if len(images) == 0 {
		return "", false
	}
	reason := ""
	for _, a := range images {
		err := s.checkDownload(ctx, a)
		if err == nil {
			return "", false
		}
		if reason == "" {
			reason = fmt.Sprintf("layer of %s:%s: %v", a.Name, a.Version, err)
		}
	}
	return reason, true
}

// pushedImage reports whether a manifest push made the record.
func pushedImage(a *models.Artifact) bool { return a.Metadata["registry"] == "native" }

// foreignLayer reports whether clients fetch the layer from its URL (Windows
// base layers). Other layers are checked and scanned whether or not the
// manifest lists URLs for them.
func foreignLayer(d descriptor) bool {
	return len(d.URLs) > 0 && (strings.Contains(d.MediaType, ".foreign.") || strings.Contains(d.MediaType, ".nondistributable."))
}

type uploadSession struct {
	TenantID uuid.UUID `json:"tenant_id"`
	RepoID   uuid.UUID `json:"repository_id"`
	Image    string    `json:"image"`
	Created  time.Time `json:"created"`
	SHA1     string    `json:"sha1,omitempty"` // what the client says, if it does (Conan)
	// The one file the upload is for (Hugging Face)
	SHA256 string `json:"sha256,omitempty"`
	Size   int64  `json:"size,omitempty"`
}

func (s *Service) uploads() UploadStore {
	if s.Uploads != nil {
		return s.Uploads
	}
	return DirUploads{Dir: s.UploadDir}
}

func (s *Service) dockerUpload(c *gin.Context, repo *models.Repository, d dockerPath) {
	location := func(id string) string { return fmt.Sprintf("/v2/%s/%s/blobs/uploads/%s", d.repo, d.image, id) }

	if d.ref == "" {
		if c.Request.Method != http.MethodPost {
			dockerError(c, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
			return
		}
		// Monolithic upload: POST ...?digest=<d> with the whole blob as the body
		if digest := c.Query("digest"); digest != "" {
			// Monolithic upload: stage the body on disk, then verify and store it
			if err := os.MkdirAll(s.UploadDir, 0o700); err != nil {
				dockerError(c, http.StatusInternalServerError, "UNKNOWN", "cannot stage upload")
				return
			}
			f, err := os.CreateTemp(s.UploadDir, "mono-*.data")
			if err != nil {
				dockerError(c, http.StatusInternalServerError, "UNKNOWN", "cannot stage upload")
				return
			}
			defer os.Remove(f.Name())
			n, err := io.Copy(f, io.LimitReader(c.Request.Body, s.maxBlob()+1))
			f.Close()
			if err != nil {
				dockerError(c, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "failed to read upload body")
				return
			}
			if n > s.maxBlob() {
				dockerError(c, http.StatusRequestEntityTooLarge, "SIZE_INVALID", errTooLarge.Error())
				return
			}
			s.finishBlob(c, repo, d, digest, func() (io.ReadCloser, error) { return os.Open(f.Name()) })
			return
		}
		// Cross-repository mount is not supported: fall back to a normal upload (allowed by the spec)
		id := uuid.NewString()
		sess := uploadSession{TenantID: repo.TenantID, RepoID: repo.ID, Image: d.image, Created: time.Now()}
		if err := s.uploads().Create(c.Request.Context(), id, sess); err != nil {
			slog.ErrorContext(c.Request.Context(), "docker upload staging failed", "component", "registry", "repository_id", repo.ID, "error", err)
			dockerError(c, http.StatusInternalServerError, "UNKNOWN", "cannot stage upload")
			return
		}
		c.Header("Location", location(id))
		c.Header("Docker-Upload-UUID", id)
		c.Header("Range", "0-0")
		c.Status(http.StatusAccepted)
		return
	}

	// Existing session: the id must be a UUID created for this tenant, repository and image
	if _, err := uuid.Parse(d.ref); err != nil {
		dockerError(c, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload unknown")
		return
	}
	ctx := c.Request.Context()
	uploads := s.uploads()
	sess, size, err := uploads.Load(ctx, d.ref)
	if err != nil || sess.TenantID != repo.TenantID || sess.RepoID != repo.ID || sess.Image != d.image ||
		time.Since(sess.Created) > uploadSessionTTL {
		dockerError(c, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload unknown")
		return
	}
	rangeHeader := func(n int64) string {
		if n == 0 {
			return "0-0"
		}
		return fmt.Sprintf("0-%d", n-1)
	}
	cleanup := func() { uploads.Remove(context.WithoutCancel(ctx), d.ref) }

	switch c.Request.Method {
	case http.MethodGet:
		c.Header("Location", location(d.ref))
		c.Header("Range", rangeHeader(size))
		c.Header("Docker-Upload-UUID", d.ref)
		c.Status(http.StatusNoContent)
	case http.MethodDelete:
		cleanup()
		c.Status(http.StatusNoContent)
	case http.MethodPatch, http.MethodPut:
		if cr := c.GetHeader("Content-Range"); cr != "" && c.Request.Method == http.MethodPatch {
			start, _, _ := strings.Cut(strings.TrimPrefix(cr, "bytes="), "-")
			if n, err := strconv.ParseInt(strings.TrimSpace(start), 10, 64); err != nil || n != size {
				c.Header("Location", location(d.ref))
				c.Header("Range", rangeHeader(size))
				dockerError(c, http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", "chunk out of order")
				return
			}
		}
		n, err := uploads.Append(ctx, d.ref, sess, size, io.LimitReader(c.Request.Body, s.maxBlob()-size+1))
		if err != nil {
			dockerError(c, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "failed to read upload body")
			return
		}
		size += n
		if size > s.maxBlob() {
			cleanup()
			dockerError(c, http.StatusRequestEntityTooLarge, "SIZE_INVALID", errTooLarge.Error())
			return
		}
		if c.Request.Method == http.MethodPatch {
			c.Header("Location", location(d.ref))
			c.Header("Range", rangeHeader(size))
			c.Header("Docker-Upload-UUID", d.ref)
			c.Status(http.StatusAccepted)
			return
		}
		defer cleanup()
		s.finishBlob(c, repo, d, c.Query("digest"), func() (io.ReadCloser, error) { return uploads.Open(ctx, d.ref, sess) })
	default:
		dockerError(c, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
	}
}

// finishBlob verifies a staged upload against its digest and stores it. The
// upload is read twice (hash, then store) instead of being held in memory, and
// nothing is stored under a digest it does not match.
func (s *Service) finishBlob(c *gin.Context, repo *models.Repository, d dockerPath, digest string, open func() (io.ReadCloser, error)) {
	if !digestRe.MatchString(digest) {
		dockerError(c, http.StatusBadRequest, "DIGEST_INVALID", "a sha256 digest is required")
		return
	}
	f, err := open()
	if err != nil {
		dockerError(c, http.StatusInternalServerError, "UNKNOWN", "cannot read upload")
		return
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	f.Close()
	if err != nil {
		dockerError(c, http.StatusInternalServerError, "UNKNOWN", "cannot read upload")
		return
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != digest {
		dockerError(c, http.StatusBadRequest, "DIGEST_INVALID", "uploaded content does not match digest")
		return
	}
	ctx := c.Request.Context()
	if err := s.storeContent(ctx, repo, digest, open); err != nil {
		slog.ErrorContext(ctx, "docker blob store failed", "component", "registry", "repository_id", repo.ID, "digest", digest, "error", err)
		dockerError(c, http.StatusInternalServerError, "UNKNOWN", "failed to store blob")
		return
	}
	c.Header("Location", fmt.Sprintf("/v2/%s/%s/blobs/%s", d.repo, d.image, digest))
	c.Header("Docker-Content-Digest", digest)
	c.Status(http.StatusCreated)
}

// storeContent stores content under its digest, which the caller has checked, unless it is there.
func (s *Service) storeContent(ctx context.Context, repo *models.Repository, digest string, open func() (io.ReadCloser, error)) error {
	// Stored again if it was to be removed: the removal spares newer content
	held, err := s.Backend.HoldBlobs(ctx, repo, []string{blobID(digest)}, true)
	if err != nil {
		return fmt.Errorf("hold: %w", err)
	}
	if _, err := s.blobSize(ctx, repo, blobID(digest)); err == nil && len(held) == 0 {
		return nil
	}
	f, err := open()
	if err != nil {
		return err
	}
	defer f.Close()
	return s.putStream(ctx, repo, blobID(digest), f)
}

// --- manifests -------------------------------------------------------------

type descriptor struct {
	MediaType string            `json:"mediaType"`
	Digest    string            `json:"digest"`
	Size      int64             `json:"size"`
	URLs      []string          `json:"urls,omitempty"`
	Platform  map[string]string `json:"platform,omitempty"`

	Annotations  map[string]string `json:"annotations,omitempty"`
	ArtifactType string            `json:"artifactType,omitempty"`
}

type manifestDoc struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType"`
	Config        *descriptor       `json:"config"`
	Layers        []descriptor      `json:"layers"`
	Manifests     []descriptor      `json:"manifests"`
	Subject       *descriptor       `json:"subject,omitempty"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

func isIndex(mt string) bool { return mt == mtDockerList || mt == mtOCIIndex }

func (s *Service) dockerPutManifest(c *gin.Context, p *Principal, repo *models.Repository, d dockerPath) {
	ctx := c.Request.Context()
	if !tagRe.MatchString(d.ref) && !digestRe.MatchString(d.ref) {
		dockerError(c, http.StatusBadRequest, "TAG_INVALID", "invalid tag or digest")
		return
	}
	body, err := readLimited(c.Request.Body, maxManifestBytes)
	if err != nil {
		dockerError(c, http.StatusRequestEntityTooLarge, "MANIFEST_INVALID", "manifest too large")
		return
	}
	var m manifestDoc
	if err := json.Unmarshal(body, &m); err != nil || m.SchemaVersion != 2 {
		dockerError(c, http.StatusBadRequest, "MANIFEST_INVALID", "manifest must be schema version 2 JSON")
		return
	}
	mediaType := m.MediaType
	if mediaType == "" {
		mediaType = strings.TrimSpace(strings.Split(c.GetHeader("Content-Type"), ";")[0])
	}
	if mediaType == "" && m.Config != nil {
		mediaType = mtOCIManifest
	}
	if mediaType == "" && m.Manifests != nil {
		mediaType = mtOCIIndex
	}
	switch mediaType {
	case mtDockerManifest, mtOCIManifest, mtDockerList, mtOCIIndex:
	default:
		dockerError(c, http.StatusBadRequest, "MANIFEST_INVALID", "unsupported manifest media type "+mediaType)
		return
	}
	digest := sha256Digest(body)
	if digestRe.MatchString(d.ref) && d.ref != digest {
		dockerError(c, http.StatusBadRequest, "DIGEST_INVALID", "manifest digest does not match reference")
		return
	}

	// Every referenced blob or manifest must already be in this repository
	var layers, children []string
	if isIndex(mediaType) {
		for _, child := range m.Manifests {
			if !digestRe.MatchString(child.Digest) {
				dockerError(c, http.StatusBadRequest, "MANIFEST_INVALID", "invalid child manifest digest")
				return
			}
			if _, err := s.blobSize(ctx, repo, manifestID(child.Digest)); err != nil {
				dockerError(c, http.StatusBadRequest, "MANIFEST_BLOB_UNKNOWN", "unknown manifest "+child.Digest)
				return
			}
			children = append(children, child.Digest)
		}
	} else {
		if m.Config == nil {
			dockerError(c, http.StatusBadRequest, "MANIFEST_INVALID", "image manifest has no config")
			return
		}
		refs := append([]descriptor{*m.Config}, m.Layers...)
		for _, ref := range refs {
			if !digestRe.MatchString(ref.Digest) {
				dockerError(c, http.StatusBadRequest, "MANIFEST_INVALID", "invalid blob digest")
				return
			}
			if _, err := s.blobSize(ctx, repo, blobID(ref.Digest)); err != nil {
				if foreignLayer(ref) && errors.Is(err, ErrNotFound) {
					continue
				}
				dockerError(c, http.StatusBadRequest, "MANIFEST_BLOB_UNKNOWN", "blob unknown to registry: "+ref.Digest)
				return
			}
			layers = append(layers, ref.Digest)
		}
	}

	model, err := ociModelFormat(m)
	if err != nil {
		dockerError(c, http.StatusBadRequest, "MANIFEST_INVALID", err.Error())
		return
	}

	// A subject is an association rather than a content dependency. Its
	// manifest may be pushed later, so only validate its digest here.
	if m.Subject != nil && !digestRe.MatchString(m.Subject.Digest) {
		dockerError(c, http.StatusBadRequest, "MANIFEST_INVALID", "invalid subject digest")
		return
	}

	// Stored also if it exists: a deleted tag may have queued the removal of
	// that content, which leaves alone what was stored after it.
	_, err = s.Backend.HoldBlobs(ctx, repo, []string{manifestID(digest)}, true)
	if err == nil {
		err = s.putBlob(ctx, repo, manifestID(digest), body)
	}
	if err != nil {
		slog.ErrorContext(ctx, "docker manifest store failed", "component", "registry", "repository_id", repo.ID, "digest", digest, "error", err)
		dockerError(c, http.StatusInternalServerError, "UNKNOWN", "failed to store manifest")
		return
	}

	previous, _ := s.Backend.FindArtifact(ctx, repo, d.image, d.ref)
	meta := map[string]interface{}{
		"artifact_type":   "manifest",
		"manifest_digest": digest,
		"media_type":      mediaType,
		"image":           d.repo + "/" + d.image,
		"layer_digests":   layers,
	}
	if len(children) > 0 {
		meta["child_digests"] = children // the platform images of an index (stage views serve them with it)
	}
	if model != "" {
		meta[models.MetaOCIModel] = model
	}
	if m.Subject != nil {
		meta["subject_digest"] = m.Subject.Digest
	}
	a := s.newArtifact(p, repo, d.image, d.ref, int64(len(body)), digest, manifestID(digest), meta)
	if err := s.Backend.SaveArtifact(ctx, a); err != nil {
		if errors.Is(err, repository.ErrUnderLegalHold) {
			dockerError(c, http.StatusForbidden, "DENIED", "tag "+d.ref+" is under a legal hold and cannot be pointed at other content")
			return
		}
		if errors.Is(err, repository.ErrPromoted) {
			dockerError(c, http.StatusForbidden, "DENIED", "tag "+d.ref+" belongs to a promoted build and cannot be pointed at other content; push the image under a new tag")
			return
		}
		if released := repository.ReleaseViolation(err); released != nil {
			dockerError(c, http.StatusForbidden, "DENIED", "tag "+d.ref+" cannot be pointed at other content. "+released.Error())
			return
		}
		slog.ErrorContext(ctx, "docker manifest save failed", "component", "registry", "repository_id", repo.ID, "image", d.image, "reference", d.ref, "error", err)
		dockerError(c, http.StatusInternalServerError, "UNKNOWN", "failed to record manifest")
		return
	}
	// Another image's delete may have removed the manifest or a layer since
	// it was looked for above. From here on the record protects them.
	ids := []string{manifestID(digest)}
	for _, l := range layers {
		ids = append(ids, blobID(l))
	}
	if missing, err := s.missingBlob(ctx, repo, ids); err != nil {
		slog.ErrorContext(ctx, "docker image content not checked", "component", "registry", "repository_id", repo.ID, "image", d.image, "reference", d.ref, "error", err)
		dockerError(c, http.StatusInternalServerError, "UNKNOWN", "failed to check the image's content")
		return
	} else if missing != "" {
		dockerError(c, http.StatusBadRequest, "MANIFEST_BLOB_UNKNOWN", "blob unknown to registry: "+missing+" (removed during the push; push again)")
		return
	}
	s.audit(c, p, "registry.push", "docker", repo, a, true, "")
	if previous == nil || previous.Checksum != digest {
		s.scan(a)
	}

	c.Header("Location", fmt.Sprintf("/v2/%s/%s/manifests/%s", d.repo, d.image, digest))
	c.Header("Docker-Content-Digest", digest)
	if m.Subject != nil && s.referrersEnabled.Load() {
		c.Header("OCI-Subject", m.Subject.Digest)
	}
	c.Status(http.StatusCreated)
}

// missingBlob waits for removals of the blobs that are under way and returns
// the ID of one that is not stored, if any.
func (s *Service) missingBlob(ctx context.Context, repo *models.Repository, ids []string) (string, error) {
	if _, err := s.Backend.HoldBlobs(ctx, repo, ids, true); err != nil {
		return "", err
	}
	for _, id := range ids {
		if _, err := s.blobSize(ctx, repo, id); errors.Is(err, ErrNotFound) {
			return id, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", nil
}

// findManifest returns the artifact record for a tag or digest reference.
func (s *Service) findManifest(ctx context.Context, repo *models.Repository, image, ref string) (*models.Artifact, error) {
	// Files uploaded to the repository in other ways are not pushed images,
	// even with an image's name or checksum
	if a, err := s.Backend.FindArtifact(ctx, repo, image, ref); err == nil && pushedImage(a) {
		return a, nil
	}
	if !digestRe.MatchString(ref) {
		return nil, ErrNotFound
	}
	all, err := s.Backend.ListArtifacts(ctx, repo, image)
	if err != nil {
		return nil, err
	}
	for _, a := range all {
		if a.Checksum == ref && pushedImage(a) {
			return a, nil
		}
	}
	return nil, ErrNotFound
}

func (s *Service) dockerGetManifest(c *gin.Context, repo *models.Repository, d dockerPath) {
	ctx := c.Request.Context()
	a, err := s.findManifest(ctx, repo, d.image, d.ref)
	if err != nil {
		dockerError(c, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
		return
	}
	if err := s.checkDownload(ctx, a); err != nil {
		c.Header("X-SecureStor-Policy", "blocked")
		dockerError(c, http.StatusForbidden, "DENIED", "blocked by SecureStor security policy: "+err.Error())
		return
	}
	digest := a.Checksum
	if digestRe.MatchString(d.ref) {
		digest = d.ref
	}
	body, err := s.getBlob(ctx, repo, manifestID(digest))
	if err != nil {
		dockerError(c, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
		return
	}
	mediaType, _ := a.Metadata["media_type"].(string)
	if digest != a.Checksum { // child of an index: read its own media type
		var m manifestDoc
		if json.Unmarshal(body, &m) == nil && m.MediaType != "" {
			mediaType = m.MediaType
		}
	}
	if mediaType == "" {
		mediaType = mtOCIManifest
	}
	c.Header("Docker-Content-Digest", digest)
	c.Header("Content-Length", strconv.Itoa(len(body)))
	if c.Request.Method == http.MethodHead {
		c.Header("Content-Type", mediaType)
		c.Status(http.StatusOK)
		return
	}
	c.Data(http.StatusOK, mediaType, body)
}

func (s *Service) dockerDeleteManifest(c *gin.Context, p *Principal, repo *models.Repository, d dockerPath) {
	ctx := c.Request.Context()
	all, err := s.Backend.ListArtifacts(ctx, repo, d.image)
	if err != nil {
		dockerError(c, http.StatusInternalServerError, "UNKNOWN", "failed to list manifests")
		return
	}
	deleted := 0
	for _, a := range all {
		if a.Version == d.ref || (digestRe.MatchString(d.ref) && a.Checksum == d.ref) {
			if err := s.Backend.DeleteArtifact(ctx, a); err != nil {
				s.audit(c, p, "registry.delete", "docker", repo, a, false, err.Error())
				if errors.Is(err, repository.ErrUnderLegalHold) {
					dockerError(c, http.StatusForbidden, "DENIED", "the manifest is under a legal hold and cannot be deleted")
					return
				}
				if released := repository.ReleaseViolation(err); released != nil {
					dockerError(c, http.StatusForbidden, "DENIED", "the manifest cannot be deleted. "+released.Error())
					return
				}
				dockerError(c, http.StatusInternalServerError, "UNKNOWN", "failed to delete manifest")
				return
			}
			s.audit(c, p, "registry.delete", "docker", repo, a, true, "")
			deleted++
		}
	}
	if deleted == 0 {
		dockerError(c, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
		return
	}
	c.Status(http.StatusAccepted)
}

func (s *Service) dockerTags(c *gin.Context, repo *models.Repository, d dockerPath) {
	all, err := s.Backend.ListArtifacts(c.Request.Context(), repo, d.image)
	if err != nil {
		dockerError(c, http.StatusInternalServerError, "UNKNOWN", "failed to list tags")
		return
	}
	tags := []string{}
	for _, a := range all {
		if !digestRe.MatchString(a.Version) {
			tags = append(tags, a.Version)
		}
	}
	if len(tags) == 0 {
		dockerError(c, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
		return
	}
	c.JSON(http.StatusOK, gin.H{"name": d.repo + "/" + d.image, "tags": tags})
}

// --- scanning --------------------------------------------------------------

// ScanSource streams the plaintext to scan for natively stored artifacts into
// w: the decrypted file for npm and PyPI, and for Docker an OCI image-layout
// tar so the scanners see the image instead of its manifest (for a
// multi-platform index, the linux/amd64 image or the first one), or a tar of
// the files of an AI model. Layers are
// copied one at a time; nothing is held in memory but the manifests.
func (s *Service) ScanSource(ctx context.Context, a *models.Artifact, w io.Writer) (bool, error) {
	if a.Metadata["registry"] != "native" {
		return false, nil
	}
	repo := &models.Repository{ID: a.RepositoryID, TenantID: a.TenantID, Type: a.Type}
	if isHFCommit(a) {
		files, err := s.hfOpenTar(ctx, repo, a)
		if err != nil {
			return true, err
		}
		defer files.Close()
		_, err = io.Copy(w, files)
		return true, err
	}
	if a.Type != "docker" {
		blob, err := s.openArtifact(ctx, repo, a)
		if err != nil {
			return true, err
		}
		defer blob.Close()
		_, err = io.Copy(w, blob.Reader())
		return true, err
	}
	picked, err := s.manifestToScan(ctx, repo, a)
	if err != nil {
		return true, err
	}
	m, digest, mediaType, body := picked.doc, picked.digest, picked.mediaType, picked.body
	if format, err := ociModelFormat(m); err == nil && format != "" {
		return true, s.writeModelTar(ctx, repo, m, w)
	}

	tw := tar.NewWriter(w)
	var total int64
	entry := func(name string, size int64, src io.Reader) error {
		if total += size; total > maxScanImageBlobs*s.maxBlob() {
			return errTooLarge
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: size, Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
			return err
		}
		_, err := io.Copy(tw, src)
		return err
	}
	add := func(name string, data []byte) error { return entry(name, int64(len(data)), bytes.NewReader(data)) }
	index, _ := json.Marshal(map[string]interface{}{
		"schemaVersion": 2,
		"mediaType":     mtOCIIndex,
		"manifests":     []descriptor{{MediaType: mediaType, Digest: digest, Size: int64(len(body))}},
	})
	if err := add("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)); err != nil {
		return true, err
	}
	if err := add("index.json", index); err != nil {
		return true, err
	}
	if err := add("blobs/sha256/"+strings.TrimPrefix(digest, "sha256:"), body); err != nil {
		return true, err
	}
	// The `docker save` manifest too, as Docker 25+ writes it next to the OCI
	// layout: Trivy reads an image tar only in that form (an OCI layout it
	// reads only as a directory).
	blobPath := func(d string) string { return "blobs/sha256/" + strings.TrimPrefix(d, "sha256:") }
	saved := struct {
		Config   string
		RepoTags []string
		Layers   []string
	}{Config: blobPath(m.Config.Digest), RepoTags: []string{}}
	for _, l := range m.Layers {
		saved.Layers = append(saved.Layers, blobPath(l.Digest))
	}
	dockerManifest, _ := json.Marshal([]interface{}{saved})
	if err := add("manifest.json", dockerManifest); err != nil {
		return true, err
	}
	for _, ref := range append([]descriptor{*m.Config}, m.Layers...) {
		err := func() error {
			blob, err := s.openBlob(ctx, repo, blobID(ref.Digest))
			if foreignLayer(ref) && errors.Is(err, ErrNotFound) {
				return nil // not stored here
			}
			if err != nil {
				return fmt.Errorf("blob %s: %w", ref.Digest, err)
			}
			defer blob.Close()
			return entry("blobs/sha256/"+strings.TrimPrefix(ref.Digest, "sha256:"), blob.Size(), blob.Reader())
		}()
		if err != nil {
			return true, err
		}
	}
	return true, tw.Close()
}

// maxScanImageBlobs bounds the image archive built for scanning, in units of
// the per-blob upload limit (it is written to disk, not memory).
const maxScanImageBlobs = 8
