package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/gomodule"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/validation"
	"golang.org/x/mod/module"
)

// Go modules on /go/<repository>/, hosted or from proxy.golang.org: the GOPROXY protocol, and an upload for module zips,
// since the go command cannot publish.
//
//	~/.netrc: machine <host[:port]> login ci password <key_id>:<secret>
//	GOPROXY=https://<host>/go/<repository>,https://proxy.golang.org,direct
//	curl -u ci:<key_id>:<secret> -T mod.zip https://<host>/go/<repository>/<module>/@v/<version>.zip
//
// The go command asks the next proxy in the list only after a 404 or 410. A version the
// download policy blocks is therefore a 403: the build stops.

const goFormat = "go"

// RegisterGo mounts the Go module proxy protocol.
func (s *Service) RegisterGo(r gin.IRoutes) {
	r.Any("/go/:repo/*path", s.goModules)
}

func goError(c *gin.Context, status int, msg string) {
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Basic realm="SecureStor Go modules"`)
	}
	textError(c, status, msg)
}

func (s *Service) goModules(c *gin.Context) {
	repoName := c.Param("repo")
	rel := strings.TrimPrefix(c.Param("path"), "/")
	switch c.Request.Method {
	case http.MethodGet, http.MethodHead:
		s.goRead(c, repoName, rel)
	case http.MethodPut:
		s.goPublish(c, repoName, rel)
	default:
		c.Header("Allow", "GET, HEAD, PUT")
		goError(c, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// parseGoPath splits "<module>/@v/<version><ext>". Upper-case letters are written as "!"
// and the lower-case letter.
func parseGoPath(rel string) (modPath, version, ext string, ok bool) {
	escPath, file, found := strings.Cut(rel, "/@v/")
	if !found {
		return "", "", "", false
	}
	for _, e := range []string{".info", ".mod", ".zip"} {
		if escVersion, has := strings.CutSuffix(file, e); has {
			modPath, err := module.UnescapePath(escPath)
			if err != nil {
				return "", "", "", false
			}
			version, err := module.UnescapeVersion(escVersion)
			if err != nil {
				return "", "", "", false
			}
			return modPath, version, e, true
		}
	}
	return "", "", "", false
}

func (s *Service) goRead(c *gin.Context, repoName, rel string) {
	p, repo, status, msg := s.access(c, repoName, goFormat, false)
	if status != 0 {
		goError(c, status, msg)
		return
	}
	if s.goFromRemote(c, p, repo, rel) {
		return
	}
	if esc, ok := strings.CutSuffix(rel, "/@v/list"); ok {
		s.goVersions(c, repo, esc, false)
		return
	}
	if esc, ok := strings.CutSuffix(rel, "/@latest"); ok {
		s.goVersions(c, repo, esc, true)
		return
	}
	modPath, version, ext, ok := parseGoPath(rel)
	if !ok {
		goError(c, http.StatusNotFound, "not found")
		return
	}
	ctx := c.Request.Context()
	a, err := s.Backend.FindArtifact(ctx, repo, modPath, version)
	if errors.Is(err, ErrNotFound) {
		goError(c, http.StatusNotFound, "module "+modPath+"@"+version+" not found")
		return
	}
	if err != nil {
		// Not a 404, which would send the client to the next proxy
		slog.ErrorContext(ctx, "go module lookup failed", "component", "registry", "repository_id", repo.ID, "module", modPath, "version", version, "error", err)
		goError(c, http.StatusInternalServerError, "failed to look up the module")
		return
	}
	switch ext {
	case ".info":
		goInfo(c, a)
	case ".mod":
		goMod, _ := a.Metadata[gomodule.MetaGoMod].(string)
		if goMod == "" {
			goError(c, http.StatusInternalServerError, "the stored module has no go.mod")
			return
		}
		c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(goMod))
	case ".zip":
		s.goZip(c, repo, a)
	}
}

// goFromRemote answers a read from proxy.golang.org, if repo is a remote repository, or a virtual one
// with a remote member that does not host the module. It reports false if hosted modules answer.
func (s *Service) goFromRemote(c *gin.Context, p *Principal, repo *models.Repository, rel string) bool {
	ctx := c.Request.Context()
	esc, _, _ := strings.Cut(rel, "/@")
	if rest, ok := strings.CutPrefix(rel, "sumdb/"); ok {
		// Only for public modules: a question about another one would tell its name
		_, lookup, _ := strings.Cut(rest, "/lookup/")
		esc, _, _ = strings.Cut(lookup, "@")
	}
	m := remoteMember(ctx, repo)
	if IsRemote(repo) {
		m = repo
	} else if modPath, err := module.UnescapePath(esc); m != nil && err == nil {
		if m, err = s.goRemoteFor(ctx, repo, modPath); err != nil {
			slog.ErrorContext(ctx, "go module lookup failed", "component", "registry", "repository_id", repo.ID, "module", modPath, "error", err)
			goError(c, http.StatusInternalServerError, "failed to look up the module")
			return true
		}
	}
	if m == nil {
		return false
	}
	if status, msg := s.serveRemote(c, p, m, rel, "/go/"+repo.Name); status != 0 {
		goError(c, status, msg)
	}
	return true
}

// goRemoteFor is remoteFor for a module. A hosted module also keeps out public ones below its path: the
// go command asks for every folder of an import path, and a name such as example.com/ours/secret
// must not be sent out because only example.com/ours is hosted.
func (s *Service) goRemoteFor(ctx context.Context, repo *models.Repository, modPath string) (*models.Repository, error) {
	for name := modPath; ; name = path.Dir(name) {
		m, err := s.remoteFor(ctx, repo, name)
		if err != nil || m == nil || !strings.Contains(name, "/") {
			return m, err
		}
	}
}

func goInfo(c *gin.Context, a *models.Artifact) {
	info := struct {
		Version string
		Time    string `json:",omitempty"`
	}{Version: a.Version}
	if t, _ := a.Metadata[gomodule.MetaTime].(string); t != "" {
		info.Time = t
	} else if !a.UploadedAt.IsZero() {
		info.Time = a.UploadedAt.UTC().Format(time.RFC3339)
	}
	c.JSON(http.StatusOK, info)
}

// goVersions answers @v/list, or @latest.
func (s *Service) goVersions(c *gin.Context, repo *models.Repository, escPath string, latest bool) {
	modPath, err := module.UnescapePath(escPath)
	if err != nil {
		goError(c, http.StatusNotFound, "not found")
		return
	}
	ctx := c.Request.Context()
	all, err := s.Backend.ListArtifacts(ctx, repo, modPath)
	if err != nil {
		slog.ErrorContext(ctx, "go version list failed", "component", "registry", "repository_id", repo.ID, "module", modPath, "error", err)
		goError(c, http.StatusInternalServerError, "failed to list versions")
		return
	}
	if len(all) == 0 {
		goError(c, http.StatusNotFound, "module "+modPath+" not found")
		return
	}
	versions := make([]string, 0, len(all))
	for _, a := range all {
		versions = append(versions, a.Version)
	}
	c.Header("Cache-Control", "no-cache")
	if !latest {
		var b strings.Builder
		for _, v := range gomodule.Listed(versions) {
			b.WriteString(v + "\n")
		}
		c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(b.String()))
		return
	}
	best := gomodule.Latest(versions)
	for _, a := range all {
		if a.Version == best {
			goInfo(c, a)
			return
		}
	}
	goError(c, http.StatusNotFound, "module "+modPath+" has no versions")
}

func (s *Service) goZip(c *gin.Context, repo *models.Repository, a *models.Artifact) {
	ctx := c.Request.Context()
	if err := s.checkDownload(ctx, a); err != nil {
		c.Header("X-SecureStor-Policy", "blocked")
		goError(c, http.StatusForbidden, "blocked by SecureStor security policy: "+err.Error())
		return
	}
	blob, err := s.openArtifact(ctx, repo, a)
	if err != nil {
		slog.ErrorContext(ctx, "go module content not readable", "component", "registry", "repository_id", repo.ID, "module", a.Name, "version", a.Version, "error", err)
		goError(c, http.StatusInternalServerError, "failed to read the module")
		return
	}
	defer blob.Close()
	serveBlob(c, "module.zip", "application/zip", blob)
}

// goPublish stores the module zip sent as the body of PUT <module>/@v/<version>.zip.
func (s *Service) goPublish(c *gin.Context, repoName, rel string) {
	p, repo, status, msg := s.access(c, repoName, goFormat, true)
	if status != 0 {
		goError(c, status, msg)
		return
	}
	modPath, version, ext, ok := parseGoPath(rel)
	if !ok || ext != ".zip" {
		goError(c, http.StatusBadRequest, "publish with PUT <module>/@v/<version>.zip, with upper-case letters written as ! and the lower-case letter")
		return
	}
	if err := gomodule.CheckVersion(modPath, version); err != nil {
		goError(c, http.StatusBadRequest, err.Error())
		return
	}
	if err := validation.ArtifactFields(modPath, version, "", nil); err != nil {
		goError(c, http.StatusBadRequest, "invalid module: "+err.Error())
		return
	}
	ctx := c.Request.Context()
	exists := "module " + modPath + "@" + version + " already exists; versions are immutable"
	if existing, err := s.Backend.FindArtifact(ctx, repo, modPath, version); err == nil && existing != nil {
		goError(c, http.StatusConflict, exists)
		return
	}

	limit := min(s.maxBlob(), int64(gomodule.MaxZip))
	upload, err := tempFile("go-upload-*.zip")
	if err != nil {
		goError(c, http.StatusInternalServerError, "failed to store the upload")
		return
	}
	defer removeTemp(upload)
	size, err := io.Copy(upload, http.MaxBytesReader(c.Writer, c.Request.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			goError(c, http.StatusRequestEntityTooLarge, "the module zip is larger than the limit")
			return
		}
		goError(c, http.StatusBadRequest, "failed to read the upload")
		return
	}
	built, err := tempFile("go-module-*.zip")
	if err != nil {
		goError(c, http.StatusInternalServerError, "failed to store the upload")
		return
	}
	defer removeTemp(built)
	m, err := gomodule.Build(built, upload, size, modPath, version)
	if err != nil {
		goError(c, http.StatusBadRequest, "invalid module zip: "+err.Error())
		return
	}

	if _, err := built.Seek(0, io.SeekStart); err != nil {
		goError(c, http.StatusInternalServerError, "failed to read the module")
		return
	}
	h := sha256.New()
	counted := &countingReader{r: io.TeeReader(built, h)}
	storageID := "go-" + uuid.NewString()
	if err := s.putStream(ctx, repo, storageID, counted); err != nil {
		slog.ErrorContext(ctx, "go module store failed", "component", "registry", "repository_id", repo.ID, "module", modPath, "version", version, "error", err)
		goError(c, http.StatusInternalServerError, "failed to store the module")
		return
	}
	a := s.newArtifact(p, repo, modPath, version, counted.n, "sha256:"+hex.EncodeToString(h.Sum(nil)), storageID, m.Metadata(time.Now()))
	if err := s.publish(ctx, repo, a, storageID); err != nil {
		if errors.Is(err, repository.ErrSameFile) {
			goError(c, http.StatusForbidden, err.Error())
			return
		}
		if errors.Is(err, ErrExists) { // published by someone else since the check above
			goError(c, http.StatusConflict, exists)
			return
		}
		slog.ErrorContext(ctx, "go module save failed", "component", "registry", "repository_id", repo.ID, "module", modPath, "version", version, "error", err)
		goError(c, http.StatusInternalServerError, "failed to record the module")
		return
	}
	s.audit(c, p, "registry.push", goFormat, repo, a, true, "")
	s.scan(a)
	c.String(http.StatusCreated, "published, go.sum:\n%s %s %s\n%s %s/go.mod %s\n", modPath, version, m.Sum, modPath, version, m.GoModSum)
}

type countingReader struct {
	r io.Reader
	n int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.n += int64(n)
	return n, err
}

func tempFile(pattern string) (*os.File, error) { return os.CreateTemp("", pattern) }

func removeTemp(f *os.File) {
	f.Close()
	os.Remove(f.Name())
}
