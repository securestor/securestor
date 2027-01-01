package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/validation"
)

// PyPI on /pypi/<repository>/: PEP 503 simple index and the upload API used by twine.
//
//	pip install --index-url https://__token__:<key_id>%3A<secret>@<host>/pypi/<repository>/simple/ <pkg>
//	twine upload --repository-url https://<host>/pypi/<repository>/ -u __token__ -p <key_id>:<secret> dist/*

var (
	pypiSepRe     = regexp.MustCompile(`[-_.]+`)
	pypiProjectRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
)

// normalizePyPI implements the PEP 503 name normalization.
func normalizePyPI(name string) string {
	return strings.ToLower(pypiSepRe.ReplaceAllString(name, "-"))
}

func pypiFileAllowed(name string) bool {
	for _, ext := range []string{".whl", ".tar.gz", ".zip", ".tar.bz2"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// RegisterPyPI mounts the PyPI simple and upload APIs.
func (s *Service) RegisterPyPI(r gin.IRoutes) {
	r.Any("/pypi/:repo/*path", s.pypi)
}

func pypiError(c *gin.Context, status int, msg string) {
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Basic realm="SecureStor PyPI"`)
	}
	textError(c, status, msg)
}

func (s *Service) pypi(c *gin.Context) {
	repoName := c.Param("repo")
	segs := strings.Split(strings.Trim(c.Param("path"), "/"), "/")
	method := c.Request.Method

	if method == http.MethodGet || method == http.MethodHead {
		p, repo, status, msg := s.access(c, repoName, "pypi", false)
		if status != 0 {
			pypiError(c, status, msg)
			return
		}
		if IsRemote(repo) {
			s.pypiRemote(c, p, repo, repo.Name, segs)
			return
		}
		if localThenRemote(c, repo, func() { s.pypiLocal(c, repoName, segs, method) }, func(m *models.Repository) {
			s.pypiRemote(c, p, m, repo.Name, segs)
		}) {
			return
		}
	}
	s.pypiLocal(c, repoName, segs, method)
}

// pypiLocal serves a hosted (or virtual) PyPI repository.
func (s *Service) pypiLocal(c *gin.Context, repoName string, segs []string, method string) {
	switch {
	case method == http.MethodPost && (segs[0] == "" || segs[0] == "legacy"):
		s.pypiUpload(c, repoName)
	case (method == http.MethodGet || method == http.MethodHead) && segs[0] == "simple" && len(segs) == 1:
		s.pypiIndex(c, repoName)
	case (method == http.MethodGet || method == http.MethodHead) && segs[0] == "simple" && len(segs) == 2:
		s.pypiProject(c, repoName, segs[1])
	case (method == http.MethodGet || method == http.MethodHead) && segs[0] == "files" && len(segs) == 3:
		s.pypiFile(c, repoName, segs[1], segs[2])
	default:
		pypiError(c, http.StatusNotFound, "not found")
	}
}

// pypiRemote serves a remote PyPI repository from the proxy: project pages
// (/simple/<project>/) with file links rewritten to /pypi/<repo>/packages/...,
// and those files.
// mountName is the repository whose URL the rewritten links use (the virtual
// repository, when repo is its remote member).
func (s *Service) pypiRemote(c *gin.Context, p *Principal, repo *models.Repository, mountName string, segs []string) {
	var path string
	switch {
	case segs[0] == "simple" && len(segs) == 2 && segs[1] != "":
		path = "simple/" + segs[1] + "/"
	case segs[0] == "simple":
		pypiError(c, http.StatusNotFound, "a remote repository has no project list; install packages by name")
		return
	case segs[0] == "packages" && len(segs) > 1:
		path = strings.Join(segs, "/")
	default:
		pypiError(c, http.StatusNotFound, "not found")
		return
	}
	if status, msg := s.serveRemote(c, p, repo, path, "/pypi/"+mountName); status != 0 {
		pypiError(c, status, msg)
	}
}

func writeHTML(c *gin.Context, title string, links []string) {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html><head><meta name=\"pypi:repository-version\" content=\"1.0\"><title>")
	b.WriteString(html.EscapeString(title))
	b.WriteString("</title></head><body><h1>")
	b.WriteString(html.EscapeString(title))
	b.WriteString("</h1>\n")
	for _, l := range links {
		b.WriteString(l)
		b.WriteString("<br/>\n")
	}
	b.WriteString("</body></html>\n")
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(b.String()))
}

func (s *Service) pypiIndex(c *gin.Context, repoName string) {
	_, repo, status, msg := s.access(c, repoName, "pypi", false)
	if status != 0 {
		pypiError(c, status, msg)
		return
	}
	names, err := s.Backend.ListNames(c.Request.Context(), repo, "")
	if err != nil {
		pypiError(c, http.StatusInternalServerError, "failed to list projects")
		return
	}
	links := make([]string, 0, len(names))
	for _, n := range names {
		links = append(links, fmt.Sprintf(`<a href="/pypi/%s/simple/%s/">%s</a>`,
			html.EscapeString(repoName), html.EscapeString(n), html.EscapeString(n)))
	}
	writeHTML(c, "Simple index", links)
}

func (s *Service) pypiProject(c *gin.Context, repoName, project string) {
	_, repo, status, msg := s.access(c, repoName, "pypi", false)
	if status != 0 {
		pypiError(c, status, msg)
		return
	}
	norm := normalizePyPI(project)
	if norm != project {
		c.Redirect(http.StatusMovedPermanently, "/pypi/"+repoName+"/simple/"+norm+"/")
		return
	}
	files, err := s.Backend.ListArtifacts(c.Request.Context(), repo, norm)
	if err != nil {
		pypiError(c, http.StatusInternalServerError, "failed to list files")
		return
	}
	if len(files) == 0 {
		pypiError(c, http.StatusNotFound, "project not found")
		return
	}
	links := make([]string, 0, len(files))
	for _, a := range files {
		href := fmt.Sprintf("/pypi/%s/files/%s/%s#sha256=%s", repoName, norm, a.Version, strings.TrimPrefix(a.Checksum, "sha256:"))
		attr := ""
		if rp, _ := a.Metadata["requires_python"].(string); rp != "" {
			attr = fmt.Sprintf(` data-requires-python="%s"`, html.EscapeString(rp))
		}
		links = append(links, fmt.Sprintf(`<a href="%s"%s>%s</a>`, html.EscapeString(href), attr, html.EscapeString(a.Version)))
	}
	writeHTML(c, "Links for "+norm, links)
}

func (s *Service) pypiFile(c *gin.Context, repoName, project, file string) {
	_, repo, status, msg := s.access(c, repoName, "pypi", false)
	if status != 0 {
		pypiError(c, status, msg)
		return
	}
	if !safeFileName(file) {
		pypiError(c, http.StatusNotFound, "file not found")
		return
	}
	ctx := c.Request.Context()
	a, err := s.Backend.FindArtifact(ctx, repo, normalizePyPI(project), file)
	if err != nil {
		pypiError(c, http.StatusNotFound, "file not found")
		return
	}
	if err := s.checkDownload(ctx, a); err != nil {
		c.Header("X-SecureStor-Policy", "blocked")
		pypiError(c, http.StatusForbidden, "blocked by SecureStor security policy: "+err.Error())
		return
	}
	blob, err := s.openArtifact(ctx, repo, a)
	if err != nil {
		pypiError(c, http.StatusNotFound, "file not found")
		return
	}
	defer blob.Close()
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, file))
	serveBlob(c, file, "application/octet-stream", blob)
}

// pypiUpload implements the legacy upload API (`:action=file_upload`) that twine uses.
func (s *Service) pypiUpload(c *gin.Context, repoName string) {
	p, repo, status, msg := s.access(c, repoName, "pypi", true)
	if status != 0 {
		pypiError(c, status, msg)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, s.maxBlob()+(4<<20))
	// Keep 1 MiB in memory; the distribution file is spooled to disk
	if err := c.Request.ParseMultipartForm(1 << 20); err != nil {
		pypiError(c, http.StatusBadRequest, "invalid upload form or file too large")
		return
	}
	if c.Request.FormValue(":action") != "file_upload" {
		pypiError(c, http.StatusBadRequest, "unsupported :action")
		return
	}
	name, version := c.Request.FormValue("name"), c.Request.FormValue("version")
	if !pypiProjectRe.MatchString(name) || !pypiVersionRe.MatchString(version) || len(version) > 128 {
		pypiError(c, http.StatusBadRequest, "invalid name or version")
		return
	}
	file, header, err := c.Request.FormFile("content")
	if err != nil {
		pypiError(c, http.StatusBadRequest, "missing file content")
		return
	}
	defer file.Close()
	filename := header.Filename
	project := normalizePyPI(name)
	if !safeFileName(filename) || !pypiFileAllowed(filename) || !strings.HasPrefix(normalizePyPI(filename), project+"-") {
		pypiError(c, http.StatusBadRequest, "invalid distribution file name "+filename)
		return
	}
	if len(filename) > validation.MaxArtifactVersion {
		pypiError(c, http.StatusBadRequest, fmt.Sprintf("the file name is longer than %d characters", validation.MaxArtifactVersion))
		return
	}
	if !pypiFileMatches(filename, project, version) {
		pypiError(c, http.StatusBadRequest, "file name "+filename+" does not match "+name+" "+version)
		return
	}
	// Hash the spooled file first (the digest is checked before storing), then stream it
	h := sha256.New()
	size, err := io.Copy(h, io.LimitReader(file, s.maxBlob()+1))
	if err != nil || size == 0 || size > s.maxBlob() {
		pypiError(c, http.StatusBadRequest, "file is empty or too large")
		return
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		pypiError(c, http.StatusInternalServerError, "failed to read upload")
		return
	}
	hexSum := hex.EncodeToString(h.Sum(nil))
	if d := strings.ToLower(c.Request.FormValue("sha256_digest")); d != "" && d != hexSum {
		pypiError(c, http.StatusBadRequest, "sha256_digest does not match the uploaded file")
		return
	}

	if err := checkPythonFile(file, size, filename); err != nil {
		pypiError(c, http.StatusBadRequest, "invalid distribution file: "+err.Error())
		return
	}

	ctx := c.Request.Context()
	if existing, err := s.Backend.FindArtifact(ctx, repo, project, filename); err == nil && existing != nil {
		pypiError(c, http.StatusConflict, "File already exists")
		return
	}
	storageID := "pypi-" + uuid.NewString()
	if err := s.putStream(ctx, repo, storageID, io.LimitReader(file, size)); err != nil {
		slog.ErrorContext(ctx, "pypi file store failed", "component", "registry", "repository_id", repo.ID, "filename", filename, "error", err)
		pypiError(c, http.StatusInternalServerError, "failed to store file")
		return
	}
	meta := map[string]interface{}{
		"pypi_project":      name,
		"pypi_version":      version,
		"original_filename": filename,
		"filetype":          c.Request.FormValue("filetype"),
		"requires_python":   c.Request.FormValue("requires_python"),
		"summary":           c.Request.FormValue("summary"),
	}
	// One artifact per distribution file: name = project, version = file name
	a := s.newArtifact(p, repo, project, filename, size, "sha256:"+hexSum, storageID, meta)
	if err := s.publish(ctx, repo, a, storageID); err != nil {
		if errors.Is(err, repository.ErrSameFile) {
			pypiError(c, http.StatusForbidden, err.Error())
			return
		}
		if errors.Is(err, ErrExists) { // published by someone else since the check above
			pypiError(c, http.StatusConflict, "File already exists")
			return
		}
		slog.ErrorContext(ctx, "pypi artifact save failed", "component", "registry", "repository_id", repo.ID, "filename", filename, "error", err)
		pypiError(c, http.StatusInternalServerError, "failed to record file")
		return
	}
	s.audit(c, p, "registry.push", "pypi", repo, a, true, "")
	s.scan(a)
	c.String(http.StatusOK, "OK\n")
}
