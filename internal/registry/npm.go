package registry

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/validation"
)

// npm registry API on /npm/<repository>/.
//
//	npm config set registry https://<host>/npm/<repository>/
//	npm config set //<host>/npm/<repository>/:_authToken <key_id>:<secret>

var (
	npmNameRe    = regexp.MustCompile(`^(@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$`)
	npmVersionRe = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)` + // semver.org
		`(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
)

// RegisterNPM mounts the npm registry API.
func (s *Service) RegisterNPM(r gin.IRoutes) {
	r.Any("/npm/:repo/*path", s.npm)
}

func npmError(c *gin.Context, status int, msg string) {
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Bearer realm="SecureStor npm"`)
	}
	c.AbortWithStatusJSON(status, gin.H{"error": msg})
}

// splitNPMPath returns the package name and the remaining path segments.
func splitNPMPath(p string) (string, []string) {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	if len(segs) == 0 || segs[0] == "" {
		return "", nil
	}
	if strings.HasPrefix(segs[0], "@") {
		if len(segs) < 2 {
			return "", nil
		}
		return segs[0] + "/" + segs[1], segs[2:]
	}
	return segs[0], segs[1:]
}

func (s *Service) npm(c *gin.Context) {
	repoName, path := c.Param("repo"), c.Param("path")
	method := c.Request.Method

	// A remote repository serves packuments and tarballs from the proxy;
	// tarball links in packuments are rewritten to /npm/<repo>/...
	if method == http.MethodGet || method == http.MethodHead {
		p, repo, status, msg := s.access(c, repoName, "npm", false)
		if status != 0 {
			npmError(c, status, msg)
			return
		}
		if IsRemote(repo) {
			if status, msg := s.serveRemote(c, p, repo, strings.TrimPrefix(path, "/"), "/npm/"+repo.Name); status != 0 {
				npmError(c, status, msg)
			}
			return
		}
		// A virtual repository answers from its hosted members, then its
		// remote member; links stay under the virtual repository's URL.
		if localThenRemote(c, repo, func() { s.npmLocal(c, repoName, path, method) }, func(m *models.Repository) {
			if status, msg := s.serveRemote(c, p, m, strings.TrimPrefix(path, "/"), "/npm/"+repo.Name); status != 0 {
				npmError(c, status, msg)
			}
		}) {
			return
		}
	}
	s.npmLocal(c, repoName, path, method)
}

// npmLocal serves a hosted (or virtual) npm repository.
func (s *Service) npmLocal(c *gin.Context, repoName, path, method string) {
	switch {
	case path == "/-/ping" || path == "/-/ping/":
		c.JSON(http.StatusOK, gin.H{})
		return
	case strings.HasPrefix(path, "/-/user/org.couchdb.user:"):
		s.npmLogin(c)
		return
	case path == "/-/whoami":
		p, status, msg := s.authenticate(c.Request, false)
		if status != 0 {
			npmError(c, status, msg)
			return
		}
		c.JSON(http.StatusOK, gin.H{"username": p.Username})
		return
	case path == "/-/v1/search":
		s.npmSearch(c, repoName)
		return
	}

	pkg, rest := splitNPMPath(path)
	if pkg == "" || len(pkg) > 214 || !npmNameRe.MatchString(pkg) {
		npmError(c, http.StatusBadRequest, "invalid package name")
		return
	}

	switch {
	case len(rest) == 0 && method == http.MethodGet:
		s.npmPackument(c, repoName, pkg)
	case len(rest) == 0 && method == http.MethodPut:
		s.npmPublish(c, repoName, pkg)
	case len(rest) == 2 && rest[0] == "-" && (method == http.MethodGet || method == http.MethodHead):
		s.npmTarball(c, repoName, pkg, rest[1])
	default:
		npmError(c, http.StatusMethodNotAllowed, "operation not supported by this registry (unpublish and dist-tag edits are disabled)")
	}
}

// npmLogin supports `npm login`: the password must be a SecureStor API key,
// which npm then stores as its auth token.
func (s *Service) npmLogin(c *gin.Context) {
	var body struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if c.Request.Method != http.MethodPut || json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)).Decode(&body) != nil {
		npmError(c, http.StatusBadRequest, "invalid login request")
		return
	}
	if !strings.Contains(body.Password, ":") {
		npmError(c, http.StatusUnauthorized, "use a SecureStor API key (<key_id>:<secret>) as the password")
		return
	}
	req := c.Request.Clone(c.Request.Context())
	req.Header.Set("Authorization", "Bearer "+body.Password)
	if _, status, msg := s.authenticate(req, false); status != 0 {
		if status == http.StatusUnauthorized {
			msg = "invalid API key"
		}
		npmError(c, status, msg)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"ok": true, "id": "org.couchdb.user:" + body.Name, "token": body.Password})
}

func npmTarballName(pkg, version string) string {
	base := pkg
	if i := strings.LastIndex(pkg, "/"); i >= 0 {
		base = pkg[i+1:]
	}
	return base + "-" + version + ".tgz"
}

func metaStrings(v interface{}) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []interface{}:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (s *Service) npmPackument(c *gin.Context, repoName, pkg string) {
	_, repo, status, msg := s.access(c, repoName, "npm", false)
	if status != 0 {
		npmError(c, status, msg)
		return
	}
	all, err := s.Backend.ListArtifacts(c.Request.Context(), repo, pkg)
	if err != nil {
		npmError(c, http.StatusInternalServerError, "failed to read package")
		return
	}
	if len(all) == 0 {
		npmError(c, http.StatusNotFound, "package not found")
		return
	}
	base := externalBase(c) + "/npm/" + repoName + "/" + pkg + "/-/"
	versions := map[string]interface{}{}
	times := map[string]string{}
	tags := map[string]string{}
	for _, a := range all {
		manifest, _ := a.Metadata["npm_manifest"].(map[string]interface{})
		if manifest == nil {
			manifest = map[string]interface{}{"name": pkg, "version": a.Version}
		}
		manifest["dist"] = map[string]interface{}{
			"tarball":   base + npmTarballName(pkg, a.Version),
			"shasum":    a.Metadata["npm_shasum"],
			"integrity": a.Metadata["npm_integrity"],
		}
		versions[a.Version] = manifest
		times[a.Version] = a.UploadedAt.UTC().Format(time.RFC3339)
		for _, t := range metaStrings(a.Metadata["npm_dist_tags"]) {
			tags[t] = a.Version
		}
	}
	if _, ok := tags["latest"]; !ok {
		tags["latest"] = all[len(all)-1].Version
	}
	times["created"] = all[0].UploadedAt.UTC().Format(time.RFC3339)
	times["modified"] = all[len(all)-1].UploadedAt.UTC().Format(time.RFC3339)
	c.JSON(http.StatusOK, gin.H{"_id": pkg, "name": pkg, "dist-tags": tags, "versions": versions, "time": times})
}

// maxNPM caps an npm tarball: npm sends it inside a JSON document, which has to
// be held in memory.
func (s *Service) maxNPM() int64 { return min(s.maxBlob(), 256<<20) }

func (s *Service) npmPublish(c *gin.Context, repoName, pkg string) {
	p, repo, status, msg := s.access(c, repoName, "npm", true)
	if status != 0 {
		npmError(c, status, msg)
		return
	}
	ctx := c.Request.Context()
	raw, err := readLimited(c.Request.Body, s.maxNPM()*4/3+(1<<20))
	if err != nil {
		npmError(c, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	var body struct {
		Name        string                            `json:"name"`
		DistTags    map[string]string                 `json:"dist-tags"`
		Versions    map[string]map[string]interface{} `json:"versions"`
		Attachments map[string]struct {
			Data   string `json:"data"`
			Length int64  `json:"length"`
		} `json:"_attachments"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		npmError(c, http.StatusBadRequest, "invalid publish document")
		return
	}
	if body.Name != pkg {
		npmError(c, http.StatusBadRequest, "package name does not match URL")
		return
	}
	if len(body.Versions) != 1 || len(body.Attachments) != 1 {
		npmError(c, http.StatusBadRequest, "publish exactly one version with its tarball")
		return
	}
	var version string
	var manifest map[string]interface{}
	for v, m := range body.Versions {
		version, manifest = v, m
	}
	if !npmVersionRe.MatchString(version) || len(version) > validation.MaxArtifactVersion {
		npmError(c, http.StatusBadRequest, "invalid version")
		return
	}
	if manifest == nil {
		npmError(c, http.StatusBadRequest, "the version has no manifest")
		return
	}
	if name, _ := manifest["name"].(string); name != "" && name != pkg {
		npmError(c, http.StatusBadRequest, "version manifest name does not match package")
		return
	}
	if v, _ := manifest["version"].(string); v != "" && v != version {
		npmError(c, http.StatusBadRequest, "version manifest version does not match")
		return
	}
	if existing, err := s.Backend.FindArtifact(ctx, repo, pkg, version); err == nil && existing != nil {
		npmError(c, http.StatusForbidden, "cannot publish over the previously published version "+version)
		return
	}
	var tarball []byte
	for _, att := range body.Attachments {
		if tarball, err = base64.StdEncoding.DecodeString(att.Data); err != nil {
			npmError(c, http.StatusBadRequest, "attachment is not valid base64")
			return
		}
		if att.Length > 0 && att.Length != int64(len(tarball)) {
			npmError(c, http.StatusBadRequest, "attachment length mismatch")
			return
		}
	}
	if len(tarball) == 0 || int64(len(tarball)) > s.maxNPM() {
		npmError(c, http.StatusBadRequest, "tarball is empty or too large")
		return
	}
	if err := checkNPMTarball(bytes.NewReader(tarball)); err != nil {
		npmError(c, http.StatusBadRequest, err.Error())
		return
	}

	sha1sum := sha1.Sum(tarball)
	sha512sum := sha512.Sum512(tarball)
	sha256sum := sha256.Sum256(tarball)
	shasum := hex.EncodeToString(sha1sum[:])
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(sha512sum[:])
	if dist, ok := manifest["dist"].(map[string]interface{}); ok {
		if v, _ := dist["shasum"].(string); v != "" && v != shasum {
			npmError(c, http.StatusBadRequest, "tarball shasum does not match")
			return
		}
		if v, _ := dist["integrity"].(string); strings.HasPrefix(v, "sha512-") && v != integrity {
			npmError(c, http.StatusBadRequest, "tarball integrity does not match")
			return
		}
	}
	delete(manifest, "dist")
	delete(manifest, "_id")

	storageID := "npm-" + uuid.NewString()
	if err := s.putBlob(ctx, repo, storageID, tarball); err != nil {
		slog.ErrorContext(ctx, "npm tarball store failed", "component", "registry", "repository_id", repo.ID, "package", pkg, "version", version, "error", err)
		npmError(c, http.StatusInternalServerError, "failed to store tarball")
		return
	}

	var newTags []string
	for tag, v := range body.DistTags {
		if v == version {
			newTags = append(newTags, tag)
		}
	}
	if len(body.DistTags) == 0 {
		newTags = []string{"latest"}
	}
	sort.Strings(newTags)

	a := s.newArtifact(p, repo, pkg, version, int64(len(tarball)), "sha256:"+hex.EncodeToString(sha256sum[:]), storageID, map[string]interface{}{
		"npm_manifest":      manifest,
		"npm_shasum":        shasum,
		"npm_integrity":     integrity,
		"npm_dist_tags":     newTags,
		"original_filename": npmTarballName(pkg, version),
	})
	if err := s.publish(ctx, repo, a, storageID); err != nil {
		if errors.Is(err, repository.ErrSameFile) {
			npmError(c, http.StatusForbidden, err.Error())
			return
		}
		if errors.Is(err, ErrExists) { // published by someone else since the check above
			npmError(c, http.StatusForbidden, "cannot publish over the previously published version "+version)
			return
		}
		slog.ErrorContext(ctx, "npm artifact save failed", "component", "registry", "repository_id", repo.ID, "package", pkg, "version", version, "error", err)
		npmError(c, http.StatusInternalServerError, "failed to record package")
		return
	}

	// Move dist-tags off older versions
	if len(newTags) > 0 {
		if all, err := s.Backend.ListArtifacts(ctx, repo, pkg); err == nil {
			for _, other := range all {
				if other.Version == version {
					continue
				}
				old := metaStrings(other.Metadata["npm_dist_tags"])
				kept := make([]string, 0, len(old))
				for _, t := range old {
					if !containsString(newTags, t) {
						kept = append(kept, t)
					}
				}
				if len(kept) != len(old) {
					other.Metadata["npm_dist_tags"] = kept
					if err := s.Backend.SaveArtifact(ctx, other); err != nil {
						slog.WarnContext(ctx, "npm dist-tag update failed", "component", "registry", "repository_id", repo.ID, "package", pkg, "version", other.Version, "error", err)
					}
				}
			}
		}
	}

	s.audit(c, p, "registry.push", "npm", repo, a, true, "")
	s.scan(a)
	c.JSON(http.StatusCreated, gin.H{"ok": true, "id": pkg})
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Service) npmTarball(c *gin.Context, repoName, pkg, file string) {
	_, repo, status, msg := s.access(c, repoName, "npm", false)
	if status != 0 {
		npmError(c, status, msg)
		return
	}
	prefix := strings.TrimSuffix(npmTarballName(pkg, ""), ".tgz") // "<base>-"
	if !strings.HasPrefix(file, prefix) || !strings.HasSuffix(file, ".tgz") {
		npmError(c, http.StatusNotFound, "tarball not found")
		return
	}
	version := strings.TrimSuffix(strings.TrimPrefix(file, prefix), ".tgz")
	ctx := c.Request.Context()
	a, err := s.Backend.FindArtifact(ctx, repo, pkg, version)
	if err != nil {
		npmError(c, http.StatusNotFound, "tarball not found")
		return
	}
	if err := s.checkDownload(ctx, a); err != nil {
		c.Header("X-SecureStor-Policy", "blocked")
		npmError(c, http.StatusForbidden, "blocked by SecureStor security policy: "+err.Error())
		return
	}
	blob, err := s.openArtifact(ctx, repo, a)
	if err != nil {
		npmError(c, http.StatusNotFound, "tarball not found")
		return
	}
	defer blob.Close()
	serveBlob(c, file, "application/octet-stream", blob)
}

func (s *Service) npmSearch(c *gin.Context, repoName string) {
	_, repo, status, msg := s.access(c, repoName, "npm", false)
	if status != 0 {
		npmError(c, status, msg)
		return
	}
	text := strings.ToLower(c.Query("text"))
	names, err := s.Backend.ListNames(c.Request.Context(), repo, "")
	if err != nil {
		npmError(c, http.StatusInternalServerError, "search failed")
		return
	}
	objects := []gin.H{}
	for _, n := range names {
		if text == "" || strings.Contains(n, text) {
			objects = append(objects, gin.H{"package": gin.H{"name": n}})
		}
	}
	c.JSON(http.StatusOK, gin.H{"objects": objects, "total": len(objects), "time": time.Now().UTC().Format(time.RFC3339)})
}
