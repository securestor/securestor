package registry

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- the checksum Conan sends with each file
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/conan"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/validation"
)

// Conan 2 packages (C and C++) on /conan/<repository>/:
//
//	conan remote add <name> https://<host>/conan/<repository>
//	conan remote login <name> ci       (the password is the API key, <key_id>:<secret>)
//	conan upload "zlib/1.3.1" -r <name>
//
// A recipe has revisions, and each has packages (binaries for one platform and set of options)
// with revisions of their own. A revision is one artifact, named by the package, with the rest of
// Conan's reference as the version:
//
//	1.3.1#<recipe revision>                                          a recipe
//	1.3.1#<recipe revision>:<package id>#<package revision>          a package
//
// Its files are stored together, as one tar file, so that they are scanned, kept and deleted
// together. Conan sends one file per request, the manifest after all others: until it comes, the
// files wait where unfinished Docker uploads do.

const (
	conanFormat = "conan"
	conanFiles  = "conan_files" // []conanFile
	conanTime   = "conan_time"  // when the revision was published: the newest is the latest
	conanInfo   = "conan_info"  // conaninfo.txt of a package: its settings and options

	conanMaxText          = 4 << 20 // manifest, recipe and conaninfo.txt
	conanMaxInfo          = 256 << 10
	conanMaxMetadataFile  = 64 << 20
	conanMaxMetadataFiles = 100
)

var (
	conanArchiveRe = regexp.MustCompile(`^conan_(export|sources|package)\.(tgz|txz|tzst)$`)
	sha1HexRe      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// The attributes of a recipe when they are plain text
	conanLicenseRe     = regexp.MustCompile(`(?m)^[ \t]+license[ \t]*=[ \t]*["']([^"'\n]{1,100})["']`)
	conanDescriptionRe = regexp.MustCompile(`(?m)^[ \t]+description[ \t]*=[ \t]*["']([^"'\n]{1,500})["'][ \t]*$`)
)

// conanFile is a file of a revision and where it is in the stored tar.
type conanFile struct {
	Name   string `json:"name"`
	Offset int64  `json:"offset"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// conanTarget is what a URL names. Without PackageID it is a recipe.
type conanTarget struct {
	ref             conan.Ref
	revision        string
	packageID       string
	packageRevision string
}

func (t conanTarget) version() string {
	v := t.ref.FullVersion() + "#" + t.revision
	if t.packageID != "" {
		v += ":" + t.packageID + "#" + t.packageRevision
	}
	return v
}

// RegisterConan mounts the Conan registry.
func (s *Service) RegisterConan(r gin.IRoutes) {
	r.Any("/conan/:repo/*path", s.conan)
}

// conanError answers in plain text, which Conan shows to its user.
func conanError(c *gin.Context, status int, msg string) {
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Basic realm="SecureStor Conan"`)
	}
	textError(c, status, msg)
}

func (s *Service) conanFailed(c *gin.Context, repo *models.Repository, t conanTarget, what string, err error) {
	slog.ErrorContext(c.Request.Context(), "conan request failed", "component", "registry", "repository_id", repo.ID,
		"package", strings.ReplaceAll(t.ref.String(), "\n", ""), "step", what, "error", err)
	conanError(c, http.StatusInternalServerError, "failed to "+what)
}

func (s *Service) conan(c *gin.Context) {
	repoName, method := c.Param("repo"), c.Request.Method
	rel := strings.Trim(c.Param("path"), "/")
	if rel == "v2/users/authenticate" {
		s.conanLogin(c)
		return
	}
	read := method == http.MethodGet || method == http.MethodHead
	p, repo, status, msg := s.access(c, repoName, conanFormat, !read)
	if status != 0 {
		conanError(c, status, msg)
		return
	}
	switch rel {
	case "v1/ping", "v2/ping":
		c.Header("X-Conan-Server-Capabilities", "revisions")
		c.Status(http.StatusOK)
		return
	case "v2/users/check_credentials":
		c.String(http.StatusOK, p.Username)
		return
	case "v2/conans/search":
		// By name, for a version range, or with wildcards
		name, _, _ := strings.Cut(strings.TrimSuffix(c.Query("q"), "*"), "/")
		if strings.ContainsAny(name, "*?") || name == "" {
			if !IsRemote(repo) {
				s.conanSearch(c, repo)
				return
			}
		}
		if !s.conanFromRemote(c, p, repo, name, rel) {
			s.conanSearch(c, repo)
		}
		return
	}
	segs := strings.Split(rel, "/")
	if len(segs) < 6 || segs[0] != "v2" || segs[1] != "conans" {
		conanError(c, http.StatusNotFound, "not found")
		return
	}
	ref, ok := conan.NewRef(segs[2], segs[3], segs[4], segs[5])
	if !ok {
		conanError(c, http.StatusBadRequest, "invalid package reference")
		return
	}
	t := conanTarget{ref: ref}
	switch {
	case method == http.MethodDelete:
		conanError(c, http.StatusMethodNotAllowed, "delete packages in the SecureStor web interface or API, where retention rules and legal holds apply")
	case read:
		if !s.conanFromRemote(c, p, repo, ref.Name, rel) {
			s.conanRead(c, repo, t, segs[6:])
		}
	case method == http.MethodPut:
		file, ok := t.parseFile(segs[6:])
		if !ok {
			conanError(c, http.StatusNotFound, "not found")
			return
		}
		s.conanUpload(c, p, repo, t, file)
	default:
		conanError(c, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// conanFromRemote answers a read from ConanCenter, if repo is a remote repository, or a virtual one
// with a remote member and no hosted package called name. It reports false if hosted packages answer.
func (s *Service) conanFromRemote(c *gin.Context, p *Principal, repo *models.Repository, name, rel string) bool {
	m, err := s.remoteFor(c.Request.Context(), repo, name)
	if err != nil {
		s.conanFailed(c, repo, conanTarget{ref: conan.Ref{Name: name}}, "look up the name", err)
		return true
	}
	if m == nil {
		return false
	}
	if status, msg := s.serveRemote(c, p, m, rel, "/conan/"+repo.Name); status != 0 {
		conanError(c, status, msg)
	}
	return true
}

// parseFile reads the part of a URL after the reference that names a file of a revision:
// revisions/<rev>/files/<file> or revisions/<rev>/packages/<id>/revisions/<rev>/files/<file>.
// The file is empty when the URL ends at files.
func (t *conanTarget) parseFile(segs []string) (file string, ok bool) {
	if len(segs) < 3 || segs[0] != "revisions" || !conan.ValidRevision(segs[1]) {
		return "", false
	}
	t.revision, segs = segs[1], segs[2:]
	if segs[0] == "packages" {
		if len(segs) < 5 || segs[2] != "revisions" || !conan.ValidRevision(segs[1]) || !conan.ValidRevision(segs[3]) {
			return "", false
		}
		t.packageID, t.packageRevision, segs = segs[1], segs[3], segs[4:]
	}
	if segs[0] != "files" {
		return "", false
	}
	return strings.Join(segs[1:], "/"), true
}

// conanLogin gives Conan its token. That is the API key itself, as for npm: Conan sends it with
// each later request, and it stops working as soon as the key does.
func (s *Service) conanLogin(c *gin.Context) {
	var token string
	if scheme, value, _ := strings.Cut(c.GetHeader("Authorization"), " "); strings.EqualFold(scheme, "Basic") {
		raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
		user, pass, _ := strings.Cut(string(raw), ":")
		token = pass
		if looksLikeKeyID(user) && !strings.Contains(pass, ":") {
			token = user + ":" + pass
		}
	}
	if !strings.Contains(token, ":") {
		conanError(c, http.StatusUnauthorized, "use a SecureStor API key (<key_id>:<secret>) as the password")
		return
	}
	req := c.Request.Clone(c.Request.Context())
	req.Header.Set("Authorization", "Bearer "+token)
	if _, status, msg := s.authenticate(req, false); status != 0 {
		conanError(c, status, msg)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.String(http.StatusOK, token)
}

// conanRevision is a published revision.
type conanRevision struct {
	conanTarget
	time     string
	artifact *models.Artifact
}

func conanFilesOf(a *models.Artifact) []conanFile {
	raw, err := json.Marshal(a.Metadata[conanFiles])
	if err != nil {
		return nil
	}
	var files []conanFile
	_ = json.Unmarshal(raw, &files)
	return files
}

func parseConanArtifact(a *models.Artifact) (r conanRevision, ok bool) {
	if a.Metadata[conanFiles] == nil {
		return r, false
	}
	full, rest, _ := strings.Cut(a.Version, "#")
	r.ref, ok = conan.ParseRef(a.Name + "/" + full)
	r.revision = rest
	if rev, pkg, isPackage := strings.Cut(rest, ":"); isPackage {
		r.revision = rev
		r.packageID, r.packageRevision, _ = strings.Cut(pkg, "#")
	}
	r.time, _ = a.Metadata[conanTime].(string)
	r.artifact = a
	return r, ok
}

// conanRevisions lists the published revisions that match accepts, newest first.
func (s *Service) conanRevisions(ctx context.Context, repo *models.Repository, ref conan.Ref, match func(conanRevision) bool) ([]conanRevision, error) {
	all, err := s.Backend.ListRecords(ctx, repo, ref.Name)
	if err != nil {
		return nil, err
	}
	var out []conanRevision
	for _, a := range all {
		if r, ok := parseConanArtifact(a); ok && r.ref == ref && match(r) {
			out = append(out, r)
		}
	}
	slices.Reverse(out) // of two with the same time, the later record
	sort.SliceStable(out, func(i, j int) bool { return out[i].time > out[j].time })
	return out, nil
}

func (s *Service) conanRead(c *gin.Context, repo *models.Repository, t conanTarget, segs []string) {
	ctx := c.Request.Context()
	if file, ok := t.parseFile(segs); ok {
		s.conanServe(c, repo, t, file)
		return
	}
	isRecipe := func(r conanRevision) bool { return r.packageID == "" }
	route := ""
	switch {
	case len(segs) == 1: // latest, revisions, search
		route = segs[0]
	case len(segs) == 3 && segs[0] == "revisions" && segs[2] == "search":
		t.revision, route = segs[1], "search"
	case len(segs) == 5 && segs[0] == "revisions" && segs[2] == "packages" && segs[4] != "search":
		t.revision, t.packageID, route = segs[1], segs[3], segs[4]
	}
	match := isRecipe
	if t.packageID != "" {
		match = func(r conanRevision) bool { return r.revision == t.revision && r.packageID == t.packageID }
	}
	if route != "latest" && route != "revisions" && route != "search" {
		conanError(c, http.StatusNotFound, "not found")
		return
	}
	found, err := s.conanRevisions(ctx, repo, t.ref, match)
	if err != nil {
		s.conanFailed(c, repo, t, "list the revisions", err)
		return
	}
	if len(found) == 0 {
		conanError(c, http.StatusNotFound, "no revisions of "+t.ref.String()+" in this repository")
		return
	}
	type revision struct {
		Revision string `json:"revision"`
		Time     string `json:"time"`
	}
	list := make([]revision, len(found))
	for i, r := range found {
		list[i] = revision{r.revision, r.time}
		if t.packageID != "" {
			list[i].Revision = r.packageRevision
		}
	}
	switch route {
	case "latest":
		c.JSON(http.StatusOK, list[0])
	case "revisions":
		c.JSON(http.StatusOK, gin.H{"reference": t.ref.String(), "revisions": list})
	case "search":
		s.conanPackages(c, repo, t, found)
	}
}

// conanPackages lists the packages of a recipe revision, or of the latest one.
func (s *Service) conanPackages(c *gin.Context, repo *models.Repository, t conanTarget, recipes []conanRevision) {
	if t.revision == "" {
		t.revision = recipes[0].revision
	}
	if !slices.ContainsFunc(recipes, func(r conanRevision) bool { return r.revision == t.revision }) {
		conanError(c, http.StatusNotFound, "no revision "+t.revision+" of "+t.ref.String()+" in this repository")
		return
	}
	packages, err := s.conanRevisions(c.Request.Context(), repo, t.ref, func(r conanRevision) bool { return r.revision == t.revision && r.packageID != "" })
	if err != nil {
		s.conanFailed(c, repo, t, "list the packages", err)
		return
	}
	out := map[string]gin.H{}
	for _, r := range packages { // newest first
		if _, ok := out[r.packageID]; !ok {
			info, _ := r.artifact.Metadata[conanInfo].(string)
			out[r.packageID] = gin.H{"content": info}
		}
	}
	c.JSON(http.StatusOK, out)
}

// conanSearch lists the references that match a pattern with * and ?. Conan also asks here which
// versions there are, to choose one for a range.
func (s *Service) conanSearch(c *gin.Context, repo *models.Repository) {
	pattern := c.DefaultQuery("q", "*")
	expr := strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(regexp.QuoteMeta(pattern))
	flags := "(?is)"
	if strings.EqualFold(c.Query("ignorecase"), "false") {
		flags = "(?s)"
	}
	re, err := regexp.Compile(flags + "^(?:" + expr + ")$")
	if err != nil || len(pattern) > 400 {
		conanError(c, http.StatusBadRequest, "invalid pattern")
		return
	}
	name, _, _ := strings.Cut(pattern, "/")
	if strings.ContainsAny(name, "*?") || name != strings.ToLower(name) {
		name = "" // all
	}
	all, err := s.Backend.ListRecords(c.Request.Context(), repo, name)
	if err != nil {
		s.conanFailed(c, repo, conanTarget{}, "search", err)
		return
	}
	seen := map[string]bool{}
	for _, a := range all {
		if r, ok := parseConanArtifact(a); ok && r.packageID == "" && (re.MatchString(r.ref.String()) || re.MatchString(r.ref.Name)) {
			seen[r.ref.String()] = true
		}
	}
	c.JSON(http.StatusOK, gin.H{"results": append([]string{}, slices.Sorted(maps.Keys(seen))...)})
}

// conanServe sends a file of a revision, or lists them all when file is empty.
func (s *Service) conanServe(c *gin.Context, repo *models.Repository, t conanTarget, file string) {
	ctx := c.Request.Context()
	a, err := s.Backend.FindArtifact(ctx, repo, t.ref.Name, t.version())
	if err != nil && !errors.Is(err, ErrNotFound) {
		s.conanFailed(c, repo, t, "look up the revision", err)
		return
	}
	if err != nil || a.Metadata[conanFiles] == nil {
		conanError(c, http.StatusNotFound, t.ref.Name+"/"+t.version()+" not found")
		return
	}
	files := conanFilesOf(a)
	if file == "" {
		names := gin.H{}
		for _, f := range files {
			names[f.Name] = gin.H{}
		}
		c.JSON(http.StatusOK, gin.H{"files": names})
		return
	}
	i := slices.IndexFunc(files, func(f conanFile) bool { return f.Name == file })
	if i < 0 {
		conanError(c, http.StatusNotFound, "file not found")
		return
	}
	if err := s.checkDownload(ctx, a); err != nil {
		c.Header("X-SecureStor-Policy", "blocked")
		conanError(c, http.StatusForbidden, "blocked by SecureStor security policy: "+err.Error())
		return
	}
	blob, err := s.openArtifact(ctx, repo, a)
	if err != nil {
		s.conanFailed(c, repo, t, "read the package", err)
		return
	}
	defer blob.Close()
	c.Header("Content-Type", "application/octet-stream")
	http.ServeContent(c.Writer, c.Request, "", time.Time{}, io.NewSectionReader(blob, files[i].Offset, files[i].Size))
}

// fileAllowed checks the name of an uploaded file.
func (t conanTarget) fileAllowed(file string) bool {
	if rest, ok := strings.CutPrefix(file, "metadata/"); ok {
		return rest != "" && len(file) <= 250 && path.Clean(file) == file && !strings.Contains(file, `\`) &&
			validation.ArtifactFields(file, "1", "", nil) == nil
	}
	m := conanArchiveRe.FindStringSubmatch(file)
	if t.packageID != "" {
		return file == conan.ManifestFile || file == conan.InfoFile || m != nil && m[1] == "package"
	}
	return file == conan.ManifestFile || file == conan.RecipeFile || m != nil && m[1] != "package"
}

func (s *Service) conanUpload(c *gin.Context, p *Principal, repo *models.Repository, t conanTarget, file string) {
	ctx := c.Request.Context()
	if !t.fileAllowed(file) {
		conanError(c, http.StatusBadRequest, "a Conan package has no file "+file)
		return
	}
	if err := validation.ArtifactFields(t.ref.Name, t.version(), "", nil); err != nil {
		conanError(c, http.StatusBadRequest, "invalid package reference: "+err.Error())
		return
	}
	if strings.EqualFold(c.GetHeader("X-Checksum-Deploy"), "true") { // "do you have a file with this checksum?"
		conanError(c, http.StatusNotFound, "send the file")
		return
	}
	existing, err := s.Backend.FindArtifact(ctx, repo, t.ref.Name, t.version())
	if err != nil && !errors.Is(err, ErrNotFound) {
		s.conanFailed(c, repo, t, "look up the revision", err)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, s.maxBlob())
	switch {
	case strings.HasPrefix(file, "metadata/"):
		if err != nil {
			conanError(c, http.StatusBadRequest, "upload the package before its metadata")
			return
		}
		s.conanAddMetadata(c, p, repo, t, file)
	case file == conan.ManifestFile:
		manifest, rerr := readLimited(c.Request.Body, conanMaxText)
		if rerr != nil {
			conanError(c, http.StatusBadRequest, "failed to read the manifest")
			return
		}
		if err == nil {
			s.conanSame(c, repo, t, existing, manifest)
			return
		}
		s.conanPublish(c, p, repo, t, manifest)
	case err == nil:
		// The revision is published. The manifest, which comes last, shows whether this is the same one
		if _, err := io.Copy(io.Discard, c.Request.Body); err != nil {
			conanError(c, http.StatusBadRequest, "the request ends too early")
			return
		}
		c.Status(http.StatusOK)
	default:
		s.conanStage(c, p, repo, t, file)
	}
}

// uploadID names the waiting upload of a file. The same user sending it again replaces it.
func (t conanTarget) uploadID(p *Principal, repo *models.Repository, file string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{repo.TenantID.String(), repo.ID.String(), t.ref.Name, t.version(), file}, "\x00")))
	return "conan-" + p.UserID.String() + "-" + hex.EncodeToString(sum[:])
}

func (s *Service) conanStage(c *gin.Context, p *Principal, repo *models.Repository, t conanTarget, file string) {
	ctx, uploads, id := c.Request.Context(), s.uploads(), t.uploadID(p, repo, file)
	want := strings.ToLower(c.GetHeader("X-Checksum-Sha1"))
	if !sha1HexRe.MatchString(want) {
		want = ""
	}
	uploads.Remove(ctx, id)
	sess := uploadSession{TenantID: repo.TenantID, RepoID: repo.ID, Image: file, Created: time.Now(), SHA1: want}
	if err := uploads.Create(ctx, id, sess); err != nil {
		s.conanFailed(c, repo, t, "store the upload", err)
		return
	}
	h := sha1.New() // #nosec G401 -- compared with the checksum Conan sends
	if _, err := uploads.Append(ctx, id, sess, 0, io.TeeReader(c.Request.Body, h)); err != nil {
		uploads.Remove(context.WithoutCancel(ctx), id)
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			// Conan tries again after a 413, and does not show the text
			conanError(c, http.StatusBadRequest, fmt.Sprintf("%s is larger than %d MB, the limit of this server (REGISTRY_MAX_BLOB_MB)", file, s.maxBlob()>>20))
			return
		}
		s.conanFailed(c, repo, t, "store the upload", err)
		return
	}
	if want != "" && hex.EncodeToString(h.Sum(nil)) != want {
		uploads.Remove(ctx, id)
		conanError(c, http.StatusBadRequest, file+" was damaged on the way: its checksum differs. Upload it again")
		return
	}
	c.Status(http.StatusCreated)
}

// conanSource is a file to put into a stored revision.
type conanSource struct {
	name string
	size int64
	sha1 string // checked when set
	open func() (io.ReadCloser, error)
}

func conanText(name string, data []byte) conanSource {
	return conanSource{name: name, size: int64(len(data)), open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }}
}

var errConanChanged = errors.New("a file changed while the package was put together")

// conanWaiting finds the files that were sent before the manifest. Of an archive in two
// compressions, the later one counts.
func (s *Service) conanWaiting(ctx context.Context, p *Principal, repo *models.Repository, t conanTarget) ([]conanSource, error) {
	groups := [][]string{{conan.RecipeFile}, {"conan_export.tgz", "conan_export.txz", "conan_export.tzst"}, {"conan_sources.tgz", "conan_sources.txz", "conan_sources.tzst"}}
	if t.packageID != "" {
		groups = [][]string{{conan.InfoFile}, {"conan_package.tgz", "conan_package.txz", "conan_package.tzst"}}
	}
	uploads := s.uploads()
	var out []conanSource
	for _, group := range groups {
		var best conanSource
		var created time.Time
		for _, file := range group {
			id := t.uploadID(p, repo, file)
			sess, size, err := uploads.Load(ctx, id)
			if errors.Is(err, errUploadUnknown) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if time.Since(sess.Created) > uploadSessionTTL || !sess.Created.After(created) {
				continue
			}
			created = sess.Created
			best = conanSource{file, size, sess.SHA1, func() (io.ReadCloser, error) { return uploads.Open(ctx, id, sess) }}
		}
		if best.name != "" {
			out = append(out, best)
		}
	}
	return out, nil
}

func (s *Service) conanForget(ctx context.Context, p *Principal, repo *models.Repository, t conanTarget) {
	if files, err := s.conanWaiting(ctx, p, repo, t); err == nil {
		for _, f := range files {
			s.uploads().Remove(ctx, t.uploadID(p, repo, f.name))
		}
	}
}

func readSource(f conanSource, limit int64) ([]byte, error) {
	r, err := f.open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return readLimited(r, limit)
}

// conanStore writes the files into one tar and stores it. The offsets let single files be served.
func (s *Service) conanStore(ctx context.Context, repo *models.Repository, sources []conanSource, lock []byte) (id, checksum string, size int64, files []conanFile, err error) {
	tmp, err := tempFile("conan-*.tar")
	if err != nil {
		return "", "", 0, nil, err
	}
	defer removeTemp(tmp)
	whole := sha256.New()
	pos := &countWriter{w: io.MultiWriter(tmp, whole)}
	tw := tar.NewWriter(pos)
	for _, f := range append([]conanSource{conanText(conan.LockFile, lock)}, sources...) {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: f.size, Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
			return "", "", 0, nil, err
		}
		r, err := f.open()
		if err != nil {
			return "", "", 0, nil, err
		}
		offset, sum, check := pos.n, sha256.New(), sha1.New() // #nosec G401 -- as above
		n, err := io.Copy(io.MultiWriter(tw, sum, check), io.LimitReader(r, f.size))
		r.Close()
		if err != nil {
			return "", "", 0, nil, err
		}
		if n != f.size || f.sha1 != "" && hex.EncodeToString(check.Sum(nil)) != f.sha1 {
			return "", "", 0, nil, errConanChanged
		}
		if f.name != conan.LockFile {
			files = append(files, conanFile{f.name, offset, f.size, hex.EncodeToString(sum.Sum(nil))})
		}
	}
	if err := tw.Close(); err != nil {
		return "", "", 0, nil, err
	}
	id = "conan-" + uuid.NewString()
	if err := s.putStream(ctx, repo, id, io.NewSectionReader(tmp, 0, pos.n)); err != nil {
		return "", "", 0, nil, err
	}
	return id, "sha256:" + hex.EncodeToString(whole.Sum(nil)), pos.n, files, nil
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// conanPublish makes a revision of the files that were sent before the manifest.
func (s *Service) conanPublish(c *gin.Context, p *Principal, repo *models.Repository, t conanTarget, manifest []byte) {
	ctx := c.Request.Context()
	sources, err := s.conanWaiting(ctx, p, repo, t)
	if err != nil {
		s.conanFailed(c, repo, t, "read the uploaded files", err)
		return
	}
	has := func(prefix string) (conanSource, bool) {
		i := slices.IndexFunc(sources, func(f conanSource) bool { return strings.HasPrefix(f.name, prefix) })
		if i < 0 {
			return conanSource{}, false
		}
		return sources[i], true
	}
	meta := map[string]interface{}{"purl": t.ref.PURL()}
	refs := []conan.Ref{t.ref}
	if t.packageID == "" {
		recipe, ok := has(conan.RecipeFile)
		if !ok {
			conanError(c, http.StatusBadRequest, "the recipe has no conanfile.py. Upload it again")
			return
		}
		text, err := readSource(recipe, conanMaxText)
		if err != nil {
			conanError(c, http.StatusBadRequest, "conanfile.py cannot be read, or is too large")
			return
		}
		if m := conanLicenseRe.FindSubmatch(text); m != nil {
			meta["license"] = strings.ToValidUTF8(string(m[1]), "")
		}
		if m := conanDescriptionRe.FindSubmatch(text); m != nil {
			meta["description"] = strings.ToValidUTF8(string(m[1]), "")
		}
		meta["original_filename"] = t.ref.Name + "-" + t.ref.Version + "-recipe.tar"
	} else {
		info, ok := has(conan.InfoFile)
		_, okPackage := has("conan_package.")
		if !ok || !okPackage {
			conanError(c, http.StatusBadRequest, "the package has no conaninfo.txt or no conan_package archive. Upload it again")
			return
		}
		recipe := t
		recipe.packageID, recipe.packageRevision = "", ""
		if _, err := s.Backend.FindArtifact(ctx, repo, recipe.ref.Name, recipe.version()); err != nil {
			if !errors.Is(err, ErrNotFound) {
				s.conanFailed(c, repo, t, "look up the recipe", err)
				return
			}
			conanError(c, http.StatusBadRequest, "upload the recipe before its packages")
			return
		}
		text, err := readSource(info, conanMaxInfo)
		if err != nil || !validConanText(text) {
			conanError(c, http.StatusBadRequest, "conaninfo.txt cannot be read, or is too large")
			return
		}
		meta[conanInfo] = string(text)
		meta["original_filename"] = t.ref.Name + "-" + t.ref.Version + "-" + t.packageID + ".tar"
		refs = append(refs, conan.Requires(string(text))...)
	}

	sources = append([]conanSource{conanText(conan.ManifestFile, manifest)}, sources...)
	storageID, checksum, size, files, err := s.conanStore(ctx, repo, sources, conan.Lock(refs))
	if errors.Is(err, errConanChanged) {
		conanError(c, http.StatusBadRequest, "the package is being uploaded twice at the same time. Upload it again")
		return
	}
	if err != nil {
		s.conanFailed(c, repo, t, "store the package", err)
		return
	}
	meta[conanFiles] = jsonValue(files)
	meta[conanTime] = time.Now().UTC().Format("2006-01-02T15:04:05.000000+00:00")
	a := s.newArtifact(p, repo, t.ref.Name, t.version(), size, checksum, storageID, meta)
	if err := s.publish(ctx, repo, a, storageID); err != nil {
		if errors.Is(err, repository.ErrSameFile) {
			conanError(c, http.StatusForbidden, err.Error())
			return
		}
		if errors.Is(err, ErrExists) { // published by someone else since the check
			if existing, ferr := s.Backend.FindArtifact(ctx, repo, t.ref.Name, t.version()); ferr == nil {
				s.conanForget(ctx, p, repo, t)
				s.conanSame(c, repo, t, existing, manifest)
				return
			}
		}
		s.conanFailed(c, repo, t, "record the package", err)
		return
	}
	s.conanForget(context.WithoutCancel(ctx), p, repo, t)
	s.audit(c, p, "registry.push", conanFormat, repo, a, true, "")
	s.scan(a)
	c.Status(http.StatusCreated)
}

// validConanText reports whether the database can hold the text.
func validConanText(b []byte) bool {
	return !bytes.ContainsRune(b, 0) && string(bytes.ToValidUTF8(b, nil)) == string(b)
}

// conanSame answers the upload of a revision that is published already. Conan sends it with
// --force. The first line of a manifest is the time of the export, which can differ.
func (s *Service) conanSame(c *gin.Context, repo *models.Repository, t conanTarget, a *models.Artifact, manifest []byte) {
	files := conanFilesOf(a)
	i := slices.IndexFunc(files, func(f conanFile) bool { return f.Name == conan.ManifestFile })
	if i >= 0 {
		blob, err := s.openArtifact(c.Request.Context(), repo, a)
		if err != nil {
			s.conanFailed(c, repo, t, "read the package", err)
			return
		}
		defer blob.Close()
		stored, err := readLimited(io.NewSectionReader(blob, files[i].Offset, files[i].Size), conanMaxText)
		if err != nil {
			s.conanFailed(c, repo, t, "read the package", err)
			return
		}
		_, was, _ := bytes.Cut(stored, []byte("\n"))
		_, is, _ := bytes.Cut(manifest, []byte("\n"))
		if bytes.Equal(bytes.TrimSpace(was), bytes.TrimSpace(is)) {
			c.Status(http.StatusOK)
			return
		}
	}
	// Not 409: Conan would try again and not show the text
	conanError(c, http.StatusBadRequest, t.ref.Name+"/"+t.version()+" already exists with other content; revisions are immutable")
}

// conanAddMetadata adds a file below metadata/ to a published revision, such as a build log or a
// signature. Conan lets these change without a new revision.
func (s *Service) conanAddMetadata(c *gin.Context, p *Principal, repo *models.Repository, t conanTarget, file string) {
	ctx := c.Request.Context()
	data, err := readLimited(c.Request.Body, conanMaxMetadataFile)
	if err != nil {
		conanError(c, http.StatusBadRequest, fmt.Sprintf("%s cannot be read, or is larger than %d MB", file, conanMaxMetadataFile>>20))
		return
	}
	s.conanMetadata.Lock()
	defer s.conanMetadata.Unlock()
	old, err := s.Backend.FindArtifact(ctx, repo, t.ref.Name, t.version())
	if err != nil {
		s.conanFailed(c, repo, t, "look up the revision", err)
		return
	}
	files := conanFilesOf(old)
	sum := sha256.Sum256(data)
	if slices.ContainsFunc(files, func(f conanFile) bool { return f.Name == file && f.SHA256 == hex.EncodeToString(sum[:]) }) {
		c.Status(http.StatusOK)
		return
	}
	blob, err := s.openArtifact(ctx, repo, old)
	if err != nil {
		s.conanFailed(c, repo, t, "read the package", err)
		return
	}
	defer blob.Close()
	var sources []conanSource
	count := 1
	for _, f := range files {
		if f.Name == file {
			continue
		}
		if strings.HasPrefix(f.Name, "metadata/") {
			count++
		}
		sources = append(sources, conanSource{name: f.Name, size: f.Size, open: func() (io.ReadCloser, error) {
			return io.NopCloser(io.NewSectionReader(blob, f.Offset, f.Size)), nil
		}})
	}
	if count > conanMaxMetadataFiles {
		conanError(c, http.StatusBadRequest, fmt.Sprintf("a revision can have at most %d metadata files", conanMaxMetadataFiles))
		return
	}
	refs := []conan.Ref{t.ref}
	if info, _ := old.Metadata[conanInfo].(string); info != "" {
		refs = append(refs, conan.Requires(info)...)
	}
	storageID, checksum, size, stored, err := s.conanStore(ctx, repo, append(sources, conanText(file, data)), conan.Lock(refs))
	if err != nil {
		s.conanFailed(c, repo, t, "store the file", err)
		return
	}
	a := s.newArtifact(p, repo, old.Name, old.Version, size, checksum, storageID, nil)
	for k, v := range old.Metadata {
		if _, ok := a.Metadata[k]; !ok {
			a.Metadata[k] = v
		}
	}
	a.Metadata[conanFiles] = jsonValue(stored)
	if err := s.replace(ctx, repo, a, old, storageID); err != nil {
		switch {
		case errors.Is(err, repository.ErrSameFile):
			conanError(c, http.StatusForbidden, err.Error())
		case errors.Is(err, repository.ErrUnderLegalHold), errors.Is(err, repository.ErrPromoted), errors.Is(err, repository.ErrReleased):
			conanError(c, http.StatusForbidden, "the package is protected and cannot get metadata: "+err.Error())
		default:
			s.conanFailed(c, repo, t, "record the file", err)
		}
		return
	}
	s.audit(c, p, "registry.push", conanFormat, repo, a, true, "")
	s.scan(a)
	c.Status(http.StatusCreated)
}
