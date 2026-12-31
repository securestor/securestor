package registry

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/models"
	"gopkg.in/yaml.v3"
)

// Hugging Face models and datasets on /hf/<repository>/, for the hf command, huggingface_hub and
// the libraries built on it:
//
//	export HF_ENDPOINT=https://<host>/hf/<repository> HF_TOKEN=<key_id>:<secret> HF_HUB_DISABLE_XET=1
//	hf upload acme/sentiment ./model
//	hf download acme/sentiment
//
// A repository of type "model" serves models and one of type "dataset" datasets. Each commit is
// one artifact: its name is the model's and its version the commit's ID. It is stored the way a
// Docker image is: a manifest that lists the files, and the content of each file once per
// repository under its digest. So a commit that changes the model card does not store the weights
// again, and deletion, erasure and stage views treat commits like images.
//
// Branches and tags are kept with the commits: each commit has the branch it was made on, and the
// names of the branches and tags that were created at it.

const (
	hfModel   = "model"
	hfDataset = "dataset"

	hfMetaKey   = "hf_commit" // hfMeta
	hfMediaType = "application/vnd.securestor.huggingface.commit.v1+json"
	hfMain      = "main"

	hfMaxFiles    = 10_000
	hfMaxPath     = 500
	hfMaxList     = 1000
	hfMaxRequest  = 8 << 20
	hfMaxCard     = 1 << 20  // README.md read for its metadata
	hfMaxCardMeta = 32 << 10 // that metadata, kept with the artifact
)

var (
	hfNameRe   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,95}$`)
	hfRefRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/-]{0,199}$`)
	hfCommitRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hfShortRe  = regexp.MustCompile(`^[0-9a-f]{7,39}$`)
)

// hfFile is a file of a commit.
type hfFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	OID    string `json:"oid"`           // the ID Git gives the file, or its LFS pointer
	LFS    bool   `json:"lfs,omitempty"` // sent as a large file
}

func (f hfFile) digest() string { return "sha256:" + f.SHA256 }

// etag is what the client compares its copy of the file with.
func (f hfFile) etag() string {
	if f.LFS {
		return f.SHA256
	}
	return f.OID
}

// hfManifest is the stored list of a commit's files. The commit's ID is the start of its digest.
type hfManifest struct {
	MediaType string   `json:"mediaType"`
	Name      string   `json:"name"`
	Branch    string   `json:"branch"`
	Parent    string   `json:"parent,omitempty"`
	Author    string   `json:"author"`
	Time      string   `json:"time"`
	Title     string   `json:"title"`
	Message   string   `json:"message,omitempty"`
	Files     []hfFile `json:"files"`
}

func (m *hfManifest) find(p string) (hfFile, bool) {
	i, ok := slices.BinarySearchFunc(m.Files, p, func(f hfFile, p string) int { return strings.Compare(f.Path, p) })
	if !ok {
		return hfFile{}, false
	}
	return m.Files[i], true
}

// hfMeta is what the artifact's record says about the commit.
type hfMeta struct {
	Branch   string         `json:"branch,omitempty"` // empty after the branch was deleted
	Number   int            `json:"number"`           // counts the commits of the branch
	Parent   string         `json:"parent,omitempty"`
	Author   string         `json:"author"`
	Time     string         `json:"time"`
	Title    string         `json:"title"`
	Message  string         `json:"message,omitempty"`
	Branches []string       `json:"branches,omitempty"` // branches that start here
	Tags     []string       `json:"tags,omitempty"`
	Card     map[string]any `json:"card,omitempty"` // the metadata in README.md
}

type hfCommit struct {
	hfMeta
	id       string
	artifact *models.Artifact
}

// hfHistory is the commits of one model, the newest first.
type hfHistory []hfCommit

func parseHFCommit(a *models.Artifact) (hfCommit, bool) {
	raw, err := json.Marshal(a.Metadata[hfMetaKey])
	if a.Metadata[hfMetaKey] == nil || err != nil {
		return hfCommit{}, false
	}
	c := hfCommit{id: a.Version, artifact: a}
	return c, json.Unmarshal(raw, &c.hfMeta) == nil
}

// isHFCommit reports whether the artifact is a commit rather than an uploaded file.
func isHFCommit(a *models.Artifact) bool { return a.Metadata[hfMetaKey] != nil && pushedImage(a) }

// hfHistories lists the models in repo, or only the one called name.
func (s *Service) hfHistories(ctx context.Context, repo *models.Repository, name string) (map[string]hfHistory, error) {
	all, err := s.Backend.ListRecords(ctx, repo, name)
	if err != nil {
		return nil, err
	}
	out := map[string]hfHistory{}
	for _, a := range all {
		if !isHFCommit(a) {
			continue
		}
		c, ok := parseHFCommit(a)
		// Of a virtual repository's members, the first that has the model serves it: their
		// branches are not related
		if h := out[a.Name]; ok && (len(h) == 0 || h[0].artifact.RepositoryID == a.RepositoryID) {
			out[a.Name] = append(h, c)
		}
	}
	for _, h := range out {
		slices.Reverse(h)
		slices.SortStableFunc(h, func(a, b hfCommit) int { return strings.Compare(b.Time, a.Time) })
	}
	return out, nil
}

func (s *Service) hfHistory(ctx context.Context, repo *models.Repository, name string) (hfHistory, error) {
	all, err := s.hfHistories(ctx, repo, name)
	return all[name], err
}

// head is the latest commit of a branch: the last one made on it, or else the one it started at.
func (h hfHistory) head(branch string) (hfCommit, bool) {
	best := -1
	for i, c := range h {
		if c.Branch == branch && (best < 0 || c.Number > h[best].Number) {
			best = i
		}
	}
	if best < 0 {
		best = slices.IndexFunc(h, func(c hfCommit) bool { return slices.Contains(c.Branches, branch) })
	}
	if best < 0 {
		return hfCommit{}, false
	}
	return h[best], true
}

func (h hfHistory) tag(name string) (hfCommit, bool) {
	i := slices.IndexFunc(h, func(c hfCommit) bool { return slices.Contains(c.Tags, name) })
	if i < 0 {
		return hfCommit{}, false
	}
	return h[i], true
}

// find resolves a branch, tag or commit ID.
func (h hfHistory) find(rev string) (hfCommit, bool) {
	if c, ok := h.head(rev); ok {
		return c, true
	}
	if c, ok := h.tag(rev); ok {
		return c, true
	}
	if !hfCommitRe.MatchString(rev) && !hfShortRe.MatchString(rev) {
		return hfCommit{}, false
	}
	var found []hfCommit
	for _, c := range h {
		if strings.HasPrefix(c.id, rev) {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		return hfCommit{}, false
	}
	return found[0], true
}

// log lists the commit and those before it. Where one was deleted, the list goes on with the
// commit before it on the same branch.
func (h hfHistory) log(c hfCommit) []hfCommit {
	var out []hfCommit
	seen := map[string]bool{}
	for {
		out = append(out, c)
		seen[c.id] = true
		next := slices.IndexFunc(h, func(x hfCommit) bool { return x.id == c.Parent })
		if next < 0 && c.Parent != "" {
			for i, x := range h {
				if x.Branch == c.Branch && x.Number < c.Number && (next < 0 || x.Number > h[next].Number) {
					next = i
				}
			}
		}
		if next < 0 || seen[h[next].id] {
			return out
		}
		c = h[next]
	}
}

func (h hfHistory) branches() []string {
	seen := map[string]bool{}
	for _, c := range h {
		if c.Branch != "" {
			seen[c.Branch] = true
		}
		for _, b := range c.Branches {
			seen[b] = true
		}
	}
	return sortedKeys(seen)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// hfFiles reads the list of a commit's files. Clients ask for one file at a time, so the last few
// lists are kept.
func (s *Service) hfFiles(ctx context.Context, repo *models.Repository, a *models.Artifact) (*hfManifest, error) {
	key := a.RepositoryID.String() + a.Checksum
	s.hfRecent.Lock()
	i := slices.IndexFunc(s.hfRecent.list, func(m hfCached) bool { return m.key == key })
	if i >= 0 {
		m := s.hfRecent.list[i]
		s.hfRecent.list = append(slices.Delete(s.hfRecent.list, i, i+1), m)
		s.hfRecent.Unlock()
		return m.manifest, nil
	}
	s.hfRecent.Unlock()
	raw, err := s.getBlob(ctx, repo, manifestID(a.Checksum))
	if err != nil {
		return nil, fmt.Errorf("list of files: %w", err)
	}
	m := &hfManifest{}
	if err := json.Unmarshal(raw, m); err != nil {
		return nil, fmt.Errorf("list of files: %w", err)
	}
	s.hfRecent.Lock()
	defer s.hfRecent.Unlock()
	if s.hfRecent.list = append(s.hfRecent.list, hfCached{key, m}); len(s.hfRecent.list) > 8 {
		s.hfRecent.list = slices.Delete(s.hfRecent.list, 0, 1)
	}
	return m, nil
}

type hfCached struct {
	key      string
	manifest *hfManifest
}

// --- requests ---------------------------------------------------------------

// RegisterHuggingFace mounts the Hugging Face API.
func (s *Service) RegisterHuggingFace(r gin.IRoutes) {
	r.Any("/hf/:repo/*path", s.huggingFace)
}

// hfError answers with an error as the Hub does: clients read the headers, also of a HEAD request.
func hfError(c *gin.Context, status int, code, msg string) {
	msg = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, msg)
	if code != "" {
		c.Header("X-Error-Code", code)
	}
	c.Header("X-Error-Message", msg)
	c.AbortWithStatusJSON(status, gin.H{"error": msg})
}

// hfRequest is a request about one model or dataset.
type hfRequest struct {
	p    *Principal
	repo *models.Repository
	name string   // of the model
	rest []string // what follows it in the URL
}

func (r hfRequest) what() string { return r.repo.Type + " " + r.name }

func (s *Service) hfFailed(c *gin.Context, r hfRequest, what string, err error) {
	slog.ErrorContext(c.Request.Context(), "hugging face request failed", "component", "registry", "repository_id", r.repo.ID,
		"name", r.name, "step", what, "error", err)
	hfError(c, http.StatusInternalServerError, "", "failed to "+what)
}

func (s *Service) hfAccess(c *gin.Context, format string, write bool) (p *Principal, repo *models.Repository, ok bool) {
	p, repo, status, msg := s.access(c, c.Param("repo"), format, write)
	switch {
	case status == http.StatusUnauthorized && c.GetHeader("Authorization") != "":
		// For any other text the client says that the model does not exist
		hfError(c, status, "", "Invalid credentials in Authorization header")
		return nil, nil, false
	case status == http.StatusNotFound:
		hfError(c, status, "RepoNotFound", msg)
		return nil, nil, false
	case status != 0:
		hfError(c, status, "", msg)
		return nil, nil, false
	}
	return p, repo, true
}

// hfActions follow a model's name in an API URL. A name of one part is told from one of two by them.
var hfActions = map[string]bool{
	"revision": true, "tree": true, "paths-info": true, "commits": true, "refs": true, "preupload": true, "commit": true,
	"branch": true, "tag": true, "auth-check": true, "xet-write-token": true, "xet-read-token": true, "resolve": true,
	"settings": true, "super-squash": true, "lfs-files": true, "discussions": true, "raw": true, "blob": true, "info": true,
}

func validHFName(name string) bool {
	owner, model, two := strings.Cut(name, "/")
	if !two {
		owner, model = "x", name
	}
	valid := func(s string) bool { return hfNameRe.MatchString(s) && !strings.Contains(s, "..") && !hfActions[s] }
	return valid(owner) && valid(model) && !strings.HasSuffix(model, ".git") &&
		owner != "api" && owner != "lfs" && owner != "datasets" && owner != "spaces"
}

// splitHFName takes the model's name off the front of a URL.
func splitHFName(segs []string) (name string, rest []string, ok bool) {
	n := 2
	if len(segs) < 2 || hfActions[segs[1]] {
		n = 1
	}
	if len(segs) < n {
		return "", nil, false
	}
	name = strings.Join(segs[:n], "/")
	return name, segs[n:], validHFName(name)
}

func (s *Service) huggingFace(c *gin.Context) {
	// A revision or path can contain an encoded slash
	_, rel, _ := strings.Cut(strings.TrimPrefix(c.Request.URL.EscapedPath(), "/hf/"), "/")
	segs := strings.Split(strings.Trim(rel, "/"), "/")
	for i, seg := range segs {
		text, err := url.PathUnescape(seg)
		if err != nil {
			hfError(c, http.StatusBadRequest, "", "invalid URL")
			return
		}
		segs[i] = text
	}
	method := c.Request.Method
	read := method == http.MethodGet || method == http.MethodHead
	if segs[0] == "lfs" && len(segs) == 2 && method == http.MethodPut {
		s.hfReceive(c, segs[1])
		return
	}
	if segs[0] == "api" && len(segs) > 1 {
		switch strings.Join(segs[1:], "/") {
		case "whoami-v2":
			s.hfWhoami(c)
			return
		case "validate-yaml":
			s.hfValidateCard(c)
			return
		case "repos/create":
			s.hfCreate(c)
			return
		case "repos/delete", "repos/move":
			hfError(c, http.StatusMethodNotAllowed, "", "delete models and datasets in the SecureStor web interface or API, where retention rules and legal holds apply; they cannot be renamed")
			return
		}
		format := map[string]string{"models": hfModel, "datasets": hfDataset}[segs[1]]
		if format == "" {
			hfError(c, http.StatusNotFound, "", "SecureStor has no "+segs[1]+" for Hugging Face clients")
			return
		}
		if len(segs) == 2 && read {
			p, repo, ok := s.hfAccess(c, format, false)
			if ok && !(IsRemote(repo) && s.hfFromRemote(c, p, repo, "", "list")) {
				s.hfList(c, repo)
			}
			return
		}
		s.hfAPI(c, format, segs[2:], read)
		return
	}

	format := hfModel
	if segs[0] == "datasets" {
		format, segs = hfDataset, segs[1:]
	}
	if n := len(segs); n > 4 && strings.Join(segs[n-4:], "/") == "info/lfs/objects/batch" && strings.HasSuffix(segs[n-5], ".git") {
		segs[n-5] = strings.TrimSuffix(segs[n-5], ".git")
		p, repo, ok := s.hfAccess(c, format, true)
		if name := strings.Join(segs[:n-4], "/"); ok && !validHFName(name) {
			hfError(c, http.StatusBadRequest, "", "invalid name "+name)
		} else if ok {
			s.hfBatch(c, hfRequest{p: p, repo: repo, name: name})
		}
		return
	}
	p, repo, ok := s.hfAccess(c, format, !read)
	if !ok {
		return
	}
	name, rest, ok := splitHFName(segs)
	if !ok || !read || len(rest) < 3 || rest[0] != "resolve" && rest[0] != "raw" {
		hfError(c, http.StatusNotFound, "", "not found")
		return
	}
	r := hfRequest{p, repo, name, rest}
	if !s.hfRemoteRead(c, r, rest[0]) {
		s.hfServe(c, r, rest[1], strings.Join(rest[2:], "/"))
	}
}

// hfAPI answers /api/models/<name>/... and /api/datasets/<name>/...
func (s *Service) hfAPI(c *gin.Context, format string, segs []string, read bool) {
	name, rest, valid := splitHFName(segs)
	action, arg := "", ""
	if len(rest) > 0 {
		action = rest[0]
	}
	if len(rest) > 1 {
		arg = rest[1]
	}
	pathsInfo := action == "paths-info" && c.Request.Method == http.MethodPost // a read, with its question in the body
	p, repo, ok := s.hfAccess(c, format, !read && !pathsInfo)
	if !ok {
		return
	}
	if !valid {
		hfError(c, http.StatusNotFound, "RepoNotFound", "invalid name "+name)
		return
	}
	r := hfRequest{p, repo, name, rest}
	switch {
	case strings.HasPrefix(action, "xet-"):
		hfError(c, http.StatusBadRequest, "", "SecureStor does not use Xet storage. Set HF_HUB_DISABLE_XET=1 and try again")
	case read || pathsInfo:
		if !s.hfRemoteRead(c, r, action) {
			s.hfRead(c, r, action, arg)
		}
	case action == "preupload" && len(rest) == 2:
		s.hfPreupload(c, r, arg)
	case action == "commit" && len(rest) == 2:
		s.hfPush(c, r, arg)
	case (action == "branch" || action == "tag") && len(rest) >= 2:
		s.hfRef(c, r, action, strings.Join(rest[1:], "/"))
	default:
		hfError(c, http.StatusMethodNotAllowed, "", "SecureStor does not support this action for Hugging Face clients")
	}
}

// hfRevision finds a commit and answers the client if there is none.
func (s *Service) hfRevision(c *gin.Context, r hfRequest, rev string) (h hfHistory, commit hfCommit, ok bool) {
	h, err := s.hfHistory(c.Request.Context(), r.repo, r.name)
	if err != nil {
		s.hfFailed(c, r, "read the history", err)
		return nil, commit, false
	}
	if commit, ok = h.find(rev); ok {
		return h, commit, true
	}
	if len(h) == 0 && rev == hfMain {
		hfError(c, http.StatusNotFound, "RepoNotFound", "no "+r.what()+" in this repository")
	} else {
		// Also for a model without commits: before its first upload to a branch, hf asks for the
		// branch and creates it after this answer
		hfError(c, http.StatusNotFound, "RevisionNotFound", "no branch, tag or commit "+rev+" of "+r.what())
	}
	return nil, commit, false
}

func (s *Service) hfRead(c *gin.Context, r hfRequest, action, arg string) {
	rev := cmp.Or(arg, hfMain)
	if action == "refs" || action == "auth-check" {
		h, err := s.hfHistory(c.Request.Context(), r.repo, r.name)
		switch {
		case err != nil:
			s.hfFailed(c, r, "read the history", err)
		case len(h) == 0:
			hfError(c, http.StatusNotFound, "RepoNotFound", "no "+r.what()+" in this repository")
		case action == "refs":
			hfRefs(c, h)
		default:
			c.JSON(http.StatusOK, gin.H{})
		}
		return
	}
	if !slices.Contains([]string{"", "revision", "tree", "paths-info", "commits"}, action) {
		hfError(c, http.StatusNotFound, "", "not found")
		return
	}
	h, commit, ok := s.hfRevision(c, r, rev)
	if !ok {
		return
	}
	if action == "commits" {
		out := []gin.H{}
		for _, x := range h.log(commit) {
			out = append(out, gin.H{"id": x.id, "title": x.Title, "message": x.Message, "date": x.Time, "authors": []gin.H{{"user": x.Author}}})
		}
		c.JSON(http.StatusOK, out)
		return
	}
	m, err := s.hfFiles(c.Request.Context(), r.repo, commit.artifact)
	if err != nil {
		s.hfFailed(c, r, "read the commit", err)
		return
	}
	switch action {
	case "tree":
		dir := ""
		if len(r.rest) > 2 {
			dir = strings.Trim(strings.Join(r.rest[2:], "/"), "/")
		}
		hfServeTree(c, m, commit.id, r.what(), dir)
	case "paths-info":
		hfServePaths(c, m)
	default:
		info := hfInfo(r.repo, r.name, h, commit)
		siblings := make([]gin.H, len(m.Files))
		for i, f := range m.Files {
			siblings[i] = gin.H{"rfilename": f.Path}
			if v := c.Query("blobs"); v != "" && !strings.EqualFold(v, "false") {
				siblings[i]["size"], siblings[i]["blobId"] = f.Size, f.OID
				if f.LFS {
					siblings[i]["lfs"] = gin.H{"sha256": f.SHA256, "size": f.Size, "pointerSize": len(f.pointer())}
				}
			}
		}
		info["siblings"] = siblings
		c.JSON(http.StatusOK, info)
	}
}

func hfServeTree(c *gin.Context, m *hfManifest, commit, what, dir string) {
	entries := hfTree(m, dir, c.Query("recursive") == "true" || c.Query("recursive") == "True" || c.Query("recursive") == "1")
	if len(entries) == 0 {
		c.Header("X-Repo-Commit", commit)
		hfError(c, http.StatusNotFound, "EntryNotFound", dir+" does not exist in "+what)
		return
	}
	c.JSON(http.StatusOK, entries)
}

func hfServePaths(c *gin.Context, m *hfManifest) {
	paths, err := hfPaths(c)
	if err != nil {
		hfError(c, http.StatusBadRequest, "", "invalid request")
		return
	}
	out := []gin.H{}
	folders := hfFolders(m)
	for _, p := range paths {
		p = strings.Trim(p, "/")
		if f, ok := m.find(p); ok {
			out = append(out, f.info())
		} else if oid, ok := folders[p]; ok {
			out = append(out, hfFolder(p, oid))
		}
	}
	c.JSON(http.StatusOK, out)
}

func hfPaths(c *gin.Context) ([]string, error) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, hfMaxRequest)
	if strings.HasPrefix(c.ContentType(), "application/json") {
		var q struct {
			Paths []string `json:"paths"`
		}
		err := json.NewDecoder(c.Request.Body).Decode(&q)
		return q.Paths, err
	}
	err := c.Request.ParseForm()
	return c.Request.PostForm["paths"], err
}

// pointer is the text that Git keeps in place of a large file.
func (f hfFile) pointer() string {
	return fmt.Sprintf("version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n", f.SHA256, f.Size)
}

func (f hfFile) info() gin.H {
	out := gin.H{"type": "file", "path": f.Path, "size": f.Size, "oid": f.OID}
	if f.LFS {
		out["lfs"] = gin.H{"oid": f.SHA256, "size": f.Size, "pointerSize": len(f.pointer())}
	}
	return out
}

func hfFolder(p, oid string) gin.H {
	return gin.H{"type": "directory", "path": p, "size": 0, "oid": oid}
}

// hfFolders lists the folders with an ID that changes with their content.
func hfFolders(m *hfManifest) map[string]string {
	type sum struct{ bytes.Buffer }
	sums := map[string]*sum{}
	for _, f := range m.Files {
		for dir := path.Dir(f.Path); dir != "."; dir = path.Dir(dir) {
			if sums[dir] == nil {
				sums[dir] = &sum{}
			}
			fmt.Fprintf(sums[dir], "%s %s\n", f.OID, f.Path)
		}
	}
	out := map[string]string{}
	for dir, x := range sums {
		d := sha256.Sum256(x.Bytes())
		out[dir] = hex.EncodeToString(d[:20])
	}
	return out
}

// hfTree lists what is in a folder, or everything below it.
func hfTree(m *hfManifest, dir string, recursive bool) []gin.H {
	in := func(p string) bool {
		if recursive {
			return dir == "" || strings.HasPrefix(p, dir+"/")
		}
		return path.Dir(p) == cmp.Or(dir, ".")
	}
	out := []gin.H{}
	folders := hfFolders(m)
	for _, p := range sortedKeys(folders) {
		if in(p) {
			out = append(out, hfFolder(p, folders[p]))
		}
	}
	for _, f := range m.Files {
		if in(f.Path) {
			out = append(out, f.info())
		}
	}
	return out
}

func hfRefs(c *gin.Context, h hfHistory) {
	branches, tags := []gin.H{}, []gin.H{}
	for _, b := range h.branches() {
		if head, ok := h.head(b); ok {
			branches = append(branches, gin.H{"name": b, "ref": "refs/heads/" + b, "targetCommit": head.id})
		}
	}
	for _, x := range h {
		for _, t := range x.Tags {
			tags = append(tags, gin.H{"name": t, "ref": "refs/tags/" + t, "targetCommit": x.id})
		}
	}
	c.JSON(http.StatusOK, gin.H{"branches": branches, "tags": tags, "converts": []gin.H{}, "pullRequests": []gin.H{}})
}

// hfInfo describes a model as the Hub does, without its files.
func hfInfo(repo *models.Repository, name string, h hfHistory, commit hfCommit) gin.H {
	author, _, two := strings.Cut(name, "/")
	if !two {
		author = ""
	}
	info := gin.H{"id": name, "author": author, "sha": commit.id, "lastModified": commit.Time, "createdAt": h[len(h)-1].Time,
		"private": true, "gated": false, "disabled": false, "downloads": 0, "likes": 0, "usedStorage": commit.artifact.Size}
	tags := []any{}
	if commit.Card != nil {
		info["cardData"] = commit.Card
		for _, key := range []string{"pipeline_tag", "library_name"} {
			if v, ok := commit.Card[key].(string); ok {
				info[key] = v
				tags = append(tags, v)
			}
		}
		if list, ok := commit.Card["tags"].([]any); ok {
			tags = append(tags, list...)
		}
	}
	info["tags"] = tags
	if repo.Type == hfModel {
		info["modelId"] = name
	}
	return info
}

func (s *Service) hfList(c *gin.Context, repo *models.Repository) {
	all, err := s.hfHistories(c.Request.Context(), repo, "")
	if err != nil {
		s.hfFailed(c, hfRequest{repo: repo}, "list the models", err)
		return
	}
	limit := hfMaxList
	if n, err := strconv.Atoi(c.Query("limit")); err == nil && n > 0 {
		limit = min(n, limit)
	}
	search, author := strings.ToLower(c.Query("search")), c.Query("author")
	out := []gin.H{}
	for _, name := range sortedKeys(all) {
		if !strings.Contains(strings.ToLower(name), search) || author != "" && !strings.HasPrefix(name, author+"/") {
			continue
		}
		commit, ok := all[name].head(hfMain)
		if !ok {
			commit = all[name][0]
		}
		if out = append(out, hfInfo(repo, name, all[name], commit)); len(out) == limit {
			break
		}
	}
	c.JSON(http.StatusOK, out)
}

// hfServe sends a file. The download policy applies to the commit as a whole.
func (s *Service) hfServe(c *gin.Context, r hfRequest, rev, file string) {
	ctx := c.Request.Context()
	var a *models.Artifact
	if hfCommitRe.MatchString(rev) { // what clients ask for after they resolved the branch
		found, err := s.Backend.FindArtifact(ctx, r.repo, r.name, rev)
		if err != nil && !errors.Is(err, ErrNotFound) {
			s.hfFailed(c, r, "look up the commit", err)
			return
		}
		if err == nil && isHFCommit(found) {
			a = found
		}
	}
	if a == nil {
		_, commit, ok := s.hfRevision(c, r, rev)
		if !ok {
			return
		}
		found, err := s.Backend.FindArtifact(ctx, r.repo, r.name, commit.id) // with all the policy looks at
		if err != nil {
			s.hfFailed(c, r, "look up the commit", err)
			return
		}
		a = found
	}
	c.Header("X-Repo-Commit", a.Version)
	if err := s.checkDownload(ctx, a); err != nil {
		c.Header("X-SecureStor-Policy", "blocked")
		hfError(c, http.StatusForbidden, "", "blocked by SecureStor security policy: "+err.Error())
		return
	}
	m, err := s.hfFiles(ctx, r.repo, a)
	if err != nil {
		s.hfFailed(c, r, "read the commit", err)
		return
	}
	f, ok := m.find(file)
	if !ok {
		hfError(c, http.StatusNotFound, "EntryNotFound", file+" does not exist in "+r.what())
		return
	}
	blob, err := s.openBlob(ctx, r.repo, blobID(f.digest()))
	if err != nil {
		s.hfFailed(c, r, "read the file", err)
		return
	}
	defer blob.Close()
	c.Header("ETag", `"`+f.etag()+`"`)
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Content-Disposition", "attachment")
	serveBlob(c, "", "application/octet-stream", blob)
}

func (s *Service) hfWhoami(c *gin.Context) {
	p, _, status, msg := s.access(c, c.Param("repo"), hfModel, false)
	if status == http.StatusNotFound {
		p, _, status, msg = s.access(c, c.Param("repo"), hfDataset, false)
	}
	if status == http.StatusNotFound {
		msg = "no model or dataset repository " + c.Param("repo")
	}
	if status != 0 {
		hfError(c, status, "", msg)
		return
	}
	role := "read"
	if p.CanWrite() {
		role = "write"
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"type": "user", "id": p.UserID.String(), "name": p.Username, "fullname": p.Username, "orgs": []gin.H{},
		"auth": gin.H{"type": "access_token", "accessToken": gin.H{"displayName": "securestor", "role": role}}})
}

// --- model cards ------------------------------------------------------------

// hfCard reads the metadata at the start of a README.md: YAML between two lines of three dashes.
func hfCard(readme string) (map[string]any, error) {
	readme = strings.ReplaceAll(strings.TrimPrefix(readme, "\ufeff"), "\r\n", "\n")
	rest, ok := strings.CutPrefix(readme, "---\n")
	if !ok {
		return nil, nil
	}
	text, _, ok := strings.Cut("\n"+rest, "\n---")
	if !ok {
		return nil, nil
	}
	var card map[string]any
	if err := yaml.Unmarshal([]byte(text), &card); err != nil {
		return nil, err
	}
	return card, nil
}

// storableHFCard is the metadata as the database can keep it, or nil.
func storableHFCard(card map[string]any) map[string]any {
	raw, err := json.Marshal(card)
	if err != nil || len(raw) > hfMaxCardMeta || bytes.Contains(raw, []byte(`\u0000`)) {
		return nil
	}
	out, _ := jsonValue(card).(map[string]any)
	return out
}

func hfLicense(card map[string]any) string {
	v := card["license"]
	if list, ok := v.([]any); ok {
		var names []string
		for _, x := range list {
			if text, ok := x.(string); ok {
				names = append(names, text)
			}
		}
		v = strings.Join(names, ", ")
	}
	text, _ := v.(string)
	if len(text) > 100 {
		return ""
	}
	return text
}

func (s *Service) hfValidateCard(c *gin.Context) {
	var q struct {
		Content  string `json:"content"`
		RepoType string `json:"repoType"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, hfMaxRequest)).Decode(&q); err != nil {
		hfError(c, http.StatusBadRequest, "", "invalid request")
		return
	}
	if _, _, ok := s.hfAccess(c, cmp.Or(q.RepoType, hfModel), false); !ok {
		return
	}
	if _, err := hfCard(q.Content); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"errors": []gin.H{{"message": err.Error()}}, "warnings": []gin.H{}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"errors": []gin.H{}, "warnings": []gin.H{}})
}
