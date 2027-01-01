package registry

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha1" // #nosec G505 -- Git names files by it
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
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/validation"
)

// An upload has three steps. The client asks how to send each file (preupload); it sends large
// and binary files to addresses it gets for them (the LFS batch request); and it sends the
// commit, which contains the small text files and names the others by digest.

const (
	hfMaxInline  = 1 << 20  // a text file up to this size is sent in the commit
	hfMaxLine    = 16 << 20 // one line of a commit, with some room for clients that decide otherwise
	hfMaxTitle   = 500
	hfMaxMessage = 10_000
)

// hfLock keeps changes of one model apart, on all replicas when s.Lock is set.
func (s *Service) hfLock(ctx context.Context, r hfRequest) (release func(), err error) {
	s.hfChanging.Lock() // so that this server waits with one database connection at most
	if s.Lock == nil {
		return s.hfChanging.Unlock, nil
	}
	unlock, err := s.Lock(ctx, "hf:"+r.repo.ID.String()+":"+r.name)
	if err != nil {
		s.hfChanging.Unlock()
		return nil, err
	}
	return func() { unlock(); s.hfChanging.Unlock() }, nil
}

func hfWebURL(c *gin.Context, repo *models.Repository, name string) string {
	base := externalBase(c) + "/hf/" + url.PathEscape(c.Param("repo")) + "/"
	if repo.Type == hfDataset {
		base += "datasets/"
	}
	return base + name
}

// hfCreate answers hf repo create, which hf upload runs first. There is nothing to store before
// the first commit.
func (s *Service) hfCreate(c *gin.Context) {
	var q struct {
		Name         string  `json:"name"`
		Organization *string `json:"organization"`
		Type         string  `json:"type"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)).Decode(&q); err != nil {
		hfError(c, http.StatusBadRequest, "", "invalid request")
		return
	}
	format := cmp.Or(q.Type, hfModel)
	if format != hfModel && format != hfDataset {
		hfError(c, http.StatusBadRequest, "", "SecureStor stores models and datasets, not a "+format)
		return
	}
	p, repo, ok := s.hfAccess(c, format, true)
	if !ok {
		return
	}
	name := q.Name
	if q.Organization != nil && *q.Organization != "" {
		name = *q.Organization + "/" + name
	} else if name != "" {
		name = p.Username + "/" + name // as the Hub does
		if !validHFName(name) {
			hfError(c, http.StatusBadRequest, "", "give the name with an owner, such as my-team/"+q.Name)
			return
		}
	}
	if !validHFName(name) {
		hfError(c, http.StatusBadRequest, "", "invalid name "+name)
		return
	}
	r := hfRequest{p: p, repo: repo, name: name}
	h, err := s.hfHistory(c.Request.Context(), repo, name)
	if err != nil {
		s.hfFailed(c, r, "read the history", err)
		return
	}
	link := hfWebURL(c, repo, name)
	if len(h) > 0 {
		c.Header("X-Error-Message", "You already created this "+format+" repo")
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "You already created this " + format + " repo", "url": link})
		return
	}
	c.JSON(http.StatusOK, gin.H{"url": link, "name": name, "id": name})
}

// hfTarget finds the commit that a new one on the branch follows. There is none for the first.
func (s *Service) hfTarget(c *gin.Context, r hfRequest, branch string) (h hfHistory, head *hfCommit, ok bool) {
	if v := c.Query("create_pr"); v != "" && v != "0" {
		hfError(c, http.StatusBadRequest, "", "SecureStor has no pull requests for models. Upload to a branch instead (--revision)")
		return nil, nil, false
	}
	h, err := s.hfHistory(c.Request.Context(), r.repo, r.name)
	if err != nil {
		s.hfFailed(c, r, "read the history", err)
		return nil, nil, false
	}
	if commit, ok := h.head(branch); ok {
		return h, &commit, true
	}
	if !validHFRef(branch) {
		hfError(c, http.StatusBadRequest, "", branch+" is not a valid branch name")
		return nil, nil, false
	}
	if _, isTag := h.tag(branch); isTag {
		hfError(c, http.StatusBadRequest, "", branch+" is a tag; upload to a branch")
		return nil, nil, false
	}
	if len(h) > 0 && branch != hfMain {
		hfError(c, http.StatusNotFound, "RevisionNotFound", "no branch "+branch+" of "+r.what())
		return nil, nil, false
	}
	return h, nil, true
}

func validHFRef(name string) bool {
	return hfRefRe.MatchString(name) && !strings.Contains(name, "..") && !strings.Contains(name, "//") &&
		!strings.HasSuffix(name, "/") && !strings.HasSuffix(name, ".lock") && !strings.HasPrefix(name, "refs/") && !hfCommitRe.MatchString(name)
}

func (s *Service) hfPreupload(c *gin.Context, r hfRequest, branch string) {
	var q struct {
		Files []struct {
			Path   string `json:"path"`
			Sample string `json:"sample"`
			Size   int64  `json:"size"`
		} `json:"files"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, hfMaxRequest)).Decode(&q); err != nil {
		hfError(c, http.StatusBadRequest, "", "invalid request")
		return
	}
	_, head, ok := s.hfTarget(c, r, branch)
	if !ok {
		return
	}
	now := &hfManifest{}
	if head != nil {
		m, err := s.hfFiles(c.Request.Context(), r.repo, head.artifact)
		if err != nil {
			s.hfFailed(c, r, "read the commit", err)
			return
		}
		now = m
	}
	out := make([]gin.H, len(q.Files))
	for i, f := range q.Files {
		if err := validHFPath(f.Path); err != nil {
			hfError(c, http.StatusBadRequest, "", err.Error())
			return
		}
		mode := "lfs"
		if sample, err := base64.StdEncoding.DecodeString(f.Sample); err == nil && f.Size <= hfMaxInline && isText(sample) {
			mode = "regular"
		}
		out[i] = gin.H{"path": f.Path, "uploadMode": mode, "shouldIgnore": false}
		if old, ok := now.find(f.Path); ok {
			out[i]["oid"] = old.etag() // the client leaves out a file that did not change
		}
	}
	c.JSON(http.StatusOK, gin.H{"files": out})
}

// isText reports whether the start of a file is text. The last character can be cut off.
func isText(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	for range utf8.UTFMax {
		if utf8.Valid(b) {
			return true
		}
		b = b[:len(b)-1]
	}
	return false
}

func validHFPath(p string) error {
	switch {
	case p == "" || len(p) > hfMaxPath || !utf8.ValidString(p) || strings.ContainsFunc(p, unicode.IsControl):
		return fmt.Errorf("invalid file name %.100q", p)
	case path.Clean("/"+p) != "/"+p || strings.Contains(p, `\`) || p == ".git" || strings.HasPrefix(p, ".git/"):
		return fmt.Errorf("invalid file name %.100q", p)
	}
	return nil
}

// --- large files ------------------------------------------------------------

func (s *Service) hfBatch(c *gin.Context, r hfRequest) {
	type object struct {
		OID     string `json:"oid"`
		Size    int64  `json:"size"`
		Error   gin.H  `json:"error,omitempty"`
		Actions gin.H  `json:"actions,omitempty"`
	}
	var q struct {
		Operation string   `json:"operation"`
		Objects   []object `json:"objects"`
	}
	if c.Request.Method != http.MethodPost {
		hfError(c, http.StatusMethodNotAllowed, "", "method not allowed")
		return
	}
	if err := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, hfMaxRequest)).Decode(&q); err != nil || len(q.Objects) > 1000 {
		hfError(c, http.StatusBadRequest, "", "invalid request")
		return
	}
	if q.Operation != "upload" {
		hfError(c, http.StatusBadRequest, "", "only uploads use this address; use hf download, not git")
		return
	}
	ctx := c.Request.Context()
	for i, o := range q.Objects {
		q.Objects[i].Error, q.Objects[i].Actions = nil, nil
		digest := "sha256:" + o.OID
		if !digestRe.MatchString(digest) || o.Size < 0 {
			q.Objects[i].Error = gin.H{"code": 422, "message": "invalid object"}
			continue
		}
		if o.Size > s.maxBlob() {
			q.Objects[i].Error = gin.H{"code": 413, "message": fmt.Sprintf("the file is larger than %d MB, the limit of this server (REGISTRY_MAX_BLOB_MB)", s.maxBlob()>>20)}
			continue
		}
		// As for Docker layers: a file that is here is kept for the commit, not sent again
		if _, err := s.Backend.HoldBlobs(ctx, r.repo, []string{blobID(digest)}, false); err != nil {
			s.hfFailed(c, r, "check the files", err)
			return
		}
		if size, err := s.blobSize(ctx, r.repo, blobID(digest)); err == nil && size == o.Size {
			continue
		} else if err != nil && !errors.Is(err, ErrNotFound) {
			s.hfFailed(c, r, "check the files", err)
			return
		}
		id := uuid.NewString()
		sess := uploadSession{TenantID: r.repo.TenantID, RepoID: r.repo.ID, Image: r.name, Created: time.Now(), SHA256: o.OID, Size: o.Size}
		if err := s.uploads().Create(ctx, id, sess); err != nil {
			s.hfFailed(c, r, "prepare the upload", err)
			return
		}
		q.Objects[i].Actions = gin.H{"upload": gin.H{"href": externalBase(c) + "/hf/" + url.PathEscape(c.Param("repo")) + "/lfs/" + id}}
	}
	body, err := json.Marshal(gin.H{"transfer": "basic", "objects": q.Objects})
	if err != nil {
		s.hfFailed(c, r, "prepare the upload", err)
		return
	}
	c.Data(http.StatusOK, "application/vnd.git-lfs+json", body)
}

// hfReceive takes a large file. The client sends no credentials here, as the Hub gives out
// addresses of an object store: the random ID, which hfBatch gave to a client that may write,
// allows to store the one file with that digest and nothing else.
func (s *Service) hfReceive(c *gin.Context, id string) {
	ctx := c.Request.Context()
	parsed, err := uuid.Parse(id)
	if err != nil {
		hfError(c, http.StatusNotFound, "", "unknown upload")
		return
	}
	id = parsed.String() // Parse accepts other spellings; the ID becomes a file name
	uploads := s.uploads()
	sess, _, err := uploads.Load(ctx, id)
	if err != nil || sess.SHA256 == "" || time.Since(sess.Created) > uploadSessionTTL {
		hfError(c, http.StatusNotFound, "", "unknown upload; start it again")
		return
	}
	ctx = database.WithTenantScope(ctx, sess.TenantID)
	c.Request = c.Request.WithContext(ctx)
	if s.TenantStatus != nil {
		if status, err := s.TenantStatus(ctx, sess.TenantID); err != nil {
			hfError(c, http.StatusServiceUnavailable, "", "could not check the status of your organization, try again")
			return
		} else if status == "suspended" || status == "pending_deletion" {
			hfError(c, http.StatusForbidden, "", "your organization cannot upload files now")
			return
		}
	}
	r := hfRequest{repo: &models.Repository{ID: sess.RepoID, TenantID: sess.TenantID, RepositoryType: "local"}, name: sess.Image}
	if err := os.MkdirAll(s.UploadDir, 0o700); err != nil {
		s.hfFailed(c, r, "store the upload", err)
		return
	}
	tmp, err := os.CreateTemp(s.UploadDir, "hf-*.data")
	if err != nil {
		s.hfFailed(c, r, "store the upload", err)
		return
	}
	defer removeTemp(tmp)
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(c.Request.Body, sess.Size+1))
	if err != nil {
		slog.WarnContext(ctx, "hugging face upload ended early", "component", "registry", "repository_id", sess.RepoID, "bytes", n, "error", err)
		hfError(c, http.StatusInternalServerError, "", "the upload ended too early") // the client tries again
		return
	}
	if n != sess.Size || hex.EncodeToString(h.Sum(nil)) != sess.SHA256 {
		hfError(c, http.StatusBadRequest, "", "the file is not the one that was announced: its size or checksum differs. Upload it again")
		return
	}
	digest := "sha256:" + sess.SHA256
	err = s.storeContent(ctx, r.repo, digest, func() (io.ReadCloser, error) { return io.NopCloser(io.NewSectionReader(tmp, 0, n)), nil })
	if err != nil {
		s.hfFailed(c, r, "store the file", err)
		return
	}
	uploads.Remove(context.WithoutCancel(ctx), id)
	c.Header("ETag", `"`+sess.SHA256+`"`)
	c.Status(http.StatusOK)
}

// --- commits ----------------------------------------------------------------

type hfChange struct {
	key  string // file, lfsFile, deletedFile, deletedFolder
	file hfFile // or only its path
}

type hfCommitRequest struct {
	title, message, parent string
	changes                []hfChange
	readme                 string
}

// hfRefused is an error the client is told.
type hfRefused struct {
	status    int
	code, msg string
}

func (e *hfRefused) Error() string { return e.msg }

func hfBad(format string, args ...any) error {
	return &hfRefused{http.StatusBadRequest, "", fmt.Sprintf(format, args...)}
}

// hfAnswer sends an error of a push.
func (s *Service) hfAnswer(c *gin.Context, r hfRequest, what string, err error) {
	var refused *hfRefused
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &refused):
		hfError(c, refused.status, refused.code, refused.msg)
	case errors.As(err, &tooLarge):
		hfError(c, http.StatusRequestEntityTooLarge, "", "the commit is too large; upload fewer files at once")
	case errors.Is(err, repository.ErrSameFile):
		hfError(c, http.StatusForbidden, "", err.Error())
	case errors.Is(err, repository.ErrUnderLegalHold), errors.Is(err, repository.ErrPromoted), repository.ReleaseViolation(err) != nil:
		hfError(c, http.StatusForbidden, "", "the commit is protected and cannot be changed: "+err.Error())
	default:
		s.hfFailed(c, r, what, err)
	}
}

// readHFLine reads a line without its end. At the end of the input it returns io.EOF.
func readHFLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > hfMaxLine {
			return nil, &hfRefused{http.StatusRequestEntityTooLarge, "", "a file in the commit is too large to be sent as text"}
		}
		line = append(line, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if line = bytes.TrimSpace(line); len(line) > 0 && errors.Is(err, io.EOF) {
			return line, nil
		}
		return line, err
	}
}

// hfReadCommit reads a commit, one JSON document per line, and stores the files in it.
func (s *Service) hfReadCommit(ctx context.Context, repo *models.Repository, body io.Reader) (*hfCommitRequest, error) {
	out := &hfCommitRequest{}
	br := bufio.NewReaderSize(body, 64<<10)
	for {
		line, err := readHFLine(br)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(line) == 0 {
			continue
		}
		var op struct {
			Key   string `json:"key"`
			Value struct {
				Summary, Description, ParentCommit string
				Path, Content, Encoding, OID       string
				Size                               *int64
			} `json:"value"`
		}
		if err := json.Unmarshal(line, &op); err != nil {
			return nil, hfBad("the commit is not valid JSON")
		}
		v := op.Value
		if op.Key == "header" {
			out.title, out.message, out.parent = hfText(v.Summary, hfMaxTitle), hfText(v.Description, hfMaxMessage), v.ParentCommit
			continue
		}
		if op.Key == "deletedFolder" {
			v.Path = strings.TrimSuffix(v.Path, "/")
		}
		if err := validHFPath(v.Path); err != nil {
			return nil, hfBad("%v", err)
		}
		if len(out.changes) >= hfMaxFiles {
			return nil, hfBad("a commit can change up to %d files", hfMaxFiles)
		}
		change := hfChange{op.Key, hfFile{Path: v.Path}}
		switch op.Key {
		case "deletedFile", "deletedFolder":
		case "file":
			data := []byte(v.Content)
			if v.Encoding == "base64" {
				if data, err = base64.StdEncoding.DecodeString(v.Content); err != nil {
					return nil, hfBad("the content of %s is not valid base64", v.Path)
				}
			}
			sum := sha256.Sum256(data)
			change.file.Size, change.file.SHA256, change.file.OID = int64(len(data)), hex.EncodeToString(sum[:]), gitOID(data)
			if err := s.storeContent(ctx, repo, change.file.digest(), func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }); err != nil {
				return nil, err
			}
			if v.Path == "README.md" && len(data) <= hfMaxCard {
				out.readme = string(data)
			}
		case "lfsFile":
			digest := "sha256:" + v.OID
			if !digestRe.MatchString(digest) {
				return nil, hfBad("the checksum of %s is not a SHA-256", v.Path)
			}
			change.file.SHA256, change.file.LFS = strings.TrimPrefix(digest, "sha256:"), true
			size, err := s.blobSize(ctx, repo, blobID(digest))
			if errors.Is(err, ErrNotFound) || err == nil && v.Size != nil && *v.Size != size {
				return nil, hfBad("%s was not uploaded; upload it again", v.Path)
			}
			if err != nil {
				return nil, err
			}
			change.file.Size = size
			change.file.OID = gitOID([]byte(change.file.pointer()))
		default:
			return nil, hfBad("SecureStor does not support %.50q in a commit", op.Key)
		}
		out.changes = append(out.changes, change)
	}
	out.title = cmp.Or(out.title, "Upload files")
	return out, nil
}

func gitOID(data []byte) string {
	h := sha1.New() // #nosec G401 -- as above; SecureStor itself goes by SHA-256
	fmt.Fprintf(h, "blob %d\x00", len(data))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// hfText is a text of the client that the database can keep.
func hfText(v string, limit int) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, strings.ToValidUTF8(v, ""))
	if r := []rune(v); len(r) > limit {
		v = string(r[:limit])
	}
	return v
}

// hfApply makes the list of files after the changes.
func hfApply(before []hfFile, changes []hfChange) ([]hfFile, error) {
	files := map[string]hfFile{}
	for _, f := range before {
		files[f.Path] = f
	}
	for _, x := range changes {
		p := x.file.Path
		switch x.key {
		case "deletedFile":
			if _, ok := files[p]; !ok {
				return nil, &hfRefused{http.StatusNotFound, "EntryNotFound", "A file with this name doesn't exist: " + p}
			}
			delete(files, p)
		case "deletedFolder":
			n := len(files)
			maps.DeleteFunc(files, func(k string, _ hfFile) bool { return strings.HasPrefix(k, p+"/") })
			if len(files) == n {
				return nil, &hfRefused{http.StatusNotFound, "EntryNotFound", "A folder with this name doesn't exist: " + p}
			}
		default:
			files[p] = x.file
		}
	}
	if len(files) == 0 {
		return nil, hfBad("the commit would leave no files. Delete the model in the SecureStor web interface instead")
	}
	if len(files) > hfMaxFiles {
		return nil, hfBad("a model or dataset can have up to %d files, and this one would have %d. Pack small files into archives", hfMaxFiles, len(files))
	}
	out := make([]hfFile, 0, len(files))
	for _, p := range sortedKeys(files) {
		for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
			if _, ok := files[dir]; ok {
				return nil, hfBad("%s cannot be both a file and a folder", dir)
			}
		}
		out = append(out, files[p])
	}
	return out, nil
}

func (s *Service) hfPush(c *gin.Context, r hfRequest, branch string) {
	ctx := c.Request.Context()
	if _, _, ok := s.hfTarget(c, r, branch); !ok { // before anything is stored
		return
	}
	req, err := s.hfReadCommit(ctx, r.repo, http.MaxBytesReader(c.Writer, c.Request.Body, max(s.maxBlob(), hfMaxLine)))
	if err != nil {
		s.hfAnswer(c, r, "store the files", err)
		return
	}
	unlock, err := s.hfLock(ctx, r)
	if err != nil {
		s.hfFailed(c, r, "start the commit", err)
		return
	}
	defer unlock()
	_, head, ok := s.hfTarget(c, r, branch)
	if !ok {
		return
	}
	if req.parent != "" && (head == nil || !strings.HasPrefix(head.id, req.parent)) {
		hfError(c, http.StatusPreconditionFailed, "", "A commit has happened since. Please refresh and try again.")
		return
	}
	a, err := s.hfRecord(c, r, branch, head, req)
	if err != nil {
		s.hfAnswer(c, r, "record the commit", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true, "commitOid": a, "commitUrl": hfWebURL(c, r.repo, r.name) + "/commit/" + a, "hookOutput": ""})
}

// hfRecord makes the commit and returns its ID.
func (s *Service) hfRecord(c *gin.Context, r hfRequest, branch string, head *hfCommit, req *hfCommitRequest) (string, error) {
	ctx := c.Request.Context()
	var before []hfFile
	info := hfMeta{Branch: branch, Number: 1, Author: r.p.Username, Time: time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
		Title: req.title, Message: req.message}
	if head != nil {
		old, err := s.hfFiles(ctx, r.repo, head.artifact)
		if err != nil {
			return "", err
		}
		before, info.Parent, info.Card = old.Files, head.id, head.Card
		if head.Branch == branch {
			info.Number = head.Number + 1
		}
	}
	files, err := hfApply(before, req.changes)
	if err != nil {
		return "", err
	}
	if head != nil && slices.Equal(files, before) {
		return head.id, nil // nothing changed
	}
	var size int64
	digests := []string{}
	for _, f := range files {
		size += f.Size
		digests = append(digests, f.digest())
	}
	slices.Sort(digests)
	digests = slices.Compact(digests)
	if limit := maxScanImageBlobs * s.maxBlob(); size > limit {
		return "", &hfRefused{http.StatusRequestEntityTooLarge, "", fmt.Sprintf("the files have %d MB together; this server scans up to %d MB (%d times REGISTRY_MAX_BLOB_MB)", size>>20, limit>>20, maxScanImageBlobs)}
	}
	readme := slices.IndexFunc(files, func(f hfFile) bool { return f.Path == "README.md" })
	if readme < 0 {
		info.Card = nil
	} else if slices.ContainsFunc(req.changes, func(x hfChange) bool { return x.file.Path == "README.md" }) {
		card, _ := hfCard(req.readme) // a card that is not valid says nothing
		info.Card = storableHFCard(card)
	}

	body, err := json.Marshal(hfManifest{MediaType: hfMediaType, Name: r.name, Branch: branch, Parent: info.Parent,
		Author: info.Author, Time: info.Time, Title: info.Title, Message: info.Message, Files: files})
	if err != nil {
		return "", err
	}
	digest := sha256Digest(body)
	id := strings.TrimPrefix(digest, "sha256:")[:40]
	if err := validation.ArtifactFields(r.name, id, "", nil); err != nil {
		return "", hfBad("invalid name: %v", err)
	}
	if err := s.putBlob(ctx, r.repo, manifestID(digest), body); err != nil {
		return "", err
	}
	meta := map[string]interface{}{
		"media_type":        hfMediaType,
		"layer_digests":     digests,
		"original_filename": path.Base(r.name) + "-" + id[:12] + ".tar",
		hfMetaKey:           jsonValue(info),
	}
	if license := hfLicense(info.Card); license != "" {
		meta["license"] = license
	}
	a := s.newArtifact(r.p, r.repo, r.name, id, size, digest, manifestID(digest), meta)
	if err := s.publish(ctx, r.repo, a, manifestID(digest)); err != nil {
		return "", err
	}
	// As for Docker images: a delete may have removed a file since it was looked for. From here
	// on the record protects them.
	ids := make([]string, len(digests))
	for i, d := range digests {
		ids[i] = blobID(d)
	}
	if missing, err := s.missingBlob(ctx, r.repo, ids); err != nil || missing != "" {
		if derr := s.Backend.DeleteArtifact(context.WithoutCancel(ctx), a); derr != nil {
			slog.ErrorContext(ctx, "incomplete commit was not removed", "component", "registry", "repository_id", r.repo.ID, "name", r.name, "version", id, "error", derr)
		}
		if err != nil {
			return "", err
		}
		return "", hfBad("a file was deleted during the upload; upload again")
	}
	s.audit(c, r.p, "registry.push", r.repo.Type, r.repo, a, true, "")
	s.scan(a)
	return id, nil
}

// --- branches and tags ------------------------------------------------------

func (s *Service) hfRef(c *gin.Context, r hfRequest, kind, ref string) {
	var q struct {
		StartingPoint string `json:"startingPoint"`
		Tag           string `json:"tag"`
	}
	create := c.Request.Method == http.MethodPost
	if !create && c.Request.Method != http.MethodDelete {
		hfError(c, http.StatusMethodNotAllowed, "", "method not allowed")
		return
	}
	if create {
		if err := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)).Decode(&q); err != nil && !errors.Is(err, io.EOF) {
			hfError(c, http.StatusBadRequest, "", "invalid request")
			return
		}
	}
	name, start := ref, cmp.Or(q.StartingPoint, hfMain)
	if kind == "tag" && create {
		name, start = q.Tag, ref // the URL has the revision to tag
	}
	if !validHFRef(name) {
		hfError(c, http.StatusBadRequest, "", "invalid name "+name)
		return
	}
	unlock, err := s.hfLock(c.Request.Context(), r)
	if err != nil {
		s.hfFailed(c, r, "change the "+kind, err)
		return
	}
	defer unlock()
	h, err := s.hfHistory(c.Request.Context(), r.repo, r.name)
	if err != nil {
		s.hfFailed(c, r, "read the history", err)
		return
	}
	if create {
		err = s.hfCreateRef(c, r, h, kind, name, start)
	} else {
		err = s.hfDeleteRef(c, r, h, kind, name)
	}
	if err != nil {
		s.hfAnswer(c, r, "change the "+kind, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{})
}

func (s *Service) hfCreateRef(c *gin.Context, r hfRequest, h hfHistory, kind, name, start string) error {
	if len(h) == 0 && kind == "branch" {
		return nil // the first commit makes it
	}
	_, isTag := h.tag(name)
	if _, isBranch := h.head(name); isBranch || isTag {
		return &hfRefused{http.StatusConflict, "", "Reference already exists: " + name}
	}
	at, ok := h.find(start)
	if !ok {
		return &hfRefused{http.StatusNotFound, "RevisionNotFound", "no branch, tag or commit " + start + " of " + r.what()}
	}
	return s.hfUpdate(c, r, at, kind+" "+name+" created", func(m *hfMeta) {
		if kind == "tag" {
			m.Tags = append(m.Tags, name)
		} else {
			m.Branches = append(m.Branches, name)
		}
	})
}

// hfDeleteRef removes a name. Its commits stay, until they are deleted like other artifacts.
func (s *Service) hfDeleteRef(c *gin.Context, r hfRequest, h hfHistory, kind, name string) error {
	if kind == "branch" && name == hfMain {
		return hfBad("the branch main cannot be deleted")
	}
	is := func(n string) bool { return n == name }
	found := false
	for _, x := range h {
		if kind == "tag" && !slices.Contains(x.Tags, name) || kind == "branch" && x.Branch != name && !slices.Contains(x.Branches, name) {
			continue
		}
		found = true
		if err := s.hfUpdate(c, r, x, kind+" "+name+" deleted", func(m *hfMeta) {
			if kind == "tag" {
				m.Tags = slices.DeleteFunc(m.Tags, is)
				return
			}
			m.Branches = slices.DeleteFunc(m.Branches, is)
			if m.Branch == name {
				m.Branch = ""
			}
		}); err != nil {
			return err
		}
	}
	if !found {
		return &hfRefused{http.StatusNotFound, "RevisionNotFound", "no " + kind + " " + name + " of " + r.what()}
	}
	return nil
}

// hfUpdate changes what a commit's record says; its content stays, and so do its scans.
func (s *Service) hfUpdate(c *gin.Context, r hfRequest, x hfCommit, what string, change func(*hfMeta)) error {
	ctx := c.Request.Context()
	stored, err := s.Backend.FindArtifact(ctx, r.repo, r.name, x.id)
	if err != nil {
		return err
	}
	now, ok := parseHFCommit(stored)
	if !ok {
		return errors.New("the commit's record is damaged")
	}
	change(&now.hfMeta)
	a := *stored
	a.Metadata = maps.Clone(stored.Metadata)
	a.Metadata[hfMetaKey] = jsonValue(now.hfMeta)
	if err := s.Backend.SaveArtifact(ctx, &a); err != nil {
		return err
	}
	s.audit(c, r.p, "registry.push", r.repo.Type, r.repo, &a, true, what)
	return nil
}
