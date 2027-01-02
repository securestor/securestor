package registry

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/models"
)

// Models and datasets of the public Hub, read through a remote repository. The proxy
// (internal/handlers/proxy_huggingface.go) fetches and checks; what is shared with hosted
// repositories, such as the form of the answers, is here.

// HFError answers a Hugging Face client with an error.
func HFError(c *gin.Context, status int, code, msg string) { hfError(c, status, code, msg) }

// ValidHFName reports whether s can be the name of a model or dataset.
func ValidHFName(s string) bool { return strings.Count(s, "/") <= 1 && validHFName(s) }

// RemoteHFFile is a file of a commit on the Hub.
type RemoteHFFile struct {
	Size int64
	ETag string // the SHA-256 of a large file (LFS), else the ID that Git gives the file
	LFS  bool
}

// RemoteHFCommit is a commit on the Hub.
type RemoteHFCommit struct {
	ID       string
	Gated    bool      // only for accounts that accepted its terms
	Modified time.Time // when the commit was made
	Document []byte    // the Hub's description
	files    *hfManifest
}

// ParseRemoteHFCommit reads the Hub's description of a revision, with blobs=true.
func ParseRemoteHFCommit(data []byte) (*RemoteHFCommit, error) {
	var doc struct {
		SHA      string    `json:"sha"`
		Modified time.Time `json:"lastModified"`
		Gated    any       `json:"gated"` // false, or how access is given
		Siblings []struct {
			Name string `json:"rfilename"`
			Blob string `json:"blobId"`
			Size int64  `json:"size"`
			LFS  *struct {
				SHA256 string `json:"sha256"`
				Size   int64  `json:"size"`
			} `json:"lfs"`
		} `json:"siblings"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if !hfCommitRe.MatchString(doc.SHA) {
		return nil, errors.New("the Hub's answer names no commit")
	}
	commit := &RemoteHFCommit{ID: doc.SHA, Gated: doc.Gated != nil && doc.Gated != false, Modified: doc.Modified, Document: data, files: &hfManifest{}}
	for _, s := range doc.Siblings {
		f := hfFile{Path: s.Name, Size: s.Size, OID: s.Blob}
		if s.LFS != nil {
			f.LFS, f.SHA256, f.Size = true, s.LFS.SHA256, s.LFS.Size
		}
		commit.files.Files = append(commit.files.Files, f)
	}
	slices.SortFunc(commit.files.Files, func(a, b hfFile) int { return strings.Compare(a.Path, b.Path) })
	return commit, nil
}

// File finds a file.
func (r *RemoteHFCommit) File(name string) (RemoteHFFile, bool) {
	f, ok := r.files.find(name)
	return RemoteHFFile{Size: f.Size, ETag: f.etag(), LFS: f.LFS}, ok
}

// ServeTree lists a folder of the commit.
func (r *RemoteHFCommit) ServeTree(c *gin.Context, name, dir string) {
	hfServeTree(c, r.files, r.ID, name, dir)
}

// ServePaths describes the files and folders that the request asks about.
func (r *RemoteHFCommit) ServePaths(c *gin.Context) { hfServePaths(c, r.files) }

// hfFromRemote answers a read from the Hub, if repo is a remote repository, or a virtual one with
// a remote member and no hosted model called name. It reports false if hosted models answer.
func (s *Service) hfFromRemote(c *gin.Context, p *Principal, repo *models.Repository, name string, parts ...string) bool {
	m, err := s.remoteFor(c.Request.Context(), repo, name)
	switch {
	case err != nil:
		s.hfFailed(c, hfRequest{p: p, repo: repo, name: name}, "look up the name", err)
	case m == nil:
		return false
	default:
		escaped := make([]string, len(parts))
		for i, part := range parts {
			escaped[i] = url.PathEscape(part)
		}
		if status, msg := s.serveRemote(c, p, m, strings.Join(escaped, "/"), "/hf/"+repo.Name); status != 0 {
			hfError(c, status, "", msg)
		}
	}
	return true
}

// hfRemoteRead answers a read about one model from the Hub, if it is to.
func (s *Service) hfRemoteRead(c *gin.Context, r hfRequest, action string) bool {
	parts := []string{r.name}
	switch {
	case action == "" || action == "revision" || action == "auth-check":
		parts = append(parts, "info")
	case slices.Contains([]string{"tree", "paths-info", "commits", "refs", "resolve", "raw"}, action):
		if action == "raw" {
			action = "resolve"
		}
		parts = append(parts, action)
	default:
		return false
	}
	if len(r.rest) > 1 {
		for _, part := range r.rest[1:] {
			if part != "" { // of a slash at the end
				parts = append(parts, part)
			}
		}
	}
	return s.hfFromRemote(c, r.p, r.repo, r.name, parts...)
}
