package handlers

import (
	"context"
	"encoding/hex"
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

	"github.com/securestor/securestor/internal/registry"
)

// The Hugging Face Hub. The registry's endpoint (internal/registry/huggingface.go) reads the
// client's request and asks for one of these, each part escaped:
//
//	list
//	<name>/<refs|commits|info|tree|paths-info|resolve>/<revision>/<path>...
//
// The Hub says in one answer which commit a branch is at and which files that has, with their
// checksums. All the rest is answered from that, and files are cached by commit.

var (
	hfRepoRe     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)?$`)
	hfRevisionRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/-]{0,199}$`)
	hfListParams = []string{"search", "author", "filter", "sort", "direction", "limit", "pipeline_tag", "library", "language", "full", "config", "cardData"}

	// Text and pictures, which the libraries only read
	hfPlain = []string{".md", ".gitattributes", ".gitignore", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp"}
	// The same for models. In a dataset these are the data.
	hfPlainModel = []string{".json", ".txt", ".yaml", ".yml"}
)

// hfScanned reports whether a file is scanned before it is served.
func hfScanned(artifactType, file string) bool {
	file = strings.ToLower(path.Base(file))
	return !hasAnySuffix(file, hfPlain) && (artifactType == "dataset" || !hasAnySuffix(file, hfPlainModel))
}

// ProxyHuggingFace serves the paths above, for kind model or dataset.
func (h *RemoteProxyHandler) ProxyHuggingFace(c *gin.Context, kind string) {
	segs := strings.Split(strings.Trim(c.Param("path"), "/"), "/")
	for i, seg := range segs {
		text, err := url.PathUnescape(seg)
		if err != nil || text == "" || text == "." || text == ".." || strings.ContainsFunc(text, unicode.IsControl) || strings.Contains(text, `\`) {
			respondProxyError(c, kind, http.StatusBadRequest, "invalid_path", "invalid path")
			return
		}
		segs[i] = text
	}
	api := h.cfg.upstreams.huggingFace + "/api/" + kind + "s"
	if len(segs) == 1 && segs[0] == "list" {
		q := url.Values{}
		for _, k := range hfListParams {
			if v := c.QueryArray(k); len(v) > 0 {
				q[k] = v
			}
		}
		query := q.Encode()
		if len(query) > 300 {
			respondProxyError(c, kind, http.StatusBadRequest, "invalid_query", "search query too long")
			return
		}
		h.proxyArtifact(c, h.hfMetadataSpec(kind, "list", query, api+"?"+query, true))
		return
	}
	name := segs[0]
	if len(segs) < 2 || !hfRepoRe.MatchString(name) || !registry.ValidHFName(name) {
		registry.HFError(c, http.StatusNotFound, "RepoNotFound", "invalid name")
		return
	}
	action, rest := segs[1], segs[2:]
	revision := "main"
	if len(rest) > 0 {
		revision = rest[0]
	}
	if !hfRevisionRe.MatchString(revision) || strings.Contains(revision, "..") {
		registry.HFError(c, http.StatusNotFound, "RevisionNotFound", "invalid revision")
		return
	}
	switch action {
	case "refs":
		h.proxyArtifact(c, h.hfMetadataSpec(kind, name+"/refs", "", api+"/"+name+"/refs", true))
		return
	case "commits":
		h.proxyArtifact(c, h.hfMetadataSpec(kind, name+"/commits/"+revision, "", api+"/"+name+"/commits/"+url.PathEscape(revision), true))
		return
	}

	commit, err := h.hfCommit(c.Request.Context(), kind, name, revision)
	if err != nil {
		h.hfLookupFailed(c, kind, name, revision, err)
		return
	}
	commit = h.hfSettled(c, kind, name, revision, commit)
	file := ""
	if len(rest) > 1 {
		file = strings.Join(rest[1:], "/")
	}
	switch action {
	case "info":
		c.Header("Cache-Control", "no-cache")
		if c.Request.Method == http.MethodHead {
			c.Status(http.StatusOK)
			return
		}
		c.Data(http.StatusOK, "application/json; charset=utf-8", commit.Document)
	case "tree":
		commit.ServeTree(c, name, file)
	case "paths-info":
		commit.ServePaths(c)
	case "resolve":
		h.hfFile(c, kind, name, revision, file, commit)
	default:
		registry.HFError(c, http.StatusNotFound, "", "not found")
	}
}

func (h *RemoteProxyHandler) hfMetadataSpec(kind, artifactPath, query, remoteURL string, mutable bool) *proxySpec {
	return &proxySpec{
		artifactType: kind, artifactPath: artifactPath, variant: query, remoteURL: remoteURL, accept: "application/json",
		contentType: "application/json", maxBytes: h.cfg.maxMetadataBytes, mutable: mutable, skipGate: true,
	}
}

// hfCommit reads what the Hub says about a revision.
func (h *RemoteProxyHandler) hfCommit(ctx context.Context, kind, name, revision string) (*registry.RemoteHFCommit, error) {
	if h.store == nil {
		return nil, errors.New("proxy cache is not available")
	}
	fixed := gitCommitRe.MatchString(revision)
	data, err := h.metadata(ctx, h.hfMetadataSpec(kind, name+"/revision/"+revision, "blobs=true",
		h.cfg.upstreams.huggingFace+"/api/"+kind+"s/"+name+"/revision/"+url.PathEscape(revision)+"?blobs=true", !fixed))
	if err != nil {
		return nil, err
	}
	commit, err := registry.ParseRemoteHFCommit(data)
	if err != nil {
		return nil, err
	}
	if fixed && commit.ID != revision {
		return nil, fmt.Errorf("asked for commit %s, and the Hub answered with %s", revision, commit.ID)
	}
	return commit, nil
}

func (h *RemoteProxyHandler) hfLookupFailed(c *gin.Context, kind, name, revision string, err error) {
	var status *upstreamStatusError
	if errors.As(err, &status) {
		switch status.status {
		case http.StatusUnauthorized, http.StatusForbidden: // what the Hub says about one that does not exist, too
			registry.HFError(c, http.StatusNotFound, "RepoNotFound", "no public "+kind+" "+name+" on Hugging Face")
			return
		case http.StatusNotFound:
			registry.HFError(c, http.StatusNotFound, "RevisionNotFound", "no branch, tag or commit "+revision+" of "+kind+" "+name)
			return
		}
	}
	slog.ErrorContext(c.Request.Context(), "hugging face lookup failed", "component", "proxy", "type", kind, "error", err)
	respondFetchError(c, kind, err)
}

func (h *RemoteProxyHandler) hfFile(c *gin.Context, kind, name, revision, file string, commit *registry.RemoteHFCommit) {
	c.Header("X-Repo-Commit", commit.ID)
	f, ok := commit.File(file)
	if !ok {
		registry.HFError(c, http.StatusNotFound, "EntryNotFound", file+" does not exist in "+kind+" "+name)
		return
	}
	if commit.Gated {
		registry.HFError(c, http.StatusForbidden, "GatedRepo", kind+" "+name+" can only be downloaded with a Hugging Face account that has accepted its terms. SecureStor uses no account: download it yourself and upload it to a "+kind+" repository")
		return
	}
	spec := &proxySpec{
		artifactType: kind, artifactPath: name + "/resolve/" + commit.ID + "/" + file,
		maxBytes: h.cfg.maxModelBytes, contentType: "application/octet-stream", etag: f.ETag, moves: revision != commit.ID,
		skipGate: !hfScanned(kind, file),
	}
	if len(spec.cacheKey()) > 500 { // the length that a record of the cache can have
		registry.HFError(c, http.StatusBadRequest, "", "the name of this file is too long for SecureStor")
		return
	}
	c.Header("Content-Disposition", "attachment")
	if c.Request.Method == http.MethodHead {
		// Clients ask for this before each download. What it says is known without the file.
		c.Header("ETag", `"`+f.ETag+`"`)
		c.Header("Accept-Ranges", "bytes")
		c.Header("Content-Type", spec.contentType)
		c.Header("Content-Length", strconv.FormatInt(f.Size, 10))
		c.Status(http.StatusOK)
		c.Writer.WriteHeaderNow()
		return
	}
	want, err := hex.DecodeString(f.ETag)
	check := integrityCheck{algo: gitBlob + strconv.FormatInt(f.Size, 10), want: want, source: "Hugging Face file ID"}
	if f.LFS {
		check.algo = "sha256"
	}
	if err != nil || !slices.Contains([]int{20, 32}, len(want)) {
		registry.HFError(c, http.StatusBadGateway, "", "Hugging Face has no usable checksum for this file")
		return
	}
	spec.checks = []integrityCheck{check}
	prefix := map[string]string{"model": "/", "dataset": "/datasets/"}[kind]
	spec.remoteURL = h.cfg.upstreams.huggingFace + prefix + name + "/resolve/" + commit.ID + "/" + (&url.URL{Path: file}).EscapedPath()
	h.proxyArtifact(c, spec)
}
