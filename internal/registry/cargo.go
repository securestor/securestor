package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/crate"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/validation"
)

// Rust crates on /cargo/<repository>/: the sparse index below index/, and the web API that
// cargo publish, yank and search use.
//
//	# .cargo/config.toml
//	[registries.<name>]
//	index = "sparse+https://<host>/cargo/<repository>/index/"
//	credential-provider = "cargo:token"
//
//	cargo login --registry <name>      (the API key, <key_id>:<secret>)
//	cargo publish --registry <name>
//
// Artifacts are named by the lower-case crate name, the form the index uses in its paths. The
// name as published is in the index entry.

const (
	cargoFormat = "cargo"
	cargoIndex  = "cargo_index"  // the version's index entry
	cargoYanked = "cargo_yanked" // hidden from new Cargo.lock files
)

// RegisterCargo mounts the Cargo registry.
func (s *Service) RegisterCargo(r gin.IRoutes) {
	r.Any("/cargo/:repo/*path", s.cargo)
}

// cargoError answers in the format that cargo shows to its user.
func cargoError(c *gin.Context, status int, msg string) {
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Cargo login_url="`+externalBase(c)+`"`)
	}
	c.AbortWithStatusJSON(status, gin.H{"errors": []gin.H{{"detail": msg}}})
}

func (s *Service) cargo(c *gin.Context) {
	// Cargo sends the token alone, without a scheme
	if h := strings.TrimSpace(c.GetHeader("Authorization")); h != "" && !strings.Contains(h, " ") {
		c.Request.Header.Set("Authorization", "Bearer "+h)
	}
	repoName := c.Param("repo")
	rel := strings.Trim(c.Param("path"), "/")
	segs := strings.Split(rel, "/")
	method := c.Request.Method
	read := method == http.MethodGet || method == http.MethodHead
	api := len(segs) >= 3 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "crates"
	switch {
	case method == http.MethodPut && rel == "api/v1/crates/new":
		s.cargoPublish(c, repoName)
		return
	case method == http.MethodDelete && api && len(segs) == 6 && segs[5] == "yank":
		s.cargoSetYanked(c, repoName, segs[3], segs[4], true)
		return
	case method == http.MethodPut && api && len(segs) == 6 && segs[5] == "unyank":
		s.cargoSetYanked(c, repoName, segs[3], segs[4], false)
		return
	}

	p, repo, status, msg := s.access(c, repoName, cargoFormat, false)
	if status != 0 {
		cargoError(c, status, msg)
		return
	}
	switch {
	case read && rel == "index/config.json":
		base := externalBase(c) + "/cargo/" + repoName
		c.JSON(http.StatusOK, gin.H{"dl": base + "/api/v1/crates", "api": base, "auth-required": true})
	case read && segs[0] == "index" && len(segs) > 1:
		if !s.cargoFromRemote(c, p, repo, segs[len(segs)-1], rel) {
			s.cargoIndexFile(c, repo, strings.TrimPrefix(rel, "index/"))
		}
	case read && api && len(segs) == 3:
		// In a virtual repository, the hosted crates: the text can be part of a private name
		if !IsRemote(repo) || !s.cargoFromRemote(c, p, repo, "", rel) {
			s.cargoSearch(c, repo)
		}
	case read && api && len(segs) == 6 && segs[5] == "download":
		if !s.cargoFromRemote(c, p, repo, segs[3], rel) {
			s.cargoDownload(c, repo, segs[3], segs[4])
		}
	default:
		cargoError(c, http.StatusNotFound, "this registry does not support the request")
	}
}

// cargoFromRemote answers a read from crates.io, if repo is a remote repository, or a virtual one with
// a remote member and no hosted crate called name. It reports false if hosted crates answer.
func (s *Service) cargoFromRemote(c *gin.Context, p *Principal, repo *models.Repository, name, rel string) bool {
	ctx := c.Request.Context()
	m, err := s.remoteFor(ctx, repo, strings.ToLower(name))
	if err != nil {
		slog.ErrorContext(ctx, "crate lookup failed", "component", "registry", "repository_id", repo.ID, "crate", name, "error", err)
		cargoError(c, http.StatusInternalServerError, "failed to look up the crate")
		return true
	}
	if m == nil {
		return false
	}
	if status, msg := s.serveRemote(c, p, m, rel, "/cargo/"+repo.Name); status != 0 {
		cargoError(c, status, msg)
	}
	return true
}

// cargoEntry reads the index entry stored with an artifact. A record without one was not
// published by Cargo.
func cargoEntry(a *models.Artifact) (e crate.Entry, ok bool) {
	raw, err := json.Marshal(a.Metadata[cargoIndex])
	if err != nil || json.Unmarshal(raw, &e) != nil || e.Name == "" {
		return e, false
	}
	e.Yanked, _ = a.Metadata[cargoYanked].(bool)
	return e, true
}

// cargoVersions lists the versions of a crate, lowest first.
func (s *Service) cargoVersions(c *gin.Context, repo *models.Repository, name string) ([]crate.Entry, error) {
	all, err := s.Backend.ListArtifacts(c.Request.Context(), repo, name)
	if err != nil {
		return nil, err
	}
	out := make([]crate.Entry, 0, len(all))
	for _, a := range all {
		if e, ok := cargoEntry(a); ok {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return crate.Compare(out[i].Vers, out[j].Vers) < 0 })
	return out, nil
}

// cargoIndexFile serves a crate's file in the index: one line of JSON for each version.
func (s *Service) cargoIndexFile(c *gin.Context, repo *models.Repository, file string) {
	name := file[strings.LastIndex(file, "/")+1:]
	if !crate.ValidName(name) || name != strings.ToLower(name) || crate.IndexPath(name) != file {
		cargoError(c, http.StatusNotFound, "not found")
		return
	}
	entries, err := s.cargoVersions(c, repo, name)
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "cargo index failed", "component", "registry", "repository_id", repo.ID, "crate", name, "error", err)
		cargoError(c, http.StatusInternalServerError, "failed to list versions")
		return
	}
	if len(entries) == 0 {
		cargoError(c, http.StatusNotFound, "crate "+name+" not found")
		return
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			cargoError(c, http.StatusInternalServerError, "failed to write the index")
			return
		}
	}
	// Cargo keeps the file and asks with If-None-Match
	sum := sha256.Sum256(buf.Bytes())
	c.Header("ETag", `"`+hex.EncodeToString(sum[:16])+`"`)
	c.Header("Cache-Control", "no-cache")
	c.Header("Content-Type", "text/plain; charset=utf-8")
	http.ServeContent(c.Writer, c.Request, name, time.Time{}, bytes.NewReader(buf.Bytes()))
}

func (s *Service) cargoDownload(c *gin.Context, repo *models.Repository, name, version string) {
	ctx := c.Request.Context()
	a, err := s.Backend.FindArtifact(ctx, repo, strings.ToLower(name), version)
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			slog.ErrorContext(ctx, "crate lookup failed", "component", "registry", "repository_id", repo.ID, "crate", name, "version", version, "error", err)
			cargoError(c, http.StatusInternalServerError, "failed to look up the crate")
			return
		}
		cargoError(c, http.StatusNotFound, "crate "+name+" "+version+" not found")
		return
	}
	if err := s.checkDownload(ctx, a); err != nil {
		c.Header("X-SecureStor-Policy", "blocked")
		cargoError(c, http.StatusForbidden, "blocked by SecureStor security policy: "+err.Error())
		return
	}
	blob, err := s.openArtifact(ctx, repo, a)
	if err != nil {
		slog.ErrorContext(ctx, "crate content not readable", "component", "registry", "repository_id", repo.ID, "crate", name, "version", version, "error", err)
		cargoError(c, http.StatusInternalServerError, "failed to read the crate")
		return
	}
	defer blob.Close()
	serveBlob(c, "crate", "application/gzip", blob)
}

// cargoSearch answers cargo search: crates whose name contains q.
func (s *Service) cargoSearch(c *gin.Context, repo *models.Repository) {
	perPage := 10
	if n, err := strconv.Atoi(c.Query("per_page")); err == nil && n > 0 {
		perPage = min(n, 100)
	}
	names, err := s.Backend.ListNames(c.Request.Context(), repo, "")
	if err != nil {
		cargoError(c, http.StatusInternalServerError, "failed to search")
		return
	}
	type hit struct {
		Name        string `json:"name"`
		MaxVersion  string `json:"max_version"`
		Description string `json:"description"`
	}
	q := crate.Canonical(strings.TrimSpace(c.Query("q")))
	hits, total := []hit{}, 0
	for _, n := range names {
		if !strings.Contains(crate.Canonical(n), q) {
			continue
		}
		if total++; len(hits) >= perPage {
			continue
		}
		all, err := s.Backend.ListArtifacts(c.Request.Context(), repo, n)
		if err != nil {
			cargoError(c, http.StatusInternalServerError, "failed to search")
			return
		}
		var best hit
		for _, a := range all {
			if e, ok := cargoEntry(a); ok && !e.Yanked && (best.Name == "" || crate.Compare(e.Vers, best.MaxVersion) > 0) {
				best = hit{Name: e.Name, MaxVersion: e.Vers}
				best.Description, _ = a.Metadata["description"].(string)
			}
		}
		if best.Name == "" { // every version is yanked
			total--
			continue
		}
		hits = append(hits, best)
	}
	c.JSON(http.StatusOK, gin.H{"crates": hits, "meta": gin.H{"total": total}})
}

// cargoNameTaken returns the crate whose name differs from name only in case, - or _.
func (s *Service) cargoNameTaken(c *gin.Context, repo *models.Repository, name string) (string, error) {
	lower := strings.ToLower(name)
	prefix := lower
	if i := strings.IndexAny(lower, "-_"); i >= 0 {
		prefix = lower[:i]
	}
	names, err := s.Backend.ListNames(c.Request.Context(), repo, prefix)
	if err != nil {
		return "", err
	}
	for _, n := range names {
		if n != lower && crate.Canonical(n) == crate.Canonical(lower) {
			return n, nil
		}
	}
	return "", nil
}

func (s *Service) cargoPublish(c *gin.Context, repoName string) {
	p, repo, status, msg := s.access(c, repoName, cargoFormat, true)
	if status != 0 {
		cargoError(c, status, msg)
		return
	}
	body := http.MaxBytesReader(c.Writer, c.Request.Body, s.maxBlob()+(8<<20))
	pub, size, err := crate.ReadPublish(body)
	if err != nil {
		cargoError(c, http.StatusBadRequest, err.Error())
		return
	}
	if size > s.maxBlob() {
		cargoError(c, http.StatusRequestEntityTooLarge, "the crate is larger than the limit")
		return
	}
	name, version := strings.ToLower(pub.Name), pub.Vers
	if err := validation.ArtifactFields(name, version, "", nil); err != nil {
		cargoError(c, http.StatusBadRequest, "invalid crate: "+err.Error())
		return
	}

	ctx := c.Request.Context()
	failed := func(what string, err error) {
		slog.ErrorContext(ctx, "crate publish failed", "component", "registry", "repository_id", repo.ID, "crate", pub.Name, "version", version, "step", what, "error", err)
		cargoError(c, http.StatusInternalServerError, "failed to "+what)
	}
	taken, err := s.cargoNameTaken(c, repo, pub.Name)
	if err != nil {
		failed("check the name", err)
		return
	}
	versions, err := s.cargoVersions(c, repo, name)
	if err != nil {
		failed("check the version", err)
		return
	}
	if len(versions) > 0 && versions[0].Name != pub.Name {
		taken = versions[0].Name
	}
	if taken != "" {
		cargoError(c, http.StatusConflict, "the name "+pub.Name+" is too similar to the crate "+taken+", which already exists")
		return
	}
	for _, v := range versions {
		if crate.WithoutBuild(v.Vers) == crate.WithoutBuild(version) {
			cargoError(c, http.StatusConflict, "crate "+pub.Name+" "+v.Vers+" already exists; versions are immutable")
			return
		}
	}

	file, err := tempFile("crate-*.crate")
	if err != nil {
		failed("store the upload", err)
		return
	}
	defer removeTemp(file)
	h := sha256.New()
	if n, err := io.Copy(io.MultiWriter(file, h), io.LimitReader(body, size)); err != nil || n != size {
		cargoError(c, http.StatusBadRequest, "the request ends too early")
		return
	}
	if err := crate.Check(io.NewSectionReader(file, 0, size), pub.Name, version); err != nil {
		cargoError(c, http.StatusBadRequest, "invalid crate: "+err.Error())
		return
	}

	storageID := "cargo-" + uuid.NewString()
	if err := s.putStream(ctx, repo, storageID, io.NewSectionReader(file, 0, size)); err != nil {
		failed("store the crate", err)
		return
	}
	sum := hex.EncodeToString(h.Sum(nil))
	meta := map[string]interface{}{
		cargoIndex:          jsonValue(pub.Entry(sum)),
		cargoYanked:         false,
		"description":       pub.Description,
		"original_filename": pub.Name + "-" + version + ".crate",
		"purl":              "pkg:cargo/" + pub.Name + "@" + strings.ReplaceAll(version, "+", "%2B"),
	}
	if pub.License != "" {
		meta["license"] = pub.License
	}
	a := s.newArtifact(p, repo, name, version, size, "sha256:"+sum, storageID, meta)
	if err := s.publish(ctx, repo, a, storageID); err != nil {
		if errors.Is(err, repository.ErrSameFile) {
			cargoError(c, http.StatusForbidden, err.Error())
			return
		}
		if errors.Is(err, ErrExists) { // published by someone else since the check above
			cargoError(c, http.StatusConflict, "crate "+pub.Name+" "+version+" already exists; versions are immutable")
			return
		}
		failed("record the crate", err)
		return
	}
	s.audit(c, p, "registry.push", cargoFormat, repo, a, true, "")
	s.scan(a)
	c.JSON(http.StatusOK, gin.H{"warnings": gin.H{"invalid_categories": []string{}, "invalid_badges": []string{}, "other": []string{}}})
}

// cargoSetYanked yanks a version or takes that back. A yanked version is not chosen for a new
// Cargo.lock, but projects that already use it keep building.
func (s *Service) cargoSetYanked(c *gin.Context, repoName, name, version string, yanked bool) {
	p, repo, status, msg := s.access(c, repoName, cargoFormat, true)
	if status != 0 {
		cargoError(c, status, msg)
		return
	}
	ctx := c.Request.Context()
	a, err := s.Backend.FindArtifact(ctx, repo, strings.ToLower(name), version)
	if err != nil && !errors.Is(err, ErrNotFound) {
		cargoError(c, http.StatusInternalServerError, "failed to look up the crate")
		return
	}
	if err == nil {
		if _, ok := cargoEntry(a); !ok {
			err = ErrNotFound
		}
	}
	if err != nil {
		cargoError(c, http.StatusNotFound, "crate "+name+" "+version+" not found")
		return
	}
	if was, _ := a.Metadata[cargoYanked].(bool); was != yanked {
		a.Metadata[cargoYanked] = yanked
		if err := s.Backend.SaveArtifact(ctx, a); err != nil {
			slog.ErrorContext(ctx, "crate yank failed", "component", "registry", "repository_id", repo.ID, "crate", name, "version", version, "error", err)
			cargoError(c, http.StatusInternalServerError, "failed to update the crate")
			return
		}
		action := "registry.unyank"
		if yanked {
			action = "registry.yank"
		}
		s.audit(c, p, action, cargoFormat, repo, a, true, "")
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
