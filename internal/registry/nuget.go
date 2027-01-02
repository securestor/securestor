package registry

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/nuget"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/validation"
)

// NuGet v3 on /nuget/<repository>/: the service index, the package base
// address (flat container), registrations, search and the push API.
//
//	dotnet nuget add source https://<host>/nuget/<repository>/v3/index.json -n securestor -u ci -p <key_id>:<secret>
//	dotnet nuget push My.Package.1.0.0.nupkg -s securestor -k <key_id>:<secret>
//
// Artifacts are named by the lower-case package ID with the lower-case
// normalized version, the form NuGet compares and puts in URLs; the original
// casing is kept in the metadata.

// RegisterNuGet mounts the NuGet v3 API.
func (s *Service) RegisterNuGet(r gin.IRoutes) {
	r.Any("/nuget/:repo/*path", s.nuget)
}

func nugetError(c *gin.Context, status int, msg string) {
	if status == http.StatusUnauthorized {
		c.Header("WWW-Authenticate", `Basic realm="SecureStor NuGet"`)
	}
	textError(c, status, msg)
}

func (s *Service) nuget(c *gin.Context) {
	// `dotnet nuget push -k <key>` sends the key in X-NuGet-ApiKey
	if c.GetHeader("Authorization") == "" {
		if k := strings.TrimSpace(c.GetHeader("X-NuGet-ApiKey")); k != "" {
			c.Request.Header.Set("Authorization", "Bearer "+k)
		}
	}
	repoName := c.Param("repo")
	rel := strings.Trim(c.Param("path"), "/")
	method := c.Request.Method

	if method == http.MethodGet || method == http.MethodHead {
		p, repo, status, msg := s.access(c, repoName, "nuget", false)
		if status != 0 {
			nugetError(c, status, msg)
			return
		}
		if rel == "v3/index.json" || rel == "index.json" {
			s.nugetServiceIndex(c, repoName, repo)
			return
		}
		if IsRemote(repo) {
			s.nugetRemote(c, p, repo, repo.Name, rel)
			return
		}
		if localThenRemote(c, repo, func() { s.nugetLocal(c, repoName, rel, method) }, func(m *models.Repository) {
			s.nugetRemote(c, p, m, repo.Name, rel)
		}) {
			return
		}
	}
	s.nugetLocal(c, repoName, rel, method)
}

func nugetBase(c *gin.Context, repoName string) string {
	return externalBase(c) + "/nuget/" + repoName
}

// nugetServiceIndex is the entry point clients are configured with.
func (s *Service) nugetServiceIndex(c *gin.Context, repoName string, repo *models.Repository) {
	base := nugetBase(c, repoName)
	type resource struct {
		ID      string `json:"@id"`
		Type    string `json:"@type"`
		Comment string `json:"comment,omitempty"`
	}
	var res []resource
	if !IsRemote(repo) {
		res = append(res, resource{base + "/api/v2/package", "PackagePublish/2.0.0", "Push and unlist packages"})
	}
	res = append(res, resource{base + "/v3/flatcontainer/", "PackageBaseAddress/3.0.0", "Package versions and content"})
	for _, t := range []string{"RegistrationsBaseUrl", "RegistrationsBaseUrl/3.0.0-rc", "RegistrationsBaseUrl/3.0.0-beta", "RegistrationsBaseUrl/3.4.0", "RegistrationsBaseUrl/3.6.0", "RegistrationsBaseUrl/Versioned"} {
		res = append(res, resource{base + "/v3/registration/", t, "Package metadata"})
	}
	for _, t := range []string{"SearchQueryService", "SearchQueryService/3.0.0-rc", "SearchQueryService/3.0.0-beta", "SearchQueryService/3.5.0"} {
		res = append(res, resource{base + "/v3/search", t, "Search packages"})
	}
	c.Header("Cache-Control", "no-cache")
	c.JSON(http.StatusOK, gin.H{"version": "3.0.0", "resources": res})
}

// nugetRemote serves a remote NuGet repository from the proxy. The proxy uses
// the same paths as this API and rewrites nuget.org links to mountName.
func (s *Service) nugetRemote(c *gin.Context, p *Principal, repo *models.Repository, mountName, rel string) {
	switch {
	case strings.HasPrefix(rel, "v3/flatcontainer/"), strings.HasPrefix(rel, "v3/registration/"):
		rel = strings.ToLower(rel)
	case rel == "v3/search":
	default:
		nugetError(c, http.StatusNotFound, "not found")
		return
	}
	if status, msg := s.serveRemote(c, p, repo, rel, "/nuget/"+mountName); status != 0 {
		nugetError(c, status, msg)
	}
}

// nugetLocal serves a hosted (or virtual) NuGet repository.
func (s *Service) nugetLocal(c *gin.Context, repoName, rel, method string) {
	segs := strings.Split(rel, "/")
	read := method == http.MethodGet || method == http.MethodHead
	switch {
	case method == http.MethodPut && rel == "api/v2/package":
		s.nugetPush(c, repoName)
	case (method == http.MethodDelete || method == http.MethodPost) && len(segs) == 5 && segs[0] == "api" && segs[1] == "v2" && segs[2] == "package":
		s.nugetSetListed(c, repoName, segs[3], segs[4], method == http.MethodPost)
	case read && len(segs) == 4 && segs[0] == "v3" && segs[1] == "flatcontainer" && segs[3] == "index.json":
		s.nugetVersions(c, repoName, segs[2])
	case read && len(segs) == 5 && segs[0] == "v3" && segs[1] == "flatcontainer":
		s.nugetContent(c, repoName, segs[2], segs[3], segs[4])
	case read && len(segs) == 4 && segs[0] == "v3" && segs[1] == "registration" && segs[3] == "index.json":
		s.nugetRegistration(c, repoName, segs[2])
	case read && len(segs) == 4 && segs[0] == "v3" && segs[1] == "registration" && strings.HasSuffix(segs[3], ".json"):
		s.nugetRegistrationLeaf(c, repoName, segs[2], strings.TrimSuffix(segs[3], ".json"))
	case read && rel == "v3/search":
		s.nugetSearch(c, repoName)
	default:
		nugetError(c, http.StatusNotFound, "not found")
	}
}

// nugetKey is the artifact name and version for a package ID and version.
func nugetKey(id, version string) (string, string, bool) {
	if !nuget.ValidID(id) {
		return "", "", false
	}
	norm, err := nuget.NormalizeVersion(version)
	if err != nil {
		return "", "", false
	}
	return strings.ToLower(id), strings.ToLower(norm), true
}

func nugetListed(a *models.Artifact) bool {
	v, ok := a.Metadata["nuget_listed"].(bool)
	return !ok || v
}

// nugetDisplay returns the package ID and version with their original casing.
func nugetDisplay(a *models.Artifact) (string, string) {
	id, _ := a.Metadata["nuget_id"].(string)
	ver, _ := a.Metadata["nuget_version"].(string)
	if id == "" {
		id = a.Name
	}
	if ver == "" {
		ver = a.Version
	}
	return id, ver
}

// nugetManifest reads the manifest stored with the artifact (a struct before
// the artifact is stored, a JSON object after).
func nugetManifest(a *models.Artifact) nuget.Manifest {
	var m nuget.Manifest
	if raw, err := json.Marshal(a.Metadata["nuget_manifest"]); err == nil {
		_ = json.Unmarshal(raw, &m)
	}
	return m
}

// jsonValue converts v to the generic form it has after a JSON round trip, so
// metadata reads the same before and after the artifact is stored.
func jsonValue(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

// nugetPackages lists a package's versions, lowest first.
func (s *Service) nugetPackages(c *gin.Context, repo *models.Repository, id string) ([]*models.Artifact, error) {
	all, err := s.Backend.ListArtifacts(c.Request.Context(), repo, strings.ToLower(id))
	if err != nil {
		return nil, err
	}
	sort.SliceStable(all, func(i, j int) bool {
		_, vi := nugetDisplay(all[i])
		_, vj := nugetDisplay(all[j])
		return nuget.CompareVersions(vi, vj) < 0
	})
	return all, nil
}

// nugetVersions is the flat container's version list. Like nuget.org it
// includes unlisted versions, so locked restores keep working.
func (s *Service) nugetVersions(c *gin.Context, repoName, id string) {
	_, repo, status, msg := s.access(c, repoName, "nuget", false)
	if status != 0 {
		nugetError(c, status, msg)
		return
	}
	if !nuget.ValidID(id) {
		nugetError(c, http.StatusNotFound, "package not found")
		return
	}
	pkgs, err := s.nugetPackages(c, repo, id)
	if err != nil {
		nugetError(c, http.StatusInternalServerError, "failed to list versions")
		return
	}
	if len(pkgs) == 0 {
		nugetError(c, http.StatusNotFound, "package not found")
		return
	}
	versions := make([]string, 0, len(pkgs))
	for _, a := range pkgs {
		versions = append(versions, a.Version)
	}
	c.Header("Cache-Control", "no-cache")
	c.JSON(http.StatusOK, gin.H{"versions": versions})
}

// nugetContent serves <id>.<version>.nupkg (download policy applies) and <id>.nuspec.
func (s *Service) nugetContent(c *gin.Context, repoName, id, version, file string) {
	_, repo, status, msg := s.access(c, repoName, "nuget", false)
	if status != 0 {
		nugetError(c, status, msg)
		return
	}
	name, ver, ok := nugetKey(id, version)
	if !ok {
		nugetError(c, http.StatusNotFound, "package not found")
		return
	}
	nupkg, nuspec := name+"."+ver+".nupkg", name+".nuspec"
	if lf := strings.ToLower(file); lf != nupkg && lf != nuspec {
		nugetError(c, http.StatusNotFound, "file not found")
		return
	}
	ctx := c.Request.Context()
	a, err := s.Backend.FindArtifact(ctx, repo, name, ver)
	if err != nil {
		nugetError(c, http.StatusNotFound, "package not found")
		return
	}
	if strings.ToLower(file) == nupkg {
		if err := s.checkDownload(ctx, a); err != nil {
			c.Header("X-SecureStor-Policy", "blocked")
			nugetError(c, http.StatusForbidden, "blocked by SecureStor security policy: "+err.Error())
			return
		}
	}
	blob, err := s.openArtifact(ctx, repo, a)
	if err != nil {
		nugetError(c, http.StatusNotFound, "package not found")
		return
	}
	defer blob.Close()
	if strings.ToLower(file) == nuspec {
		pkg, err := nuget.Open(blob, blob.Size())
		if err != nil {
			nugetError(c, http.StatusInternalServerError, "stored package is unreadable")
			return
		}
		c.Data(http.StatusOK, "application/xml", pkg.Nuspec)
		return
	}
	c.Header("Content-Disposition", `attachment; filename="`+nupkg+`"`)
	serveBlob(c, nupkg, "application/octet-stream", blob)
}

type nugetDependency struct {
	ID    string `json:"id"`
	Range string `json:"range,omitempty"`
}

type nugetDependencyGroup struct {
	TargetFramework string            `json:"targetFramework,omitempty"`
	Dependencies    []nugetDependency `json:"dependencies,omitempty"`
}

type nugetCatalogEntry struct {
	ID                       string                 `json:"@id"`
	Type                     string                 `json:"@type"`
	PackageID                string                 `json:"id"`
	Version                  string                 `json:"version"`
	Authors                  string                 `json:"authors,omitempty"`
	Description              string                 `json:"description,omitempty"`
	Summary                  string                 `json:"summary,omitempty"`
	Title                    string                 `json:"title,omitempty"`
	Tags                     []string               `json:"tags,omitempty"`
	ProjectURL               string                 `json:"projectUrl,omitempty"`
	IconURL                  string                 `json:"iconUrl,omitempty"`
	LicenseURL               string                 `json:"licenseUrl,omitempty"`
	LicenseExpression        string                 `json:"licenseExpression,omitempty"`
	RequireLicenseAcceptance bool                   `json:"requireLicenseAcceptance"`
	Listed                   bool                   `json:"listed"`
	Published                string                 `json:"published"`
	PackageContent           string                 `json:"packageContent"`
	DependencyGroups         []nugetDependencyGroup `json:"dependencyGroups,omitempty"`
}

type nugetLeaf struct {
	ID             string            `json:"@id"`
	Type           string            `json:"@type,omitempty"`
	CatalogEntry   nugetCatalogEntry `json:"catalogEntry"`
	PackageContent string            `json:"packageContent"`
	Registration   string            `json:"registration"`
}

func (s *Service) nugetLeafFor(c *gin.Context, repoName string, a *models.Artifact) nugetLeaf {
	base := nugetBase(c, repoName)
	id, ver := nugetDisplay(a)
	m := nugetManifest(a)
	content := base + "/v3/flatcontainer/" + a.Name + "/" + a.Version + "/" + a.Name + "." + a.Version + ".nupkg"
	regIndex := base + "/v3/registration/" + a.Name + "/index.json"
	leafURL := base + "/v3/registration/" + a.Name + "/" + a.Version + ".json"
	published := a.UploadedAt.UTC().Format(time.RFC3339)
	listed := nugetListed(a)
	if !listed {
		published = "1900-01-01T00:00:00Z" // what nuget.org reports for unlisted versions
	}
	// Dependency groups keep the nuspec's grouping by target framework
	var groups []nugetDependencyGroup
	index := map[string]int{}
	for _, fw := range m.Frameworks {
		if _, ok := index[fw]; !ok {
			index[fw] = len(groups)
			groups = append(groups, nugetDependencyGroup{TargetFramework: fw})
		}
	}
	for _, d := range m.Dependencies {
		i, ok := index[d.TargetFramework]
		if !ok {
			i = len(groups)
			index[d.TargetFramework] = i
			groups = append(groups, nugetDependencyGroup{TargetFramework: d.TargetFramework})
		}
		groups[i].Dependencies = append(groups[i].Dependencies, nugetDependency{ID: d.ID, Range: d.Range})
	}
	var tags []string
	for _, t := range strings.Fields(strings.ReplaceAll(m.Tags, ",", " ")) {
		tags = append(tags, t)
	}
	return nugetLeaf{
		ID:   leafURL,
		Type: "Package",
		CatalogEntry: nugetCatalogEntry{
			ID: leafURL + "#catalogEntry", Type: "PackageDetails",
			PackageID: id, Version: ver,
			Authors: m.Authors, Description: m.Description, Summary: m.Summary, Title: m.Title, Tags: tags,
			ProjectURL: m.ProjectURL, IconURL: m.IconURL, LicenseURL: m.LicenseURL, LicenseExpression: m.LicenseExpression,
			RequireLicenseAcceptance: m.RequireLicenseAcceptance,
			Listed:                   listed, Published: published, PackageContent: content,
			DependencyGroups: groups,
		},
		PackageContent: content,
		Registration:   regIndex,
	}
}

// nugetRegistration is the registration index with every version inline (one page).
func (s *Service) nugetRegistration(c *gin.Context, repoName, id string) {
	_, repo, status, msg := s.access(c, repoName, "nuget", false)
	if status != 0 {
		nugetError(c, status, msg)
		return
	}
	if !nuget.ValidID(id) {
		nugetError(c, http.StatusNotFound, "package not found")
		return
	}
	pkgs, err := s.nugetPackages(c, repo, id)
	if err != nil {
		nugetError(c, http.StatusInternalServerError, "failed to list versions")
		return
	}
	if len(pkgs) == 0 {
		nugetError(c, http.StatusNotFound, "package not found")
		return
	}
	indexURL := nugetBase(c, repoName) + "/v3/registration/" + strings.ToLower(id) + "/index.json"
	leaves := make([]nugetLeaf, 0, len(pkgs))
	for _, a := range pkgs {
		leaves = append(leaves, s.nugetLeafFor(c, repoName, a))
	}
	c.Header("Cache-Control", "no-cache")
	c.JSON(http.StatusOK, gin.H{
		"@id":   indexURL,
		"count": 1,
		"items": []gin.H{{
			"@id":   indexURL + "#page/" + pkgs[0].Version + "/" + pkgs[len(pkgs)-1].Version,
			"count": len(leaves),
			"lower": leaves[0].CatalogEntry.Version,
			"upper": leaves[len(leaves)-1].CatalogEntry.Version,
			"items": leaves,
		}},
	})
}

func (s *Service) nugetRegistrationLeaf(c *gin.Context, repoName, id, version string) {
	_, repo, status, msg := s.access(c, repoName, "nuget", false)
	if status != 0 {
		nugetError(c, status, msg)
		return
	}
	name, ver, ok := nugetKey(id, version)
	if !ok {
		nugetError(c, http.StatusNotFound, "package not found")
		return
	}
	a, err := s.Backend.FindArtifact(c.Request.Context(), repo, name, ver)
	if err != nil {
		nugetError(c, http.StatusNotFound, "package not found")
		return
	}
	leaf := s.nugetLeafFor(c, repoName, a)
	c.JSON(http.StatusOK, gin.H{
		"@id":            leaf.ID,
		"catalogEntry":   leaf.CatalogEntry.ID,
		"listed":         leaf.CatalogEntry.Listed,
		"published":      leaf.CatalogEntry.Published,
		"packageContent": leaf.PackageContent,
		"registration":   leaf.Registration,
	})
}

// nugetSearch answers the search API from the hosted packages.
func (s *Service) nugetSearch(c *gin.Context, repoName string) {
	_, repo, status, msg := s.access(c, repoName, "nuget", false)
	if status != 0 {
		nugetError(c, status, msg)
		return
	}
	q := strings.TrimSpace(c.Query("q"))
	skip, _ := strconv.Atoi(c.Query("skip"))
	take, err := strconv.Atoi(c.Query("take"))
	if err != nil || take <= 0 {
		take = 20
	}
	skip, take = max(skip, 0), min(take, 1000)
	prerelease := strings.EqualFold(c.Query("prerelease"), "true")
	semver2 := strings.HasPrefix(c.Query("semVerLevel"), "2")

	all, err := s.Backend.ListArtifacts(c.Request.Context(), repo, "")
	if err != nil {
		nugetError(c, http.StatusInternalServerError, "search failed")
		return
	}
	byID := map[string][]*models.Artifact{}
	for _, a := range all {
		_, ver := nugetDisplay(a)
		if !nugetListed(a) || (!prerelease && nuget.IsPrerelease(ver)) || (!semver2 && nuget.IsSemVer2(ver)) {
			continue
		}
		byID[a.Name] = append(byID[a.Name], a)
	}
	ids := make([]string, 0, len(byID))
	for name, versions := range byID {
		sort.SliceStable(versions, func(i, j int) bool {
			_, vi := nugetDisplay(versions[i])
			_, vj := nugetDisplay(versions[j])
			return nuget.CompareVersions(vi, vj) < 0
		})
		if nugetMatches(q, versions[len(versions)-1]) {
			ids = append(ids, name)
		}
	}
	sort.Strings(ids)

	// A virtual repository with nothing local asks its remote member
	if len(ids) == 0 && remoteMember(c.Request.Context(), repo) != nil {
		nugetError(c, http.StatusNotFound, "no hosted package matches")
		return
	}

	base := nugetBase(c, repoName)
	data := []gin.H{}
	for i, name := range ids {
		if i < skip {
			continue
		}
		if len(data) == take {
			break
		}
		versions := byID[name]
		latest := versions[len(versions)-1]
		id, ver := nugetDisplay(latest)
		m := nugetManifest(latest)
		reg := base + "/v3/registration/" + name + "/index.json"
		vs := make([]gin.H, 0, len(versions))
		for _, a := range versions {
			_, v := nugetDisplay(a)
			vs = append(vs, gin.H{"version": v, "downloads": a.Downloads, "@id": base + "/v3/registration/" + name + "/" + a.Version + ".json"})
		}
		var total int64
		for _, a := range versions {
			total += int64(a.Downloads)
		}
		authors := []string{}
		for _, au := range strings.Split(m.Authors, ",") {
			if au = strings.TrimSpace(au); au != "" {
				authors = append(authors, au)
			}
		}
		data = append(data, gin.H{
			"@id": reg, "@type": "Package", "registration": reg,
			"id": id, "version": ver,
			"description": m.Description, "summary": m.Summary, "title": m.Title,
			"iconUrl": m.IconURL, "licenseUrl": m.LicenseURL, "projectUrl": m.ProjectURL,
			"tags": strings.Fields(strings.ReplaceAll(m.Tags, ",", " ")), "authors": authors,
			"totalDownloads": total, "verified": false,
			"packageTypes": []gin.H{{"name": "Dependency"}},
			"versions":     vs,
		})
	}
	c.Header("Cache-Control", "no-cache")
	c.JSON(http.StatusOK, gin.H{"totalHits": len(ids), "data": data})
}

// nugetMatches applies a search query: "packageid:<id>" matches one ID,
// otherwise every term must appear in the ID, title, tags, description or authors.
func nugetMatches(q string, a *models.Artifact) bool {
	if q == "" {
		return true
	}
	id, _ := nugetDisplay(a)
	m := nugetManifest(a)
	text := strings.ToLower(strings.Join([]string{id, m.Title, m.Tags, m.Description, m.Authors, m.Summary}, " "))
	for _, term := range strings.Fields(strings.ToLower(q)) {
		field, value, ok := strings.Cut(term, ":")
		switch {
		case ok && field == "packageid":
			if strings.ToLower(id) != value {
				return false
			}
		case ok && field == "id":
			if !strings.Contains(strings.ToLower(id), value) {
				return false
			}
		case !strings.Contains(text, term):
			return false
		}
	}
	return true
}

// nugetPush stores a package sent by `dotnet nuget push` (a multipart PUT).
func (s *Service) nugetPush(c *gin.Context, repoName string) {
	p, repo, status, msg := s.access(c, repoName, "nuget", true)
	if status != 0 {
		nugetError(c, status, msg)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, s.maxBlob()+(4<<20))
	// Keep 1 MiB in memory; the package is spooled to disk
	if err := c.Request.ParseMultipartForm(1 << 20); err != nil {
		nugetError(c, http.StatusBadRequest, "expected a multipart upload with the package, or the package is too large")
		return
	}
	defer c.Request.MultipartForm.RemoveAll()
	var fh *multipart.FileHeader
	for _, files := range c.Request.MultipartForm.File {
		if len(files) > 0 {
			fh = files[0]
			break
		}
	}
	if fh == nil {
		nugetError(c, http.StatusBadRequest, "the upload has no package file")
		return
	}
	if fh.Size <= 0 || fh.Size > s.maxBlob() {
		nugetError(c, http.StatusRequestEntityTooLarge, "package is empty or larger than the limit")
		return
	}
	file, err := fh.Open()
	if err != nil {
		nugetError(c, http.StatusBadRequest, "failed to read the package")
		return
	}
	defer file.Close()

	pkg, err := nuget.Open(file, fh.Size)
	if err != nil {
		nugetError(c, http.StatusBadRequest, "invalid package: "+err.Error())
		return
	}
	m := pkg.Manifest
	norm, _ := nuget.NormalizeVersion(m.Version) // validated by Open
	name, version := strings.ToLower(m.ID), strings.ToLower(norm)
	if err := validation.ArtifactFields(name, version, "", nil); err != nil {
		nugetError(c, http.StatusBadRequest, "invalid package: "+err.Error())
		return
	}

	ctx := c.Request.Context()
	if existing, err := s.Backend.FindArtifact(ctx, repo, name, version); err == nil && existing != nil {
		nugetError(c, http.StatusConflict, "package "+m.ID+" "+norm+" already exists; versions are immutable")
		return
	}

	if _, err := file.Seek(0, io.SeekStart); err != nil {
		nugetError(c, http.StatusInternalServerError, "failed to read the package")
		return
	}
	h256, h512 := sha256.New(), sha512.New()
	storageID := "nuget-" + uuid.NewString()
	if err := s.putStream(ctx, repo, storageID, io.TeeReader(io.LimitReader(file, fh.Size), io.MultiWriter(h256, h512))); err != nil {
		slog.ErrorContext(ctx, "nuget package store failed", "component", "registry", "repository_id", repo.ID, "package", m.ID, "version", norm, "error", err)
		nugetError(c, http.StatusInternalServerError, "failed to store package")
		return
	}

	meta := map[string]interface{}{
		"nuget_id":           m.ID,
		"nuget_version":      norm,
		"nuget_listed":       true,
		"nuget_prerelease":   nuget.IsPrerelease(norm),
		"nuget_semver2":      nuget.IsSemVer2(m.Version),
		"nuget_signed":       pkg.Signed,
		"nuget_manifest":     jsonValue(m),
		"nuget_executables":  jsonValue(pkg.ExecutableFiles()),
		"nuget_assemblies":   len(pkg.Assemblies()),
		"nuget_package_hash": base64.StdEncoding.EncodeToString(h512.Sum(nil)), // SHA-512, as in packages.lock.json
		"original_filename":  m.ID + "." + norm + ".nupkg",
		"purl":               nuget.PURL(m.ID, norm),
		"description":        m.Description,
	}
	if lic := m.LicenseExpression; lic != "" {
		meta["license"] = lic
	}
	a := s.newArtifact(p, repo, name, version, fh.Size, "sha256:"+hex.EncodeToString(h256.Sum(nil)), storageID, meta)
	if err := s.publish(ctx, repo, a, storageID); err != nil {
		if errors.Is(err, repository.ErrSameFile) {
			nugetError(c, http.StatusForbidden, err.Error())
			return
		}
		if errors.Is(err, ErrExists) { // published by someone else since the check above
			nugetError(c, http.StatusConflict, "package "+m.ID+" "+norm+" already exists; versions are immutable")
			return
		}
		slog.ErrorContext(ctx, "nuget artifact save failed", "component", "registry", "repository_id", repo.ID, "package", m.ID, "version", norm, "error", err)
		nugetError(c, http.StatusInternalServerError, "failed to record package")
		return
	}
	s.audit(c, p, "registry.push", "nuget", repo, a, true, "")
	s.scan(a)
	c.Status(http.StatusCreated)
}

// nugetSetListed unlists (DELETE, `dotnet nuget delete`) or relists (POST) a
// version. Unlisted versions are hidden from search but still restore, as on
// nuget.org; removing content is done in the SecureStor UI or API, where
// retention rules and legal holds apply.
func (s *Service) nugetSetListed(c *gin.Context, repoName, id, version string, listed bool) {
	p, repo, status, msg := s.access(c, repoName, "nuget", true)
	if status != 0 {
		nugetError(c, status, msg)
		return
	}
	name, ver, ok := nugetKey(id, version)
	if !ok {
		nugetError(c, http.StatusNotFound, "package not found")
		return
	}
	ctx := c.Request.Context()
	a, err := s.Backend.FindArtifact(ctx, repo, name, ver)
	if err != nil {
		nugetError(c, http.StatusNotFound, "package not found")
		return
	}
	if nugetListed(a) != listed {
		a.Metadata["nuget_listed"] = listed
		if err := s.Backend.SaveArtifact(ctx, a); err != nil {
			slog.ErrorContext(ctx, "nuget listing update failed", "component", "registry", "repository_id", repo.ID, "package", name, "version", ver, "error", err)
			nugetError(c, http.StatusInternalServerError, "failed to update the package")
			return
		}
		action := "registry.unlist"
		if listed {
			action = "registry.relist"
		}
		s.audit(c, p, action, "nuget", repo, a, true, "")
	}
	c.Status(http.StatusNoContent)
}
