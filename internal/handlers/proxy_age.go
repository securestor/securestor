package handlers

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/registry"
	"github.com/securestor/securestor/internal/vulndb"
)

// The minimum age for ConanCenter, Hugging Face, the Terraform registries, Go modules and crates.
//
//   - A Conan version gets new revisions later. Each has its own date.
//   - A model has commits. A branch is served at its newest commit that is old enough.
//   - registry.terraform.io has a list of all versions with their dates, apart from the one that the
//     clients read. OpenTofu's has the dates in the same list.

const conanTime = "2006-01-02T15:04:05.000-0700"

// <name>/<version>/<user>/<channel>/revisions/<revision>[/packages/<package>/revisions/<revision>]/files/<file>
var conanRevisionRe = regexp.MustCompile(`^(([^/]+)/([^/]+)/[^/]+/[^/]+/revisions(?:/[^/]+/packages/[^/]+/revisions)?)/([^/]+)/files/[^/]+$`)

// hfResolveRe reads "<name>/resolve/<commit>/<file>".
var hfResolveRe = regexp.MustCompile(`^([^/]+(?:/[^/]+)?)/resolve/([0-9a-f]{40})/`)

// otherPackages is proxiedPackages for these formats.
func otherPackages(format, path string) []packageVersion {
	switch format {
	case "conan":
		if m := conanRevisionRe.FindStringSubmatch(path); m != nil {
			return []packageVersion{{m[2], m[3]}}
		}
	case "model", "dataset":
		if m := hfResolveRe.FindStringSubmatch(path); m != nil {
			return []packageVersion{{m[1], m[2]}}
		}
	case "go":
		if f, ok := parseGoFile(path); ok && f.ext == ".zip" {
			return []packageVersion{{f.path, f.version}}
		}
	case "cargo":
		if name, version, ok := cargoCrate(path); ok {
			return []packageVersion{{name, version}}
		}
	case "terraform":
		p := strings.Split(path, "/")
		switch {
		case len(p) == 7 && p[1] == "modules" && p[6] == tfModuleFile:
			return []packageVersion{{strings.Join(p[2:5], "/"), p[5]}}
		case len(p) == 8 && p[1] == "providers" && strings.HasSuffix(p[7], ".zip"):
			return []packageVersion{{strings.Join(p[2:4], "/"), p[4]}}
		}
	}
	return nil
}

// releaseKey says where the release dates of a file are kept, and under which names in there.
func releaseKey(format string, p packageVersion, path string) (key string, wanted []string) {
	key = format + ":" + p.name
	switch format {
	case "maven", "model", "dataset", "go": // a list of Go versions has an entry without a version
		return key + ":" + p.version, []string{path, p.version} // asked per version
	case "pypi":
		return key, []string{path} // files of one version can be added later
	case "conan":
		if m := conanRevisionRe.FindStringSubmatch(path); m != nil {
			return "conan:" + m[1], []string{m[4]}
		}
		return "conan:" + path, nil // a list of revisions
	case "terraform": // each registry has its own
		host, _, _ := strings.Cut(path, "/")
		return "terraform:" + host + "/" + p.name, []string{p.version}
	}
	return key, []string{path, p.version}
}

// readOtherReleases is readReleases for these formats.
func (h *RemoteProxyHandler) readOtherReleases(ctx context.Context, format string, p packageVersion, path string) (map[string]time.Time, error) {
	switch format {
	case "conan":
		if m := conanRevisionRe.FindStringSubmatch(path); m != nil {
			path = m[1]
		}
		return h.conanReleases(ctx, path)
	case "model", "dataset":
		if !gitCommitRe.MatchString(p.version) {
			return nil, fmt.Errorf("no commit: %s", p.version)
		}
		commit, err := h.hfCommit(ctx, format, p.name, p.version)
		if err != nil {
			return nil, err
		}
		return map[string]time.Time{p.version: commit.Modified}, nil
	case "go":
		if f, ok := parseGoFile(path); ok {
			return h.goRelease(ctx, f)
		}
		return h.goListReleases(ctx, p.name, path)
	case "cargo":
		return h.cargoReleases(ctx, p.name)
	case "terraform":
		host, _, _ := strings.Cut(path, "/")
		return h.tfReleases(ctx, host, p.name)
	}
	return nil, fmt.Errorf("no release dates for %s", format)
}

// waits reports whether new versions are refused now.
func (h *RemoteProxyHandler) waits() bool {
	if !h.gateEnabled() {
		return false
	}
	policy := h.gate.Policy()
	return policy.Mode == downloadgate.ModeBlock && policy.MinAge > 0
}

// --- ConanCenter ------------------------------------------------------------

func (h *RemoteProxyHandler) conanListSpec(artifactPath string) *proxySpec {
	return &proxySpec{
		artifactType: "conan", artifactPath: artifactPath, remoteURL: h.cfg.upstreams.conan + "/v2/conans/" + artifactPath,
		accept: "application/json", contentType: "application/json", maxBytes: h.cfg.maxMetadataBytes, mutable: true, skipGate: true,
	}
}

// conanReleases reads a list of revisions, at ".../revisions".
func (h *RemoteProxyHandler) conanReleases(ctx context.Context, list string) (map[string]time.Time, error) {
	data, err := h.metadata(ctx, h.conanListSpec(list))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Revisions []struct{ Revision, Time string }
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for _, r := range doc.Revisions {
		if at, err := time.Parse(conanTime, r.Time); err == nil {
			out[r.Revision] = at
		}
	}
	return out, nil
}

// conanSettled answers a question for the latest revision, or for all of them, without those that
// have to wait. It returns false when nothing has to, and the answer of ConanCenter is right.
func (h *RemoteProxyHandler) conanSettled(c *gin.Context, artifactPath string) bool {
	list, latest := strings.CutSuffix(artifactPath, "/latest")
	if latest {
		list += "/revisions"
	} else if !strings.HasSuffix(list, "/revisions") {
		return false
	}
	if !h.waits() {
		return false
	}
	ctx := c.Request.Context()
	ref := strings.Split(list, "/")
	p := packageVersion{ref[0], ref[1]}
	dates, err := h.conanReleases(ctx, list)
	if err != nil {
		slog.WarnContext(ctx, "conan revisions not checked for new ones", "reference", list, "error", err)
		return false // the download is checked again
	}
	entries := make([]listed, 0, len(dates))
	for revision := range dates {
		entries = append(entries, listed{revision, p.version})
	}
	hold := h.withheld(c, "conan", p.name, list, entries)
	if len(hold) == 0 {
		return false
	}
	type revision struct {
		Revision string `json:"revision"`
		Time     string `json:"time"`
	}
	left := []revision{}
	var first time.Time // when the first of those that wait was released
	for name, at := range dates {
		if !hold[name] {
			left = append(left, revision{name, at.Format(conanTime)})
		} else if first.IsZero() || at.Before(first) {
			first = at
		}
	}
	slices.SortFunc(left, func(a, b revision) int { // the newest first, as ConanCenter does
		return cmp.Or(dates[b.Revision].Compare(dates[a.Revision]), strings.Compare(a.Revision, b.Revision))
	})
	c.Header("Cache-Control", "no-cache")
	policy := h.gate.Policy()
	switch {
	case len(left) > 0 && latest:
		c.JSON(http.StatusOK, left[0])
	case len(left) > 0:
		c.JSON(http.StatusOK, gin.H{"revisions": left})
	case strings.Contains(list, "/packages/"): // Conan can build it from the recipe, which is old enough
		respondProxyError(c, "conan", http.StatusNotFound, "not_found", "the binary of "+waitReason(policy, p, first, vulndb.Known{}))
	default:
		h.respondIfBlocked(c, "conan", policy.Refuse(waitReason(policy, p, first, vulndb.Known{})))
	}
	return true
}

// --- Hugging Face -----------------------------------------------------------

// hfSettled returns the newest commit of a branch that is old enough, if its last one is not. Of a
// tag it returns the commit as it is, whose files are refused: another one would not be that release.
func (h *RemoteProxyHandler) hfSettled(c *gin.Context, kind, name, revision string, head *registry.RemoteHFCommit) *registry.RemoteHFCommit {
	if gitCommitRe.MatchString(revision) || !h.waits() {
		return head
	}
	policy := h.gate.Policy()
	wait := func(id string, at time.Time) bool {
		return !policy.ExemptFromAge(kind, name, id) && (at.IsZero() || waitReason(policy, packageVersion{name, id}, at, vulndb.Known{}) != "")
	}
	if !wait(head.ID, head.Modified) {
		return head
	}
	ctx := c.Request.Context()
	api := h.cfg.upstreams.huggingFace + "/api/" + kind + "s/" + name
	older, err := func() (*registry.RemoteHFCommit, error) {
		var refs struct{ Branches []struct{ Name string } }
		data, err := h.metadata(ctx, h.hfMetadataSpec(kind, name+"/refs", "", api+"/refs", true))
		if err == nil {
			err = json.Unmarshal(data, &refs)
		}
		if err != nil {
			return nil, err
		}
		branch := false
		for _, b := range refs.Branches {
			branch = branch || b.Name == revision
		}
		if !branch {
			return nil, nil
		}
		var commits []struct {
			ID   string    `json:"id"`
			Date time.Time `json:"date"`
		}
		if data, err = h.metadata(ctx, h.hfMetadataSpec(kind, name+"/commits/"+revision, "", api+"/commits/"+url.PathEscape(revision), true)); err == nil {
			err = json.Unmarshal(data, &commits)
		}
		if err != nil {
			return nil, err
		}
		for _, commit := range commits { // the newest is first
			if gitCommitRe.MatchString(commit.ID) && !wait(commit.ID, commit.Date) {
				return h.hfCommit(ctx, kind, name, commit.ID)
			}
		}
		return nil, nil
	}()
	if err != nil {
		slog.WarnContext(ctx, "no older commit could be read", "component", "proxy", "type", kind, "error", err)
	}
	if older == nil {
		return head
	}
	c.Header(headerWithheld, head.ID)
	slog.InfoContext(ctx, "download gate: a branch is served at an older commit", "type", kind, "withheld", head.ID, "served", older.ID)
	return older
}

// --- Terraform and OpenTofu -------------------------------------------------

// tfDiscovered is a list of OpenTofu's registry. It says when the registry first saw a version, which
// the publisher cannot change, unlike the date of a Git tag.
type tfDiscovered struct {
	Versions []struct {
		Version    string    `json:"version"`
		Discovered time.Time `json:"discovered"`
	} `json:"versions"`
}

// tfReleases reads when the versions of a module or provider were published.
func (h *RemoteProxyHandler) tfReleases(ctx context.Context, host, name string) (map[string]time.Time, error) {
	kind := map[int]string{1: "provider", 2: "module"}[strings.Count(name, "/")]
	spec := &proxySpec{
		artifactType: "terraform", accept: "application/json", contentType: "application/json",
		maxBytes: h.cfg.maxMetadataBytes, mutable: true, skipGate: true,
	}
	if host == "registry.opentofu.org" { // the list that the clients read
		spec.artifactPath = host + "/" + kind + "s/" + name + "/versions"
		spec.remoteURL = h.cfg.upstreams.openTofu + "/v1/" + kind + "s/" + name + "/versions"
	} else {
		spec.artifactPath = host + "/" + kind + "s/" + name + "/dates"
		spec.remoteURL = h.cfg.upstreams.terraform + "/v2/" + kind + "s/" + name + "?include=" + kind + "-versions"
	}
	data, err := h.metadata(ctx, spec)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Included []struct { // registry.terraform.io
			Attributes struct {
				Version   string    `json:"version"`
				Published time.Time `json:"published-at"`
			} `json:"attributes"`
		} `json:"included"`
		tfDiscovered                // OpenTofu: a provider
		Modules      []tfDiscovered `json:"modules"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for _, v := range doc.Included {
		out[v.Attributes.Version] = v.Attributes.Published
	}
	for _, list := range append(doc.Modules, doc.tfDiscovered) {
		for _, v := range list.Versions {
			out[v.Version] = v.Discovered
		}
	}
	return out, nil
}

// filterTerraform takes withheld versions out of the list of a module or provider, which is at path.
func (h *RemoteProxyHandler) filterTerraform(c *gin.Context, name, path string, data []byte) []byte {
	if !h.waits() {
		return data
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]any
	if dec.Decode(&doc) != nil {
		return data
	}
	lists := []map[string]any{doc} // a provider
	if modules, ok := doc["modules"].([]any); ok {
		lists = nil
		for _, m := range modules {
			if m, ok := m.(map[string]any); ok {
				lists = append(lists, m)
			}
		}
	}
	version := func(v any) string {
		m, _ := v.(map[string]any)
		s, _ := m["version"].(string)
		return s
	}
	var entries []listed
	for _, l := range lists {
		all, _ := l["versions"].([]any)
		for _, v := range all {
			entries = append(entries, listed{version(v), version(v)})
		}
	}
	hold := h.withheld(c, "terraform", name, path, entries)
	if len(hold) == 0 {
		return data
	}
	for _, l := range lists {
		all, _ := l["versions"].([]any)
		kept := []any{}
		for _, v := range all {
			if !hold[version(v)] {
				kept = append(kept, v)
			}
		}
		l["versions"] = kept
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return data
	}
	return out
}
