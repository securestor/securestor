package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/vulndb"
	"github.com/securestor/securestor/internal/vulndb/semantic"
)

// Screening decides by a package's name and version, before anything is
// fetched: known malware is refused, and so is a version that has not been
// public for the download gate's minimum age. Such versions are also taken out
// of the version lists of npm, PyPI and NuGet, so that clients choose an older
// one. Maven's list has published checksums and is left alone; Docker Hub
// gives no reliable date, so images do not wait. proxy_age.go has the formats
// whose versions are not simply a list.

const (
	headerWithheld    = "X-SecureStor-Policy-Withheld"
	pypiJSONAccept    = "application/vnd.pypi.simple.v1+json"
	maxReleaseEntries = 2000
	releaseRetry      = time.Minute // how soon an unknown version is looked up again
)

// packageAdvisories is what the vulnerability database says about a package.
type packageAdvisories interface {
	Malicious(version string) (advisory string)
	Fixes(version string) bool
}

// SetVulnerabilityDatabase lets the proxy refuse known malicious packages, and
// serve a new version at once when it fixes a vulnerability.
func (h *RemoteProxyHandler) SetVulnerabilityDatabase(db *vulndb.DB) {
	h.advisories = func(ctx context.Context, format, name string) (packageAdvisories, error) {
		return db.Known(ctx, vulndb.EcosystemOf(format), name)
	}
}

// KnownMalicious names the malicious package a cached file belongs to, or "".
func (h *RemoteProxyHandler) KnownMalicious(ctx context.Context, cacheKey string) (string, error) {
	if h.gate == nil || !h.gate.Policy().BlockMalicious {
		return "", nil
	}
	format, path, _ := strings.Cut(cacheKey, ":")
	for _, p := range proxiedPackages(format, path) {
		known, err := h.knownAdvisories(ctx, format, p.name)
		if err != nil {
			return "", err
		}
		if id := known.Malicious(p.version); id != "" && !h.gate.Policy().ExemptFromMalicious(format, p.name, p.version) {
			return downloadgate.MaliciousPackage(p.name, p.version, id), nil
		}
	}
	return "", nil
}

// packageVersion is a version of a package, as its registry names it.
type packageVersion struct{ name, version string }

// proxiedPackages names the package version a file belongs to. A PyPI file
// name can have two readings; other paths have one, or none.
func proxiedPackages(format, path string) []packageVersion {
	switch format {
	case "npm":
		name, file, ok := strings.Cut(path, "/-/")
		if !ok || name == "" {
			return nil
		}
		short := name[strings.LastIndex(name, "/")+1:]
		version, _ := strings.CutPrefix(file[strings.LastIndex(file, "/")+1:], short+"-")
		return []packageVersion{{name, strings.TrimSuffix(version, ".tgz")}}
	case "pypi":
		if strings.HasPrefix(path, "packages/") {
			return pypiFilePackages(path[strings.LastIndex(path, "/")+1:])
		}
	case "nuget":
		if m := nugetFlatRe.FindStringSubmatch(path); m != nil && m[2] != "" {
			return []packageVersion{{m[1], m[2]}}
		}
	case "maven":
		p := strings.Split(path, "/")
		if n := len(p); n >= 4 && strings.HasPrefix(p[n-1], p[n-3]+"-") {
			return []packageVersion{{strings.Join(p[:n-3], ".") + ":" + p[n-3], p[n-2]}}
		}
	}
	return otherPackages(format, path)
}

var (
	pypiName   = regexp.MustCompile(`[-_.]+`)
	pypiDigits = regexp.MustCompile(`^\d+$`)
)

func normalizePyPI(name string) string {
	return pypiName.ReplaceAllString(strings.ToLower(name), "-")
}

// pypiFilePackages reads "<name>-<version>-<tags>.whl" and "<name>-<version>.tar.gz".
func pypiFilePackages(file string) []packageVersion {
	file = strings.TrimSuffix(strings.TrimSuffix(file, ".asc"), ".metadata")
	if parts := strings.Split(file, "-"); len(parts) >= 3 && (strings.HasSuffix(file, ".whl") || strings.HasSuffix(file, ".egg")) {
		return []packageVersion{{normalizePyPI(parts[0]), parts[1]}}
	}
	for _, ext := range pypiDistExts {
		file = strings.TrimSuffix(file, ext)
	}
	at := strings.LastIndex(file, "-")
	if at <= 0 {
		return nil
	}
	out := []packageVersion{{normalizePyPI(file[:at]), file[at+1:]}}
	// "foo-1.0-1" is version "1.0-1" (a post-release) of foo
	if head := strings.LastIndex(file[:at], "-"); head > 0 && pypiDigits.MatchString(file[at+1:]) {
		out = append(out, packageVersion{normalizePyPI(file[:head]), file[head+1:]})
	}
	return out
}

// screen checks the requested package version. The zero Verdict allows it.
func (h *RemoteProxyHandler) screen(ctx context.Context, tenantID uuid.UUID, spec *proxySpec, cacheKey string) downloadgate.Verdict {
	if !h.gateEnabled() || spec.skipGate {
		return downloadgate.Verdict{}
	}
	policy := h.gate.Policy()
	packages := proxiedPackages(spec.artifactType, spec.artifactPath)
	if len(packages) == 0 {
		return downloadgate.Verdict{}
	}
	known := make([]packageAdvisories, len(packages))
	for i, p := range packages {
		var err error
		if known[i], err = h.knownAdvisories(ctx, spec.artifactType, p.name); err != nil {
			slog.WarnContext(ctx, "download gate could not look up a package", "cache_key", cacheKey, "error", err)
			// Unknown is not clean: like a scan that could not run
			return h.evaluateAndReport(policy, downloadgate.ScanState{ScanFailed: true}, tenantID, cacheKey, spec.artifactPath, spec.artifactType)
		}
		if id := known[i].Malicious(p.version); id != "" && policy.BlockMalicious && !policy.ExemptFromMalicious(spec.artifactType, p.name, p.version) {
			state := downloadgate.ScanState{KnownMalicious: downloadgate.MaliciousPackage(p.name, p.version, id)}
			return h.evaluateAndReport(policy, state, tenantID, cacheKey, p.name+" "+p.version, spec.artifactType)
		}
	}
	if policy.MinAge <= 0 {
		return downloadgate.Verdict{}
	}
	if e, ok := h.store.lookup(cacheKey); ok && time.Since(e.FetchedAt) >= policy.MinAge {
		return downloadgate.Verdict{} // here for longer than that
	}
	// A wait passes by itself, so nobody is alerted
	v := policy.Refuse(h.tooNew(ctx, policy, spec, packages, known))
	if v.Reason != "" {
		slog.InfoContext(ctx, "download gate: new version waits", "cache_key", cacheKey, "tenant_id", tenantID, "blocked", v.Blocked, "reason", v.Reason)
	}
	return v
}

func (h *RemoteProxyHandler) knownAdvisories(ctx context.Context, format, name string) (packageAdvisories, error) {
	if h.advisories == nil {
		return vulndb.Known{}, nil
	}
	return h.advisories(ctx, format, name)
}

// tooNew says why the version has to wait, or "".
func (h *RemoteProxyHandler) tooNew(ctx context.Context, policy downloadgate.Policy, spec *proxySpec, packages []packageVersion, known []packageAdvisories) string {
	var problem error
	for i, p := range packages {
		if policy.ExemptFromAge(spec.artifactType, p.name, p.version) {
			return ""
		}
		released, err := h.released(ctx, spec.artifactType, p, spec.artifactPath)
		if err != nil {
			problem = err
			continue
		}
		if released.IsZero() {
			continue
		}
		return waitReason(policy, p, released, known[i])
	}
	slog.WarnContext(ctx, "download gate could not read a release date", "artifact_type", spec.artifactType, "artifact_path", spec.artifactPath, "error", problem)
	return fmt.Sprintf("the release date of %s %s could not be read, and new versions wait %s", packages[0].name, packages[0].version, days(policy.MinAge))
}

func waitReason(policy downloadgate.Policy, p packageVersion, released time.Time, known packageAdvisories) string {
	if time.Since(released) >= policy.MinAge || known.Fixes(p.version) {
		return ""
	}
	return fmt.Sprintf("%s %s is too new: released %s, new versions wait %s (until %s)", p.name, p.version,
		released.UTC().Format("2006-01-02 15:04 UTC"), days(policy.MinAge), released.Add(policy.MinAge).UTC().Format("2006-01-02 15:04 UTC"))
}

func days(d time.Duration) string {
	if d == 24*time.Hour {
		return "1 day"
	}
	return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
}

// ---------------------------------------------------------------------------
// Release dates

// releaseDates keeps the dates read from the registries in memory. A date
// never changes, so only versions not seen yet are looked up.
type releaseDates struct {
	mu   sync.Mutex
	list map[string]*releases // "<format>:<package>"
}

type releases struct {
	read time.Time
	at   map[string]time.Time // by version, and by file path where the registry dates files
}

func (r *releaseDates) get(key string, wanted ...string) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.list[key]
	if e == nil {
		return time.Time{}, false
	}
	for _, w := range wanted {
		if at, ok := e.at[w]; ok {
			return at, true
		}
	}
	return time.Time{}, time.Since(e.read) < releaseRetry
}

func (r *releaseDates) put(key string, at map[string]time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.list == nil || len(r.list) >= maxReleaseEntries && r.list[key] == nil {
		r.list = map[string]*releases{}
	}
	r.list[key] = &releases{read: time.Now(), at: at}
}

// released is when a version was published; zero when the registry does not
// say. path is the requested file.
func (h *RemoteProxyHandler) released(ctx context.Context, format string, p packageVersion, path string) (time.Time, error) {
	key, wanted := releaseKey(format, p, path)
	if at, ok := h.releaseDates.get(key, wanted...); ok {
		return at, nil
	}
	at, err := h.readReleases(ctx, format, p, path)
	if err != nil {
		return time.Time{}, err
	}
	h.releaseDates.put(key, at)
	got, _ := h.releaseDates.get(key, wanted...)
	return got, nil
}

func (h *RemoteProxyHandler) readReleases(ctx context.Context, format string, p packageVersion, path string) (map[string]time.Time, error) {
	switch format {
	case "npm":
		data, err := h.metadata(ctx, h.npmPackumentSpec(p.name, false))
		if err != nil {
			return nil, err
		}
		return npmReleases(data)
	case "pypi":
		data, err := h.metadata(ctx, &proxySpec{
			artifactType: "pypi", artifactPath: "simple/" + p.name + "/", variant: "json",
			remoteURL: h.cfg.upstreams.pypiIndex + "/simple/" + url.PathEscape(p.name) + "/", accept: pypiJSONAccept,
			maxBytes: h.cfg.maxMetadataBytes, mutable: true, skipGate: true, contentType: pypiJSONAccept,
		})
		if err != nil {
			return nil, err
		}
		return pypiReleases(data)
	case "nuget":
		return h.nugetReleases(ctx, p.name)
	case "maven":
		return h.mavenRelease(ctx, p)
	}
	return h.readOtherReleases(ctx, format, p, path)
}

// metadata returns an index through the cache, as a client would get it.
func (h *RemoteProxyHandler) metadata(ctx context.Context, spec *proxySpec) ([]byte, error) {
	spec.ownedBy(ctx)
	key := spec.cacheKey()
	entry, hit := h.store.lookup(key)
	if !hit || !time.Now().Before(entry.ExpiresAt) {
		fresh, _, err := h.flights.do(ctx, key, func() (*proxyCacheEntry, error) { return h.fetchAndStore(spec, key) })
		if err == nil {
			entry = fresh
		} else if !hit || time.Now().After(entry.ExpiresAt.Add(h.cfg.staleGrace)) {
			return nil, err
		}
	}
	return readFileLimited(h.store.objectPath(entry.Object), h.cfg.maxMetadataBytes)
}

func npmReleases(data []byte) (map[string]time.Time, error) {
	var doc struct {
		Time     map[string]any `json:"time"` // "unpublished" is an object
		Versions map[string]struct {
			Dist struct {
				Tarball string `json:"tarball"`
			} `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for version, v := range doc.Versions {
		text, _ := doc.Time[version].(string)
		at, err := time.Parse(time.RFC3339, text)
		if err != nil {
			continue
		}
		out[version] = at
		// Some old tarballs are not named after their version
		if u, err := url.Parse(v.Dist.Tarball); err == nil && u.Path != "" {
			out[strings.TrimPrefix(u.Path, "/")] = at
		}
	}
	return out, nil
}

func pypiReleases(data []byte) (map[string]time.Time, error) {
	var doc struct {
		Files []struct {
			URL    string `json:"url"`
			Upload string `json:"upload-time"`
		} `json:"files"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for _, f := range doc.Files {
		u, err := url.Parse(f.URL)
		at, terr := time.Parse(time.RFC3339, f.Upload)
		if err != nil || terr != nil {
			continue
		}
		path := strings.TrimPrefix(u.Path, "/")
		out[path], out[path+".metadata"] = at, at
	}
	return out, nil
}

const nugetRegistrations = "/v3/registration5-gz-semver2/"

type nugetPage struct {
	ID    string `json:"@id"`
	Items []struct {
		ID      string    `json:"@id"` // ends in "<version>.json"
		Commit  time.Time `json:"commitTimeStamp"`
		Catalog struct {
			Published time.Time `json:"published"`
		} `json:"catalogEntry"`
	} `json:"items"`
}

func (h *RemoteProxyHandler) nugetReleases(ctx context.Context, id string) (map[string]time.Time, error) {
	base := h.cfg.upstreams.nugetAPI + nugetRegistrations
	read := func(path string, into any) error {
		data, err := h.metadata(ctx, h.nugetMetadataSpec("v3/registration/"+path, base+path, true))
		if err != nil {
			return err
		}
		return json.Unmarshal(data, into)
	}
	var index struct {
		Items []nugetPage `json:"items"`
	}
	if err := read(id+"/index.json", &index); err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for _, page := range index.Items {
		if page.Items == nil { // packages with many versions keep them in separate documents
			path, ok := strings.CutPrefix(page.ID, base)
			if !ok || !nugetRegRe.MatchString("v3/registration/"+path) {
				return nil, errors.New("unexpected address of a NuGet registration page")
			}
			if err := read(path, &page); err != nil {
				return nil, err
			}
		}
		for _, leaf := range page.Items {
			at := leaf.Catalog.Published
			if at.Year() < 2000 { // unlisted versions say 1900: use the last change, which is no earlier
				at = leaf.Commit
			}
			if !at.IsZero() {
				out[nugetLeafVersion(leaf.ID)] = at
			}
		}
	}
	return out, nil
}

func nugetLeafVersion(id string) string {
	return strings.ToLower(strings.TrimSuffix(id[strings.LastIndex(id, "/")+1:], ".json"))
}

// mavenRelease asks for the date of the version's POM: Maven Central's files
// never change once published.
func (h *RemoteProxyHandler) mavenRelease(ctx context.Context, p packageVersion) (map[string]time.Time, error) {
	group, artifact, _ := strings.Cut(p.name, ":")
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := h.doUpstream(ctx, fetchRequest{method: http.MethodHead,
		url: fmt.Sprintf("%s/%s/%s/%s/%s-%s.pom", h.cfg.upstreams.maven, strings.ReplaceAll(group, ".", "/"), artifact, p.version, artifact, p.version)})
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &upstreamStatusError{status: resp.StatusCode}
	}
	at, err := http.ParseTime(resp.Header.Get("Last-Modified"))
	if err != nil {
		return nil, err
	}
	return map[string]time.Time{p.version: at}, nil
}

// ---------------------------------------------------------------------------
// Version lists

// listed is an entry of a version list: a version, or a PyPI file of one.
type listed struct {
	key     string
	version string
}

// withheld returns which entries a list may not offer. It only answers for a
// gate that blocks: one that warns serves everything. When something cannot be
// read the entry stays; the download is checked again. path is where the list
// is, for formats that have more than one for a package.
func (h *RemoteProxyHandler) withheld(c *gin.Context, format, name, path string, entries []listed) map[string]bool {
	if !h.gateEnabled() || len(entries) == 0 {
		return nil
	}
	policy := h.gate.Policy()
	if policy.Mode != downloadgate.ModeBlock {
		return nil
	}
	ctx := c.Request.Context()
	known, err := h.knownAdvisories(ctx, format, name)
	if err != nil {
		slog.WarnContext(ctx, "version list not checked for malicious packages", "artifact_type", format, "package", name, "error", err)
		known = vulndb.Known{} // the download is refused
	}
	var dates map[string]time.Time
	if policy.MinAge > 0 {
		if dates, err = h.readReleases(ctx, format, packageVersion{name: name}, path); err != nil {
			slog.WarnContext(ctx, "version list not checked for new versions", "artifact_type", format, "package", name, "error", err)
		} else {
			key, _ := releaseKey(format, packageVersion{name: name}, path)
			h.releaseDates.put(key, dates)
		}
	}
	out := map[string]bool{}
	var names []string
	for _, e := range entries {
		p := packageVersion{name, e.version}
		hold := policy.BlockMalicious && known.Malicious(e.version) != "" && !policy.ExemptFromMalicious(format, name, e.version)
		if !hold && dates != nil && !policy.ExemptFromAge(format, name, e.version) {
			at := dates[e.key] // not dated yet: newer than the dates
			hold = at.IsZero() && !known.Fixes(e.version) || !at.IsZero() && waitReason(policy, p, at, known) != ""
		}
		if hold {
			out[e.key] = true
			if !slices.Contains(names, e.version) {
				names = append(names, e.version)
			}
		}
	}
	if len(out) > 0 {
		slices.Sort(names)
		if len(names) > 20 {
			names = append(names[:20], "...")
		}
		// For people who look why a version is missing
		c.Header(headerWithheld, strings.Join(names, ", "))
		slog.InfoContext(ctx, "download gate: versions left out of a list", "artifact_type", format, "package", name, "versions", names)
	}
	return out
}

// filterNpmPackument takes withheld versions out of an npm document.
func (h *RemoteProxyHandler) filterNpmPackument(c *gin.Context, name string, data []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]any
	if dec.Decode(&doc) != nil {
		return data
	}
	versions, _ := doc["versions"].(map[string]any)
	entries := make([]listed, 0, len(versions))
	for v := range versions {
		entries = append(entries, listed{v, v})
	}
	hold := h.withheld(c, "npm", name, "", entries)
	if len(hold) == 0 {
		return data
	}
	times, _ := doc["time"].(map[string]any)
	for v := range hold {
		delete(versions, v)
		delete(times, v)
	}
	tags, _ := doc["dist-tags"].(map[string]any)
	for tag, v := range tags {
		version, _ := v.(string)
		if !hold[version] {
			continue
		}
		delete(tags, tag)
		if tag == "latest" { // npm install needs one
			if next := newestStable(versions, version); next != "" {
				tags[tag] = next
			}
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(doc) != nil {
		return data
	}
	return buf.Bytes()
}

// newestStable is the highest version left below the one withheld: a higher
// one was not "latest" for a reason.
func newestStable(versions map[string]any, below string) string {
	limit, err := semantic.Parse(below, "npm")
	if err != nil {
		return ""
	}
	best := ""
	var bestVersion semantic.Version
	for text, raw := range versions {
		if core, _, _ := strings.Cut(text, "+"); strings.Contains(core, "-") {
			continue // a pre-release
		}
		if m, _ := raw.(map[string]any); m["deprecated"] != nil && m["deprecated"] != "" && m["deprecated"] != false {
			continue
		}
		v, err := semantic.Parse(text, "npm")
		if err != nil {
			continue
		}
		if c, err := v.Compare(limit); err != nil || c >= 0 {
			continue
		}
		if best != "" {
			if c, err := v.Compare(bestVersion); err != nil || c <= 0 {
				continue
			}
		}
		best, bestVersion = text, v
	}
	return best
}

// filterPyPISimple takes the links to withheld files out of a project page.
func (h *RemoteProxyHandler) filterPyPISimple(c *gin.Context, project string, html []byte) []byte {
	project = normalizePyPI(project)
	links := regexp.MustCompile(`(?s)<a\s[^>]*?href="` + regexp.QuoteMeta(h.cfg.upstreams.pypiFiles) + `/(packages/[^"#?]+)[^"]*"[^>]*>.*?</a>\s*(?:<br\s*/?>)?`)
	path := func(link []byte) string {
		p, err := url.PathUnescape(string(links.FindSubmatch(link)[1]))
		if err != nil {
			return ""
		}
		return p
	}
	var entries []listed
	for _, link := range links.FindAll(html, -1) {
		p := path(link)
		e := listed{key: p}
		for _, candidate := range pypiFilePackages(p[strings.LastIndex(p, "/")+1:]) {
			if candidate.name == project {
				e.version = candidate.version
			}
		}
		entries = append(entries, e)
	}
	hold := h.withheld(c, "pypi", project, "", entries)
	if len(hold) == 0 {
		return html
	}
	return links.ReplaceAllFunc(html, func(link []byte) []byte {
		if hold[path(link)] {
			return nil
		}
		return link
	})
}

// filterNuGet takes withheld versions out of a package's version list and
// registrations. id is the package.
func (h *RemoteProxyHandler) filterNuGet(c *gin.Context, id string, data []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]any
	if dec.Decode(&doc) != nil {
		return data
	}
	version := func(v any) string { // a version, or a registration leaf
		if leaf, ok := v.(map[string]any); ok {
			at, _ := leaf["@id"].(string)
			return nugetLeafVersion(at)
		}
		s, _ := v.(string)
		return strings.ToLower(s)
	}
	field := "versions"
	lists := []map[string]any{doc} // what holds versions: the document, or its pages
	if items, ok := doc["items"].([]any); ok {
		field = "items"
		pages := []map[string]any{}
		for _, p := range items {
			if page, ok := p.(map[string]any); ok && page["items"] != nil {
				pages = append(pages, page)
			}
		}
		if len(pages) > 0 {
			lists = pages
		} else if len(items) > 0 && !isNuGetLeaf(items[0]) {
			return data // pages in separate documents
		}
	}
	var entries []listed
	for _, l := range lists {
		all, _ := l[field].([]any)
		for _, v := range all {
			entries = append(entries, listed{version(v), version(v)})
		}
	}
	hold := h.withheld(c, "nuget", id, "", entries)
	if len(hold) == 0 {
		return data
	}
	for _, l := range lists {
		all, _ := l[field].([]any)
		kept := []any{}
		for _, v := range all {
			if !hold[version(v)] {
				kept = append(kept, v)
			}
		}
		l[field] = kept
		if _, ok := l["count"]; ok {
			l["count"] = len(kept)
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return data
	}
	return out
}

func isNuGetLeaf(v any) bool {
	m, _ := v.(map[string]any)
	return m["catalogEntry"] != nil
}
