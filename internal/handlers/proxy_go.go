package handlers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"golang.org/x/mod/sumdb/dirhash"

	"github.com/securestor/securestor/internal/gomodule"
)

// proxy.golang.org, and Go's public checksum database at sumdb/sum.golang.org/. Module zips are
// compared with that database before they are cached. A version is as old as its file on
// proxy.golang.org: the time in .info is that of the commit, which its author can set.

const (
	goSumDB        = "sumdb/sum.golang.org/"
	goDatesAtOnce  = 10
	goDatesAtMost  = 50
	maxProxyKeyLen = 500 // what a record of the cache can have
)

var (
	// In both, upper-case letters are written as ! and the lower-case letter
	goModuleRe  = regexp.MustCompile(`^[a-z0-9._~!-]+(/[a-z0-9._~!-]+)*$`)
	goVersionRe = regexp.MustCompile(`^[a-z0-9._~!+-]{1,255}$`)
	goTileRe    = regexp.MustCompile(`^tile/[0-9]{1,2}/([0-9]{1,2}|data)/(x[0-9]{3}/){0,6}[0-9]{3}(\.p/[0-9]{1,3})?$`)
)

// goFile is "<module>/@v/<version>.<info|mod|zip>", as written in URLs and decoded.
type goFile struct {
	escPath, escVersion, ext string
	path, version            string
}

// at is the address of another file of the version.
func (f goFile) at(ext string) string { return f.escPath + "/@v/" + f.escVersion + ext }

func parseGoFile(p string) (f goFile, ok bool) {
	esc, file, found := strings.Cut(p, "/@v/")
	dot := strings.LastIndexByte(file, '.')
	if !found || dot < 0 {
		return f, false
	}
	return newGoFile(esc, file[:dot], file[dot:])
}

func newGoFile(escPath, escVersion, ext string) (f goFile, ok bool) {
	if !goModuleRe.MatchString(escPath) || !goVersionRe.MatchString(escVersion) || ext != ".info" && ext != ".mod" && ext != ".zip" {
		return f, false
	}
	f = goFile{escPath: escPath, escVersion: escVersion, ext: ext}
	var err, err2 error
	f.path, err = module.UnescapePath(escPath)
	f.version, err2 = module.UnescapeVersion(escVersion)
	return f, err == nil && err2 == nil
}

// ProxyGo serves the GOPROXY protocol.
func (h *RemoteProxyHandler) ProxyGo(c *gin.Context) {
	p, ok := h.requestPath(c, "go")
	if !ok {
		return
	}
	if len(p) > maxProxyKeyLen-len("go:") {
		respondProxyError(c, "go", http.StatusNotFound, "not_found", "not found")
		return
	}
	if rest, ok := strings.CutPrefix(p, goSumDB); ok {
		h.proxyGoSum(c, rest)
		return
	}
	if esc, ok := strings.CutSuffix(p, "/@v/list"); ok && goModuleRe.MatchString(esc) {
		if name, err := module.UnescapePath(esc); err == nil {
			spec := h.goListSpec(esc)
			spec.rewrite = func(c *gin.Context, body []byte) ([]byte, string) { return h.filterGo(c, name, esc, body), "" }
			h.proxyArtifact(c, spec)
			return
		}
	}
	if esc, ok := strings.CutSuffix(p, "/@latest"); ok && goModuleRe.MatchString(esc) {
		if name, err := module.UnescapePath(esc); err == nil {
			h.proxyGoLatest(c, name, esc)
			return
		}
	}
	f, ok := parseGoFile(p)
	canonical := ok && module.CanonicalVersion(f.version) == f.version
	if !ok || !canonical && f.ext != ".info" { // only a version has files; a branch has the version it stands for now
		respondProxyError(c, "go", http.StatusNotFound, "not_found", "not found")
		return
	}
	h.proxyArtifact(c, h.goFileSpec(f, !canonical))
}

func (h *RemoteProxyHandler) goFileSpec(f goFile, moves bool) *proxySpec {
	spec := &proxySpec{
		artifactType: "go", artifactPath: f.at(f.ext), remoteURL: h.cfg.upstreams.goProxy + "/" + f.at(f.ext),
		maxBytes: h.cfg.maxMetadataBytes, mutable: moves, skipGate: true,
		contentType: map[string]string{".info": "application/json", ".mod": "text/plain; charset=utf-8", ".zip": "application/zip"}[f.ext],
	}
	if f.ext == ".zip" {
		spec.maxBytes, spec.skipGate = h.cfg.maxArtifactBytes, false
		spec.verify = func(ctx context.Context, file, _ string) error { return h.checkGoSum(ctx, f, file) }
	}
	return spec
}

func (h *RemoteProxyHandler) goListSpec(esc string) *proxySpec {
	return &proxySpec{
		artifactType: "go", artifactPath: esc + "/@v/list", remoteURL: h.cfg.upstreams.goProxy + "/" + esc + "/@v/list",
		maxBytes: h.cfg.maxMetadataBytes, mutable: true, skipGate: true, contentType: "text/plain; charset=utf-8",
	}
}

// --- The checksum database --------------------------------------------------

func (h *RemoteProxyHandler) proxyGoSum(c *gin.Context, rest string) {
	lookup, isLookup := strings.CutPrefix(rest, "lookup/")
	esc, version, _ := strings.Cut(lookup, "@")
	switch {
	case rest == "supported":
		c.Status(http.StatusOK)
	case rest == "latest" || goTileRe.MatchString(rest) || isLookup && goModuleRe.MatchString(esc) && goVersionRe.MatchString(version):
		h.proxyArtifact(c, h.goSumSpec(rest))
	default:
		respondProxyError(c, "go", http.StatusNotFound, "not_found", "not found")
	}
}

func (h *RemoteProxyHandler) goSumSpec(rest string) *proxySpec {
	return &proxySpec{
		artifactType: "go", artifactPath: goSumDB + rest, remoteURL: h.cfg.upstreams.goSum + "/" + rest,
		maxBytes: h.cfg.maxMetadataBytes, mutable: !strings.HasPrefix(rest, "tile/"), skipGate: true, contentType: "text/plain; charset=utf-8",
	}
}

// checkGoSum compares a module zip with the checksum database.
func (h *RemoteProxyHandler) checkGoSum(ctx context.Context, f goFile, file string) error {
	record, err := h.metadata(ctx, h.goSumSpec("lookup/"+f.escPath+"@"+f.escVersion))
	if err != nil {
		return fmt.Errorf("read the checksum of %s@%s: %w", f.path, f.version, err)
	}
	got, err := dirhash.HashZip(file, dirhash.Hash1)
	if err != nil {
		return fmt.Errorf("%w: %s@%s is not a readable zip: %v", errProxyIntegrity, f.path, f.version, err)
	}
	for line := range strings.Lines(string(record)) {
		if want, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), f.path+" "+f.version+" "); ok {
			if want != got {
				return fmt.Errorf("%w: %s@%s is %s, the checksum database has %s", errProxyIntegrity, f.path, f.version, got, want)
			}
			return nil
		}
	}
	return fmt.Errorf("%w: the checksum database has no checksum of %s@%s", errProxyIntegrity, f.path, f.version)
}

// --- New versions and malware -----------------------------------------------

// goRelease is when proxy.golang.org got a version.
func (h *RemoteProxyHandler) goRelease(ctx context.Context, f goFile) (map[string]time.Time, error) {
	at, err := h.lastModified(ctx, h.cfg.upstreams.goProxy+"/"+f.at(".mod"))
	if err != nil {
		return nil, err
	}
	return map[string]time.Time{f.version: at}, nil
}

// goListReleases dates the versions of a list. Each date is a request, so only the highest versions
// are looked up, until all of some in a row are old enough. Those below get no real date: they stay
// in the list, and are checked when they are downloaded.
func (h *RemoteProxyHandler) goListReleases(ctx context.Context, name, esc string) (map[string]time.Time, error) {
	data, err := h.metadata(ctx, h.goListSpec(esc))
	if err != nil {
		return nil, err
	}
	versions := gomodule.Listed(strings.Fields(string(data)))
	slices.Reverse(versions)
	out := map[string]time.Time{}
	for _, v := range versions {
		out[v] = time.Unix(0, 0)
	}
	minAge := h.gate.Policy().MinAge
	for i := 0; i < min(len(versions), goDatesAtMost); i += goDatesAtOnce {
		batch := versions[i:min(i+goDatesAtOnce, len(versions))]
		dates := make([]time.Time, len(batch))
		var wg sync.WaitGroup
		for j, v := range batch {
			escVersion, err := module.EscapeVersion(v)
			if err != nil {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				at, err := h.released(ctx, "go", packageVersion{name, v}, esc+"/@v/"+escVersion+".zip")
				if err != nil {
					slog.WarnContext(ctx, "release date of a go version not read", "component", "proxy", "module", name, "version", v, "error", err)
				}
				dates[j] = at
			}()
		}
		wg.Wait()
		waiting := false
		for j, at := range dates {
			if !at.IsZero() {
				out[batch[j]] = at
				waiting = waiting || time.Since(at) < minAge
			}
		}
		if !waiting {
			break
		}
	}
	return out, nil
}

// filterGo takes withheld versions out of a module's list.
func (h *RemoteProxyHandler) filterGo(c *gin.Context, name, esc string, data []byte) []byte {
	versions := strings.Fields(string(data))
	entries := make([]listed, len(versions))
	for i, v := range versions {
		entries[i] = listed{v, v}
	}
	hold := h.withheld(c, "go", name, esc, entries)
	if len(hold) == 0 {
		return data
	}
	var out bytes.Buffer
	for _, v := range versions {
		if !hold[v] {
			out.WriteString(v + "\n")
		}
	}
	return out.Bytes()
}

// proxyGoLatest answers @latest, which the go command asks for when a module has no versions, only
// commits. If that version is withheld, it is the highest one that is not.
func (h *RemoteProxyHandler) proxyGoLatest(c *gin.Context, name, esc string) {
	latest := func() *proxySpec {
		return &proxySpec{
			artifactType: "go", artifactPath: esc + "/@latest", remoteURL: h.cfg.upstreams.goProxy + "/" + esc + "/@latest",
			maxBytes: h.cfg.maxMetadataBytes, mutable: true, skipGate: true, contentType: "application/json",
		}
	}
	if h.store == nil || !h.gateEnabled() {
		h.proxyArtifact(c, latest())
		return
	}
	ctx := c.Request.Context()
	data, err := h.metadata(ctx, latest())
	if err != nil {
		respondFetchError(c, "go", err)
		return
	}
	f, ok := goInfoVersion(esc, data)
	if !ok {
		respondProxyError(c, "go", http.StatusBadGateway, "invalid_answer", "proxy.golang.org gave no usable version")
		return
	}
	zip := h.goFileSpec(f, false)
	verdict := h.screen(ctx, h.resolveTenantID(c), zip, zip.cacheKey())
	if !verdict.Blocked {
		h.proxyArtifact(c, latest())
		return
	}
	if list, err := h.metadata(ctx, h.goListSpec(esc)); err == nil {
		left := strings.Fields(string(h.filterGo(c, name, esc, list)))
		if escVersion, err := module.EscapeVersion(gomodule.Latest(left)); err == nil && len(left) > 0 {
			if f, ok := newGoFile(esc, escVersion, ".info"); ok {
				c.Header("Cache-Control", "no-cache")
				spec := h.goFileSpec(f, false)
				spec.moves = true
				h.proxyArtifact(c, spec)
				return
			}
		}
	}
	h.respondIfBlocked(c, "go", verdict)
}

var goInfoRe = regexp.MustCompile(`"Version"\s*:\s*"([^"\\]{1,255})"`)

// goInfoVersion is the zip of the version that an .info answer names.
func goInfoVersion(esc string, info []byte) (goFile, bool) {
	m := goInfoRe.FindSubmatch(info)
	if m == nil || !semver.IsValid(string(m[1])) {
		return goFile{}, false
	}
	version, err := module.EscapeVersion(string(m[1]))
	if err != nil {
		return goFile{}, false
	}
	return newGoFile(esc, version, ".zip")
}

// lastModified asks a registry for the date of a file.
func (h *RemoteProxyHandler) lastModified(ctx context.Context, address string) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := h.doUpstream(ctx, fetchRequest{method: http.MethodHead, url: address})
	if err != nil {
		return time.Time{}, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, &upstreamStatusError{status: resp.StatusCode}
	}
	at, err := http.ParseTime(resp.Header.Get("Last-Modified"))
	if err != nil {
		return time.Time{}, errors.New("the registry gives no date")
	}
	return at, nil
}
