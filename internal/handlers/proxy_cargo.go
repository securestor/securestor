package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/crate"
)

// crates.io: the sparse index, the crates, and the search. The index has one line of JSON for each
// version, with its checksum and the time it was published. The registry serves config.json itself.

var (
	cargoNameRe    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)
	cargoVersionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9.+-]{0,200}$`)
	cargoQueryRe   = regexp.MustCompile(`^[a-zA-Z0-9_ .-]{0,100}$`)
)

// cargoLine is what the proxy reads of an index entry.
type cargoLine struct {
	Name      string    `json:"name"`
	Vers      string    `json:"vers"`
	Cksum     string    `json:"cksum"`
	Published time.Time `json:"pubtime"`
}

func cargoLines(data []byte, each func(line []byte, e cargoLine)) {
	for line := range bytes.Lines(data) {
		var e cargoLine
		if json.Unmarshal(line, &e) == nil && e.Vers != "" {
			each(line, e)
		}
	}
}

// ProxyCargo serves index/<file>, api/v1/crates?q= and api/v1/crates/<name>/<version>/download.
func (h *RemoteProxyHandler) ProxyCargo(c *gin.Context) {
	p, ok := h.requestPath(c, "cargo")
	if !ok {
		return
	}
	segs := strings.Split(p, "/")
	name := segs[len(segs)-1]
	switch {
	case segs[0] == "index" && cargoNameRe.MatchString(name) && name == strings.ToLower(name) && p == "index/"+crate.IndexPath(name):
		spec := h.cargoIndexSpec(name)
		spec.rewrite = func(c *gin.Context, body []byte) ([]byte, string) { return h.filterCargo(c, body), "" }
		h.proxyArtifact(c, spec)
	case p == "api/v1/crates":
		h.cargoSearch(c)
	case len(segs) == 6 && strings.HasPrefix(p, "api/v1/crates/") && segs[5] == "download" && cargoNameRe.MatchString(segs[3]) && cargoVersionRe.MatchString(segs[4]):
		name, version := segs[3], segs[4]
		file := name + "-" + version + ".crate"
		h.proxyArtifact(c, &proxySpec{
			artifactType: "cargo", artifactPath: "crates/" + name + "/" + file,
			remoteURL: h.cfg.upstreams.cratesFiles + "/crates/" + name + "/" + strings.ReplaceAll(file, "+", "%2B"),
			maxBytes:  h.cfg.maxArtifactBytes, contentType: "application/gzip",
			verify: func(ctx context.Context, _, sum string) error { return h.checkCrate(ctx, name, version, sum) },
		})
	default:
		respondProxyError(c, "cargo", http.StatusNotFound, "not_found", "not found")
	}
}

func (h *RemoteProxyHandler) cargoIndexSpec(name string) *proxySpec {
	path := crate.IndexPath(strings.ToLower(name))
	return &proxySpec{
		artifactType: "cargo", artifactPath: "index/" + path, remoteURL: h.cfg.upstreams.cratesIndex + "/" + path,
		maxBytes: h.cfg.maxMetadataBytes, mutable: true, skipGate: true, contentType: "text/plain; charset=utf-8",
	}
}

func (h *RemoteProxyHandler) cargoSearch(c *gin.Context) {
	q := strings.TrimSpace(c.Query("q"))
	if !cargoQueryRe.MatchString(q) {
		respondProxyError(c, "cargo", http.StatusBadRequest, "invalid_query", "invalid search text")
		return
	}
	perPage := 10
	if n, err := strconv.Atoi(c.Query("per_page")); err == nil && n > 0 {
		perPage = min(n, 100)
	}
	query := url.Values{"q": {q}, "per_page": {strconv.Itoa(perPage)}}.Encode()
	h.proxyArtifact(c, &proxySpec{
		artifactType: "cargo", artifactPath: "search", variant: query, remoteURL: h.cfg.upstreams.cratesAPI + "/api/v1/crates?" + query,
		accept: "application/json", contentType: "application/json", maxBytes: h.cfg.maxMetadataBytes, mutable: true, skipGate: true,
	})
}

// checkCrate compares a crate's SHA-256 with the index.
func (h *RemoteProxyHandler) checkCrate(ctx context.Context, name, version, sum string) error {
	data, err := h.metadata(ctx, h.cargoIndexSpec(name))
	if err != nil {
		return fmt.Errorf("read the checksum of %s %s: %w", name, version, err)
	}
	want := ""
	cargoLines(data, func(_ []byte, e cargoLine) {
		if e.Name == name && e.Vers == version {
			want = e.Cksum
		}
	})
	if want == "" || !strings.EqualFold(want, sum) {
		return fmt.Errorf("%w: %s %s has the checksum %s, the index has %q", errProxyIntegrity, name, version, sum, want)
	}
	return nil
}

func (h *RemoteProxyHandler) cargoReleases(ctx context.Context, name string) (map[string]time.Time, error) {
	data, err := h.metadata(ctx, h.cargoIndexSpec(name))
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	cargoLines(data, func(_ []byte, e cargoLine) { out[e.Vers] = e.Published })
	return out, nil
}

// filterCargo takes withheld versions out of a crate's index file.
func (h *RemoteProxyHandler) filterCargo(c *gin.Context, data []byte) []byte {
	name := ""
	var entries []listed
	cargoLines(data, func(_ []byte, e cargoLine) {
		name = e.Name
		entries = append(entries, listed{e.Vers, e.Vers})
	})
	if !cargoNameRe.MatchString(name) {
		return data
	}
	hold := h.withheld(c, "cargo", name, "", entries)
	if len(hold) == 0 {
		return data
	}
	var out bytes.Buffer
	cargoLines(data, func(line []byte, e cargoLine) {
		if !hold[e.Vers] {
			out.Write(line)
		}
	})
	return out.Bytes()
}
