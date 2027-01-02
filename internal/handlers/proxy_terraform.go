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
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/registry"
	"github.com/securestor/securestor/internal/tfmodule"
)

// The public Terraform and OpenTofu registries. The first part of a path is the registry's host:
//
//	<registry>/modules/<namespace>/<name>/<system>/versions
//	<registry>/modules/<namespace>/<name>/<system>/<version>/download          where the module is
//	<registry>/modules/<namespace>/<name>/<system>/<version>/module.tar.gz     the module
//	<registry>/providers/<namespace>/<type>/versions
//	<registry>/providers/<namespace>/<type>/<version>/download/<os>/<arch>     what the provider's files are
//	<registry>/providers/<namespace>/<type>/<version>/<os>/<arch>/<file>       one of them
//
// The registries do not have the modules themselves: they name a commit in a repository on
// GitHub, whose archive is fetched. Clients send no credentials when they download a file, so the
// addresses of files are signed (registry.RemoteLink).

const (
	tfModuleFile    = "module.tar.gz"
	tfSums          = "SHA256SUMS"
	tfSumsSignature = "SHA256SUMS.sig"

	// How long the answer that says where a module is waits for the module's scan. Terraform gives
	// up after 10 seconds. It shows the reason of a refusal here, but not of a refused download.
	tfVerdictWait = 7 * time.Second
)

var (
	tfNameRe    = regexp.MustCompile(`^[0-9A-Za-z](?:[0-9A-Za-z_-]{0,62}[0-9A-Za-z])?$`)
	tfVersionRe = regexp.MustCompile(`^[0-9][0-9A-Za-z.+-]{0,99}$`)
	gitCommitRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	gitRefRe    = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._/+-]{0,199}$`)
	gitRepoRe   = regexp.MustCompile(`^/[0-9A-Za-z-]{1,64}/[0-9A-Za-z._-]{1,100}$`)
)

// ProxyTerraform serves the paths above.
func (h *RemoteProxyHandler) ProxyTerraform(c *gin.Context) {
	p, ok := h.requestPath(c, "terraform")
	if !ok {
		return
	}
	segs := strings.Split(p, "/")
	base := map[string]string{"registry.terraform.io": h.cfg.upstreams.terraform, "registry.opentofu.org": h.cfg.upstreams.openTofu}[segs[0]]
	valid := base != "" && len(segs) >= 5
	names := 0 // parts of the name
	if valid {
		names = map[string]int{"modules": 3, "providers": 2}[segs[1]]
		valid = names > 0 && len(segs) > names+2
	}
	for i := 2; valid && i < names+2; i++ {
		valid = tfNameRe.MatchString(segs[i])
	}
	if !valid {
		respondProxyError(c, "terraform", http.StatusNotFound, "not_found", "not found")
		return
	}
	rest := segs[names+2:]
	if len(rest) == 1 && rest[0] == "versions" {
		h.proxyArtifact(c, &proxySpec{
			artifactType: "terraform", artifactPath: p, remoteURL: base + "/v1/" + strings.Join(segs[1:], "/"), accept: "application/json",
			contentType: "application/json", maxBytes: h.cfg.maxMetadataBytes, mutable: true, skipGate: true,
			rewrite: func(c *gin.Context, body []byte) ([]byte, string) {
				return h.filterTerraform(c, strings.Join(segs[2:names+2], "/"), p, body), ""
			},
		})
		return
	}
	if !tfVersionRe.MatchString(rest[0]) {
		respondProxyError(c, "terraform", http.StatusNotFound, "not_found", "not found")
		return
	}
	version := strings.Join(segs[:names+3], "/") // <registry>/<kind>/<name>/<version>
	remote := base + "/v1/" + strings.TrimPrefix(version, segs[0]+"/")
	switch {
	case names == 3 && len(rest) == 2 && rest[1] == "download":
		h.tfLocate(c, version, remote)
	case names == 3 && len(rest) == 2 && rest[1] == tfModuleFile:
		if spec, _, ok := h.tfModule(c, version, remote); ok {
			h.proxyArtifact(c, spec)
		}
	case names == 2 && len(rest) == 4 && tfNameRe.MatchString(rest[2]) && tfNameRe.MatchString(rest[3]) && rest[1] == "download":
		h.proxyArtifact(c, h.tfProviderSpec(version, remote, rest[2], rest[3]))
	case names == 2 && len(rest) == 4 && tfNameRe.MatchString(rest[1]) && tfNameRe.MatchString(rest[2]):
		h.tfProviderFile(c, version, remote, rest[1], rest[2], rest[3])
	default:
		respondProxyError(c, "terraform", http.StatusNotFound, "not_found", "not found")
	}
}

// --- modules ----------------------------------------------------------------

// tfSource is where a module is: a folder in a commit of a GitHub repository.
type tfSource struct{ repo, ref, dir string }

// parseTFSource reads an address such as git::https://github.com/<owner>/<repository>//<folder>?ref=<commit>.
func parseTFSource(s string) (tfSource, error) {
	unsupported := fmt.Errorf("the registry says that the module is at %.200q, and SecureStor fetches modules from GitHub only", s)
	u, err := url.Parse(strings.TrimPrefix(s, "git::"))
	if err != nil || u.Scheme != "https" || u.User != nil || !strings.EqualFold(u.Host, "github.com") {
		return tfSource{}, unsupported
	}
	repo, dir, _ := strings.Cut(u.Path, "//")
	src := tfSource{repo: strings.TrimSuffix(repo, ".git"), ref: u.Query().Get("ref"), dir: strings.Trim(dir, "/")}
	if !gitRepoRe.MatchString(src.repo) || !gitRefRe.MatchString(src.ref) || strings.Contains(src.ref, "..") {
		return tfSource{}, unsupported
	}
	if _, ok := cleanProxyPath(src.dir); src.dir != "" && !ok {
		return tfSource{}, unsupported
	}
	if !gitCommitRe.MatchString(src.ref) {
		src.ref = "refs/tags/" + src.ref
	}
	return src, nil
}

// tfModule looks up where the version of a module is and describes its download, or answers.
func (h *RemoteProxyHandler) tfModule(c *gin.Context, version, remote string) (*proxySpec, tfSource, bool) {
	data, err := h.metadata(c.Request.Context(), &proxySpec{
		artifactType: "terraform", artifactPath: version + "/download", remoteURL: remote + "/download", accept: "application/json",
		maxBytes: h.cfg.maxMetadataBytes, skipGate: true, bodyHeader: "X-Terraform-Get",
	})
	if err != nil {
		slog.WarnContext(c.Request.Context(), "terraform module lookup failed", "component", "proxy", "module", version, "error", err)
		respondFetchError(c, "terraform", err)
		return nil, tfSource{}, false
	}
	location := string(data) // of the header; OpenTofu's registry sends JSON
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		var doc struct {
			Location string `json:"location"`
		}
		_ = json.Unmarshal(data, &doc)
		location = doc.Location
	}
	src, err := parseTFSource(strings.TrimSpace(location))
	if err != nil {
		respondProxyError(c, "terraform", http.StatusBadGateway, "unsupported", err.Error())
		return nil, tfSource{}, false
	}
	return &proxySpec{
		artifactType: "terraform", artifactPath: version + "/" + tfModuleFile,
		remoteURL: h.cfg.upstreams.githubArchive + src.repo + "/tar.gz/" + src.ref,
		maxBytes:  min(h.cfg.maxArtifactBytes, tfmodule.MaxArchive), contentType: "application/gzip", convert: tfRepackage,
	}, src, true
}

func tfRepackage(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(tfmodule.FromArchive(in, out), out.Close())
}

// tfLocate answers with the address of the module in SecureStor.
func (h *RemoteProxyHandler) tfLocate(c *gin.Context, version, remote string) {
	spec, src, ok := h.tfModule(c, version, remote)
	if !ok {
		return
	}
	spec.ownedBy(c.Request.Context())
	tenantID := h.resolveTenantID(c)
	if h.respondIfBlocked(c, "terraform", h.screen(c.Request.Context(), tenantID, spec, spec.cacheKey())) ||
		h.respondIfBlocked(c, "terraform", h.soon(tenantID, spec, tfVerdictWait)) {
		return
	}
	link, query, _ := strings.Cut(remoteLink(c, spec.artifactPath), "?")
	if src.dir != "" {
		link += "//" + (&url.URL{Path: src.dir}).EscapedPath()
	}
	c.Header("Cache-Control", "no-store")
	c.Header("X-Terraform-Get", link+"?"+strings.TrimSuffix("archive=tar.gz&"+query, "&"))
	c.Status(http.StatusNoContent)
}

func remoteLink(c *gin.Context, path string) string {
	if v, ok := c.Get(registry.RemoteLinkKey); ok {
		if link, ok := v.(registry.RemoteLink); ok {
			return link(path)
		}
	}
	return proxyMountPrefix(c) + "/" + path
}

// soon fetches and checks a file before it is asked for. The zero Verdict is the answer when that
// takes longer than wait: the work goes on, and the download waits for it.
func (h *RemoteProxyHandler) soon(tenantID uuid.UUID, spec *proxySpec, wait time.Duration) downloadgate.Verdict {
	if !h.gateEnabled() || h.store == nil {
		return downloadgate.Verdict{}
	}
	done := make(chan downloadgate.Verdict, 1)
	go func() {
		var v downloadgate.Verdict
		defer func() {
			if r := recover(); r != nil {
				slog.Error("recovered from panic in proxy check", "path", spec.artifactPath, "panic", r)
			}
			done <- v
		}()
		ctx, key := context.Background(), spec.cacheKey()
		entry, hit := h.store.lookup(key)
		fetched := false
		if !hit || !time.Now().Before(entry.ExpiresAt) {
			fresh, leader, err := h.flights.do(ctx, key, func() (*proxyCacheEntry, error) { return h.fetchAndStore(spec, key) })
			if err != nil {
				return // the download tells the client
			}
			entry, fetched = fresh, leader && fresh.origin == "remote"
		}
		check := h.checkProxied(ctx, tenantID, spec, key, h.store.objectPath(entry.Object))
		h.afterServe(tenantID, spec, key, entry, nil, check, fetched)
		v = check.verdict
	}()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case v := <-done:
		return v
	case <-timer.C:
		return downloadgate.Verdict{}
	}
}

// --- providers --------------------------------------------------------------

type tfProvider struct {
	Filename  string `json:"filename"`
	URL       string `json:"download_url"`
	Shasum    string `json:"shasum"`
	Sums      string `json:"shasums_url"`
	Signature string `json:"shasums_signature_url"`
}

// tfProviderSpec is the description of a provider for one platform. The addresses in it lead to
// SecureStor. The signing keys stay, so that the client checks the publisher's signature.
func (h *RemoteProxyHandler) tfProviderSpec(version, remote, system, arch string) *proxySpec {
	platform := system + "/" + arch
	return &proxySpec{
		artifactType: "terraform", artifactPath: version + "/download/" + platform, remoteURL: remote + "/download/" + platform,
		accept: "application/json", contentType: "application/json", maxBytes: h.cfg.maxMetadataBytes, mutable: true, skipGate: true,
		rewrite: func(c *gin.Context, body []byte) ([]byte, string) {
			doc := map[string]any{}
			if err := json.Unmarshal(body, &doc); err != nil {
				return []byte(`{"errors":["the registry's answer is not valid"]}`), ""
			}
			file, _ := doc["filename"].(string)
			for key, name := range map[string]string{"download_url": file, "shasums_url": tfSums, "shasums_signature_url": tfSumsSignature} {
				doc[key] = remoteLink(c, version+"/"+platform+"/"+url.PathEscape(name))
			}
			out, _ := json.Marshal(doc)
			return out, ""
		},
	}
}

func (h *RemoteProxyHandler) tfProviderFile(c *gin.Context, version, remote, system, arch, file string) {
	data, err := h.metadata(c.Request.Context(), h.tfProviderSpec(version, remote, system, arch))
	if err != nil {
		respondFetchError(c, "terraform", err)
		return
	}
	var doc tfProvider
	if err := json.Unmarshal(data, &doc); err != nil {
		respondProxyError(c, "terraform", http.StatusBadGateway, "upstream_error", "the registry's answer is not valid")
		return
	}
	spec := &proxySpec{artifactType: "terraform", artifactPath: version + "/" + system + "/" + arch + "/" + file}
	switch {
	case file == tfSums:
		spec.remoteURL = doc.Sums
	case file == tfSumsSignature:
		spec.remoteURL = doc.Signature
	case file == doc.Filename && strings.HasSuffix(file, ".zip"):
		check, ok := digestCheck("sha256:"+doc.Shasum, "registry shasum")
		if !ok {
			respondProxyError(c, "terraform", http.StatusBadGateway, "integrity_mismatch", "the registry has no usable checksum for this provider")
			return
		}
		spec.remoteURL, spec.maxBytes, spec.contentType = doc.URL, h.cfg.maxArtifactBytes, "application/zip"
		spec.checks = []integrityCheck{check}
		h.proxyArtifact(c, spec)
		return
	default:
		respondProxyError(c, "terraform", http.StatusNotFound, "not_found", "not found")
		return
	}
	spec.maxBytes, spec.skipGate, spec.contentType = h.cfg.maxMetadataBytes, true, "application/octet-stream"
	h.proxyArtifact(c, spec)
}
