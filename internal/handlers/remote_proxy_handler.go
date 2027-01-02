package handlers

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/publicurl"
	"github.com/securestor/securestor/internal/registry"
	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/security"
	"github.com/securestor/securestor/internal/storage"
	"github.com/securestor/securestor/internal/tenant"
	"golang.org/x/crypto/blake2b"
)

// Remote proxy configuration, read from the environment at startup:
//
//	PROXY_MAX_ARTIFACT_MB      largest artifact downloaded from an upstream (default 2048)
//	PROXY_MAX_MODEL_MB         the same for a file of a Hugging Face model or dataset (default 20480)
//	PROXY_MAX_METADATA_MB      largest index / packument / tag list (default 128)
//	PROXY_CACHE_DIR            on-disk proxy cache (default $STORAGE_PATH/proxy-cache, else ./data/proxy-cache)
//	PROXY_CACHE_MAX_GB         evict least recently used entries above this size (default 0: unbounded)
//	PROXY_ARTIFACT_TTL         lifetime of immutable artifacts (default 168h)
//	PROXY_METADATA_TTL         lifetime of mutable metadata: packuments, indexes, tags (default 10m)
//	PROXY_STALE_GRACE          how long expired metadata may still be served while the upstream is down (default 24h)
//	PROXY_FETCH_TIMEOUT        overall limit for one upstream download (default 30m)
//	PROXY_IDLE_TIMEOUT         abort a download that makes no progress for this long (default 2m)
//	PROXY_LEGACY_CACHE_MAX_MB  replicate proxied artifacts up to this size to other nodes (default 64; 0 disables)
//	PUBLIC_URL                 external origin used in rewritten npm / PyPI / Helm links
//	DOCKERHUB_USERNAME, DOCKERHUB_TOKEN  optional Docker Hub credentials for token requests
const (
	proxyUserAgent            = "SecureStor-Proxy/1.0"
	proxyMaxDockerManifest    = 16 << 20
	proxyMaxRedirects         = 5
	proxyTokenResponseLimit   = 1 << 20
	proxyTempMaxAge           = time.Hour
	proxyHintMaxAge           = 30 * 24 * time.Hour
	proxyJanitorInterval      = time.Hour
	maxCachedRegistryTokens   = 4096
	dockerManifestAcceptTypes = "application/vnd.oci.image.index.v1+json, " +
		"application/vnd.oci.image.manifest.v1+json, " +
		"application/vnd.docker.distribution.manifest.list.v2+json, " +
		"application/vnd.docker.distribution.manifest.v2+json"
	npmAbbreviatedAccept = "application/vnd.npm.install-v1+json"
)

var (
	errProxyRefused   = errors.New("upstream request refused by proxy policy")
	errProxyTooLarge  = errors.New("upstream artifact exceeds the proxy size limit")
	errProxyIntegrity = errors.New("upstream content failed integrity verification")
	errProxyStalled   = errors.New("upstream download stalled")
)

// upstreamStatusError reports a non-200 upstream response.
type upstreamStatusError struct {
	status     int
	retryAfter string
}

func (e *upstreamStatusError) Error() string {
	return fmt.Sprintf("upstream returned %d", e.status)
}

// proxyUpstreams are the base URLs of the proxied registries.
type proxyUpstreams struct {
	maven, pypiIndex, pypiFiles, helm, docker, npm string
	// nugetAPI serves nuget.org's flat container and registrations;
	// nugetSearch its search service.
	nugetAPI, nugetSearch string
	conan, huggingFace    string
	// terraform and openTofu are module and provider registries; the modules themselves
	// come from githubArchive.
	terraform, openTofu, githubArchive string
	// goSum is the checksum database of the modules in goProxy.
	goProxy, goSum                      string
	cratesIndex, cratesFiles, cratesAPI string
}

func defaultProxyUpstreams() proxyUpstreams {
	return proxyUpstreams{
		maven:       "https://repo1.maven.org/maven2",
		pypiIndex:   "https://pypi.org",
		pypiFiles:   "https://files.pythonhosted.org",
		helm:        "https://charts.helm.sh/stable",
		docker:      "https://registry-1.docker.io",
		npm:         "https://registry.npmjs.org",
		nugetAPI:    "https://api.nuget.org",
		nugetSearch: "https://azuresearch-usnc.nuget.org",
		conan:       "https://center2.conan.io",
		huggingFace: "https://huggingface.co",
		terraform:   "https://registry.terraform.io",
		openTofu:    "https://registry.opentofu.org",

		githubArchive: "https://codeload.github.com",

		goProxy:     "https://proxy.golang.org",
		goSum:       "https://sum.golang.org",
		cratesIndex: "https://index.crates.io",
		cratesFiles: "https://static.crates.io",
		cratesAPI:   "https://crates.io",
	}
}

func (u proxyUpstreams) all() []string {
	return []string{u.maven, u.pypiIndex, u.pypiFiles, u.helm, u.docker, u.npm, u.nugetAPI, u.nugetSearch,
		u.conan, u.huggingFace, u.terraform, u.openTofu, u.githubArchive,
		u.goProxy, u.goSum, u.cratesIndex, u.cratesFiles, u.cratesAPI}
}

type proxyConfig struct {
	maxArtifactBytes    int64
	maxModelBytes       int64 // a file of a Hugging Face model or dataset
	maxMetadataBytes    int64
	legacyCacheMaxBytes int64
	cacheDir            string
	cacheMaxBytes       int64
	artifactTTL         time.Duration
	metadataTTL         time.Duration
	staleGrace          time.Duration
	fetchTimeout        time.Duration
	idleTimeout         time.Duration
	publicURL           string
	dockerUsername      string
	dockerToken         string
	upstreams           proxyUpstreams
	scanConcurrency     int // 0: defaultScanConcurrency
	// cacheStatusHeaders adds X-Cache-Hit and X-Cache-Source to responses
	// (PROXY_CACHE_STATUS_HEADERS). Off by default: the cache is shared by all
	// tenants, so the headers would tell one tenant what others have pulled
	// (R13). Turn it on only for a single-tenant install or to troubleshoot.
	cacheStatusHeaders bool
	// allowInsecureUpstreams permits http:// upstreams and private addresses. Tests only.
	allowInsecureUpstreams bool
}

func proxyConfigFromEnv() proxyConfig {
	cacheDir := strings.TrimSpace(os.Getenv("PROXY_CACHE_DIR"))
	if cacheDir == "" {
		base := strings.TrimSpace(os.Getenv("STORAGE_PATH"))
		if base == "" {
			base = "./data"
		}
		cacheDir = filepath.Join(base, "proxy-cache")
	}
	return proxyConfig{
		maxArtifactBytes:    envNonNegativeInt64("PROXY_MAX_ARTIFACT_MB", 2048) << 20,
		maxModelBytes:       envNonNegativeInt64("PROXY_MAX_MODEL_MB", 20480) << 20,
		maxMetadataBytes:    envNonNegativeInt64("PROXY_MAX_METADATA_MB", 128) << 20,
		legacyCacheMaxBytes: envNonNegativeInt64("PROXY_LEGACY_CACHE_MAX_MB", 64) << 20,
		cacheDir:            cacheDir,
		cacheMaxBytes:       envNonNegativeInt64("PROXY_CACHE_MAX_GB", 0) << 30,
		artifactTTL:         envPositiveDuration("PROXY_ARTIFACT_TTL", 168*time.Hour),
		metadataTTL:         envPositiveDuration("PROXY_METADATA_TTL", 10*time.Minute),
		staleGrace:          envPositiveDuration("PROXY_STALE_GRACE", 24*time.Hour),
		fetchTimeout:        envPositiveDuration("PROXY_FETCH_TIMEOUT", 30*time.Minute),
		idleTimeout:         envPositiveDuration("PROXY_IDLE_TIMEOUT", 2*time.Minute),
		publicURL:           publicurl.FromEnv(),
		dockerUsername:      strings.TrimSpace(os.Getenv("DOCKERHUB_USERNAME")),
		dockerToken:         strings.TrimSpace(os.Getenv("DOCKERHUB_TOKEN")),
		upstreams:           defaultProxyUpstreams(),
		cacheStatusHeaders:  envBool("PROXY_CACHE_STATUS_HEADERS"),
		scanConcurrency:     int(envNonNegativeInt64("DOWNLOAD_GATE_SCAN_CONCURRENCY", 0)),
	}
}

// envBool reports whether the variable is set to a true value (1, true, yes, on).
func envBool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func envNonNegativeInt64(name string, def int64) int64 {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n > 1<<20 {
		slog.Warn("ignoring invalid proxy setting, using default", "setting", name, "value", v, "default", def)
		return def
	}
	return n
}

func envPositiveDuration(name string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		slog.Warn("ignoring invalid proxy setting, using default", "setting", name, "value", v, "default", def.String())
		return def
	}
	return d
}

// RemoteProxyHandler handles proxy requests for all remote registries (Gin version).
//
// Downloads are streamed to an on-disk, content-addressed cache (never held whole
// in memory), verified against upstream digests where the ecosystem publishes them,
// checked by the download gate for the calling tenant on every request (cache hit or
// miss), and then served from disk.
type RemoteProxyHandler struct {
	scanManager      *scanner.ScannerManager
	repo             *repository.RemoteProxyRepository // nil only in tests
	client           *http.Client
	replicationMixin *ReplicationMixin        // Enterprise replication support
	ssrfProtection   *security.SSRFProtection // SSRF attack protection (nil only in tests)

	cfg       proxyConfig
	store     *proxyStore
	shared    *proxySharedTier // nil without a shared object-storage tier
	zones     ZoneLimits       // nil: none
	tokens    *registryTokenCache
	flights   *flightGroup
	hostRules []proxyHostRule

	// gate enforces the vulnerability policy on proxied downloads (see SetDownloadGate).
	gate *downloadgate.Gate
	// malware runs ClamAV over proxied package files alongside the
	// vulnerability scanners (skipped when ClamAV is not installed).
	malware *scanner.MalwareEngine
	// scanFile scans an artifact on disk; replaceable in tests.
	scanFile func(ctx context.Context, artifactType, artifactPath, file string) (proxyScanResult, error)
	// gateCachedState / gateRecordScan read and write per-tenant scan state; replaceable in tests.
	gateCachedState func(ctx context.Context, tenantID uuid.UUID, cacheKey string) (downloadgate.ScanState, bool, error)
	gateRecordScan  func(ctx context.Context, tenantID uuid.UUID, cacheKey string, c downloadgate.Counts, malwareScanned, quarantined bool, reason string) error
	// gateRecordFailure marks a tenant's scan of a cached item as failed; replaceable in tests.
	gateRecordFailure func(ctx context.Context, tenantID uuid.UUID, cacheKey string) error
	// backgroundScans holds "<tenant>|<cache key>" while a background scan runs,
	// so concurrent downloads of one item start one scan.
	backgroundScans sync.Map
	// gateScans are the scans downloads are waiting for, by the same key.
	gateScans scanFlights
	// scanSlots bounds the scans of proxied packages that run at once.
	scanSlots chan struct{}
	// lookupHostedImage finds a hosted (scanned) Docker manifest with the given digest.
	lookupHostedImage func(ctx context.Context, tenantID uuid.UUID, digest string) (*models.Artifact, error)
	// advisories names known malicious packages; nil without the vulnerability database.
	advisories   func(ctx context.Context, format, name string) (packageAdvisories, error)
	releaseDates releaseDates
}

// NewRemoteProxyHandler creates a new unified remote proxy handler. repo
// stores the proxy bookkeeping; gateRepo finds hosted images for the
// download gate.
func NewRemoteProxyHandler(scanManager *scanner.ScannerManager, repo *repository.RemoteProxyRepository, gateRepo *repository.DownloadGateRepository) *RemoteProxyHandler {
	h := newRemoteProxyHandler(scanManager, repo, proxyConfigFromEnv())
	if gateRepo != nil {
		h.lookupHostedImage = hostedImageLookup(gateRepo)
	}
	if h.store != nil {
		go h.store.runJanitor(proxyJanitorInterval, h.cfg.cacheMaxBytes, h.cfg.staleGrace)
	}
	return h
}

func newRemoteProxyHandler(scanManager *scanner.ScannerManager, repo *repository.RemoteProxyRepository, cfg proxyConfig) *RemoteProxyHandler {
	if cfg.scanConcurrency <= 0 {
		cfg.scanConcurrency = defaultScanConcurrency()
	}
	h := &RemoteProxyHandler{
		scanManager: scanManager,
		malware:     scanner.NewMalwareEngineFromEnv(),
		repo:        repo,
		cfg:         cfg,
		tokens:      newRegistryTokenCache(),
		flights:     &flightGroup{calls: map[string]*flightCall{}},
		hostRules:   buildProxyHostRules(cfg.upstreams),
		scanSlots:   make(chan struct{}, cfg.scanConcurrency),
	}
	if !cfg.allowInsecureUpstreams {
		h.ssrfProtection = security.NewSSRFProtection(security.SSRFConfig{
			AllowedDomains: proxySSRFDomains(cfg.upstreams),
			AllowPrivate:   false, // Block private IPs in production
		})
	}
	h.client = newProxyHTTPClient(cfg, h.checkRedirect)

	store, err := openProxyStore(cfg.cacheDir)
	if err != nil {
		fallback := filepath.Join(os.TempDir(), "securestor-proxy-cache")
		slog.Warn("proxy cache dir unusable, falling back (set PROXY_CACHE_DIR)", "cache_dir", cfg.cacheDir, "fallback_dir", fallback, "error", err)
		if store, err = openProxyStore(fallback); err != nil {
			slog.Error("no usable proxy cache directory, proxy requests will fail", "error", err)
		}
	}
	h.store = store
	return h
}

// SetReplicationMixin enables replication support for proxied artifacts
func (h *RemoteProxyHandler) SetReplicationMixin(mixin *ReplicationMixin) {
	h.replicationMixin = mixin
}

// SetZones tells the rules of the repositories' storage zones. What may not
// leave its zone is kept out of the shared tier, and scans obey them, too.
func (h *RemoteProxyHandler) SetZones(z ZoneLimits) { h.zones = z }

// InvalidateCacheKey drops one proxied entry ("<type>:<path>") from the proxy cache.
func (h *RemoteProxyHandler) InvalidateCacheKey(cacheKey string) {
	if h.store != nil {
		h.store.invalidate(cacheKey)
	}
	if h.shared != nil {
		if err := h.shared.invalidate(context.Background(), cacheKey); err != nil {
			slog.Error("failed to remove entry from the proxy shared cache", "cache_key", cacheKey, "error", err)
		}
	}
}

// PurgeCache removes every proxied entry from this replica's cache and, with
// a shared tier, from the shared tier and (within one sync interval) every
// other replica's cache.
func (h *RemoteProxyHandler) PurgeCache() error {
	if h.shared != nil {
		if err := h.shared.purge(context.Background()); err != nil {
			return fmt.Errorf("purge shared cache: %w", err)
		}
	}
	if h.store == nil {
		return nil
	}
	return h.store.purge()
}

// CachedObject returns the stored copy of a proxied entry ("<type>:<path>"),
// if the proxy cache still holds it. Path is the content-addressed file:
// read it, never write or move it.
func (h *RemoteProxyHandler) CachedObject(cacheKey string) (ProxyCachedObject, bool) {
	if h.store == nil {
		return ProxyCachedObject{}, false
	}
	e, ok := h.store.lookup(cacheKey)
	if !ok && h.shared != nil {
		// Held by the shared tier only: bring it into this replica's cache.
		ctx, cancel := context.WithTimeout(context.Background(), h.cfg.fetchTimeout)
		defer cancel()
		if se, _ := h.shared.lookup(ctx, cacheKey); se != nil && h.shared.pull(ctx, se, 0) == nil {
			e, ok = se, true
		}
	}
	if !ok {
		return ProxyCachedObject{}, false
	}
	return ProxyCachedObject{Path: h.store.objectPath(e.Object), ContentType: e.ContentType, SHA256: e.Object,
		Size: e.Size, FetchedAt: e.FetchedAt, ExpiresAt: e.ExpiresAt}, true
}

// CacheUsage reports what the proxy cache held at the janitor's last pass,
// and its configured size limit (0: unbounded).
func (h *RemoteProxyHandler) CacheUsage() ProxyCacheUsage {
	if h.store == nil {
		return ProxyCacheUsage{MaxBytes: h.cfg.cacheMaxBytes}
	}
	u := h.store.lastUsage()
	u.MaxBytes = h.cfg.cacheMaxBytes
	if h.shared != nil {
		su := h.shared.Usage()
		u.Shared = &su
	}
	return u
}

// InCache reports whether this replica's cache or the shared tier holds a
// usable copy of cacheKey, without copying any content.
func (h *RemoteProxyHandler) InCache(ctx context.Context, cacheKey string) bool {
	if h.store != nil {
		if _, ok := h.store.lookup(cacheKey); ok {
			return true
		}
	}
	if h.shared != nil {
		e, _ := h.shared.lookup(ctx, cacheKey)
		return e != nil
	}
	return false
}

// EnableSharedCache puts a shared object-storage tier behind this replica's
// local cache and starts syncing with it. It fails when the store refuses the
// request, so a misconfigured tier is noticed at startup. When the store does
// not answer, it fails with mode "on"; with "auto" the tier is bypassed until
// the store answers (see SharedCacheReady).
func (h *RemoteProxyHandler) EnableSharedCache(ctx context.Context, store storage.ObjectStore, cfg ProxySharedCacheConfig) error {
	if h.store == nil {
		return fmt.Errorf("the local proxy cache is not available")
	}
	t := newProxySharedTier(store, cfg, h.store, h.cfg.staleGrace)
	if err := t.connect(ctx); err != nil {
		if cfg.Mode != "auto" || !storage.StoreUnavailable(err) {
			t.stop()
			return err
		}
		slog.Warn("the object store does not answer; starting without the proxy shared cache, which is enabled once it does", "component", "proxy", "error", err)
	}
	t.run()
	h.shared = t
	return nil
}

// SharedCacheEnabled reports whether a shared tier is configured.
func (h *RemoteProxyHandler) SharedCacheEnabled() bool { return h.shared != nil }

// SharedCacheReady reports whether the shared tier is in use: it is configured,
// and its store has answered since this server started.
func (h *RemoteProxyHandler) SharedCacheReady() bool { return h.shared != nil && h.shared.isReady() }

// RunSharedCacheJanitor cleans the shared tier until ctx ends. Run it on one
// replica at a time (leader election).
func (h *RemoteProxyHandler) RunSharedCacheJanitor(ctx context.Context) {
	if h.shared != nil {
		h.shared.runJanitor(ctx)
	}
}

// ProxyCachedObject is one stored proxy cache entry.
type ProxyCachedObject struct {
	Path        string
	ContentType string
	SHA256      string
	Size        int64
	FetchedAt   time.Time
	ExpiresAt   time.Time
}

// ProxyCacheUsage is the size of the proxy cache. Entries count cache keys;
// Objects and Bytes count stored content, which keys with identical content share.
type ProxyCacheUsage struct {
	Entries    int       `json:"entries"`
	Objects    int       `json:"objects"`
	Bytes      int64     `json:"size_bytes"`
	MaxBytes   int64     `json:"max_bytes"`
	MeasuredAt time.Time `json:"measured_at,omitempty"`
	// Shared is the shared object-storage tier, when one is configured.
	Shared *SharedCacheUsage `json:"shared,omitempty"`
}

// ---------------------------------------------------------------------------
// Upstream policy: allowlist, redirects, private addresses

// proxyHostRule matches an upstream host: exactly, or by prefix and suffix.
type proxyHostRule struct{ exact, prefix, suffix string }

func (r proxyHostRule) match(host string) bool {
	if r.exact != "" {
		return host == r.exact
	}
	return len(host) > len(r.prefix)+len(r.suffix) &&
		strings.HasPrefix(host, r.prefix) && strings.HasSuffix(host, r.suffix)
}

func buildProxyHostRules(up proxyUpstreams) []proxyHostRule {
	var rules []proxyHostRule
	for _, base := range append(up.all(), defaultProxyUpstreams().all()...) {
		if u, err := url.Parse(base); err == nil && u.Host != "" {
			rules = append(rules, proxyHostRule{exact: canonicalHost(u)})
		}
	}
	return append(rules,
		proxyHostRule{exact: "releases.hashicorp.com"},                                    // Terraform providers
		proxyHostRule{exact: "github.com"},                                                // Terraform providers
		proxyHostRule{exact: "release-assets.githubusercontent.com"},                      // files of GitHub releases
		proxyHostRule{exact: "objects.githubusercontent.com"},                             // files of GitHub releases
		proxyHostRule{exact: "storage.googleapis.com"},                                    // large Go modules
		proxyHostRule{suffix: ".hf.co"},                                                   // Hugging Face file storage
		proxyHostRule{exact: "auth.docker.io"},                                            // Docker Hub token service
		proxyHostRule{suffix: ".cloudflare.docker.com"},                                   // Docker Hub blob CDN
		proxyHostRule{suffix: ".cloudfront.docker.com"},                                   // Docker Hub blob CDN
		proxyHostRule{prefix: "docker-images-prod.", suffix: ".r2.cloudflarestorage.com"}, // Docker Hub blob storage
	)
}

// proxySSRFDomains is the coarse allowlist handed to SSRFProtection; the host rules above are stricter.
func proxySSRFDomains(up proxyUpstreams) []string {
	domains := []string{
		"repo1.maven.org", "pypi.org", "files.pythonhosted.org", "charts.helm.sh",
		"registry-1.docker.io", "registry.npmjs.org", "docker.io", "gcr.io", "quay.io",
		"auth.docker.io", "cloudflare.docker.com", "cloudfront.docker.com", "r2.cloudflarestorage.com",
		"releases.hashicorp.com", "github.com", "githubusercontent.com", "hf.co",
		"storage.googleapis.com",
	}
	for _, base := range up.all() {
		if u, err := url.Parse(base); err == nil && u.Hostname() != "" {
			domains = append(domains, strings.ToLower(u.Hostname()))
		}
	}
	return domains
}

// withoutURL removes the address from an HTTP client's error: registries redirect to links that let
// anyone who reads them in a log download the file.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// canonicalHost returns the lower-case host, dropping the scheme's default port.
func canonicalHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" || (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		return host
	}
	return net.JoinHostPort(host, port)
}

func (h *RemoteProxyHandler) hostAllowed(host string) bool {
	for _, r := range h.hostRules {
		if r.match(host) {
			return true
		}
	}
	return false
}

// validateUpstream refuses URLs outside the upstream allowlist, non-https URLs,
// embedded credentials and (via SSRFProtection) hosts resolving to private ranges.
func (h *RemoteProxyHandler) validateUpstream(u *url.URL) error {
	switch u.Scheme {
	case "https":
	case "http":
		if !h.cfg.allowInsecureUpstreams {
			return fmt.Errorf("%w: plain http to %s", errProxyRefused, u.Host)
		}
	default:
		return fmt.Errorf("%w: scheme %q", errProxyRefused, u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("%w: credentials in URL", errProxyRefused)
	}
	if host := canonicalHost(u); !h.hostAllowed(host) {
		return fmt.Errorf("%w: host %s is not an allowed upstream", errProxyRefused, host)
	}
	if h.ssrfProtection != nil {
		if err := h.ssrfProtection.ValidateURL(u.String()); err != nil {
			return fmt.Errorf("%w: %v", errProxyRefused, err)
		}
	}
	return nil
}

// checkRedirect only follows redirects to allowlisted https upstreams.
func (h *RemoteProxyHandler) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= proxyMaxRedirects {
		return fmt.Errorf("%w: too many redirects", errProxyRefused)
	}
	if err := h.validateUpstream(req.URL); err != nil {
		slog.WarnContext(req.Context(), "proxy refused upstream redirect", "host", req.URL.Host, "error", err)
		return err
	}
	// Never forward registry tokens or credentials to a different host (CDNs use signed URLs).
	if canonicalHost(req.URL) != canonicalHost(via[0].URL) {
		req.Header.Del("Authorization")
	}
	return nil
}

// denyNonPublicDial runs at connect time, after DNS resolution, so a hostname that
// re-resolves to an internal address (DNS rebinding) is still refused.
func denyNonPublicDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: bad address %q", errProxyRefused, address)
	}
	ip := net.ParseIP(host)
	if ip == nil || !isPublicIP(ip) {
		return fmt.Errorf("%w: %s is not a public address", errProxyRefused, host)
	}
	return nil
}

func isPublicIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 0, v4[0] >= 240: // "this network", reserved, broadcast
			return false
		case v4[0] == 100 && v4[1]&0xc0 == 64: // 100.64.0.0/10 carrier-grade NAT
			return false
		case v4[0] == 198 && v4[1]&0xfe == 18: // 198.18.0.0/15 benchmarking
			return false
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 0: // 192.0.0.0/24 IETF
			return false
		}
	}
	return true
}

// newProxyHTTPClient has no overall timeout (large layers can take a long time);
// each download is bounded by PROXY_FETCH_TIMEOUT and an idle watchdog instead.
// Environment HTTP proxies are deliberately not used, so the dial check sees the real upstream.
func newProxyHTTPClient(cfg proxyConfig, checkRedirect func(*http.Request, []*http.Request) error) *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if !cfg.allowInsecureUpstreams {
		dialer.Control = denyNonPublicDial
	}
	return &http.Client{
		CheckRedirect: checkRedirect,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
			ExpectContinueTimeout: time.Second,
		},
	}
}

// ---------------------------------------------------------------------------
// Request paths

// cleanProxyPath strips the leading slash and rejects traversal, empty segments,
// control characters and characters that would change the upstream URL's meaning.
func cleanProxyPath(raw string) (string, bool) {
	p := strings.TrimPrefix(raw, "/")
	if p == "" || len(p) > 2048 {
		return "", false
	}
	for _, r := range p {
		if r <= 0x20 || r == 0x7f || strings.ContainsRune(`\%?#"<>`, r) {
			return "", false
		}
	}
	for _, seg := range strings.Split(strings.TrimSuffix(p, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	return p, true
}

// proxyMountPrefix is the route prefix this request matched, e.g. /api/v1/proxy/npm.
func proxyMountPrefix(c *gin.Context) string {
	if m, ok := c.Get(proxyMountContextKey); ok {
		if mount, ok := m.(string); ok {
			return mount
		}
	}
	if fp := c.FullPath(); strings.HasSuffix(fp, "/*path") {
		return strings.TrimSuffix(fp, "/*path")
	}
	return strings.TrimSuffix(c.Request.URL.Path, c.Param("path"))
}

// externalBase is the scheme://host clients use to reach this server
// (PUBLIC_URL, else the request's host; only X-Forwarded-Proto is honoured).
func (h *RemoteProxyHandler) externalBase(c *gin.Context) string {
	if h.cfg.publicURL != "" {
		return h.cfg.publicURL
	}
	scheme := "http"
	if c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + c.Request.Host
}

func (h *RemoteProxyHandler) proxyBase(c *gin.Context) string {
	return h.externalBase(c) + proxyMountPrefix(c)
}

// proxySpec describes how one proxied request is fetched, verified, gated and served.
type proxySpec struct {
	artifactType string
	artifactPath string // validated request path; cache key is "<type>:<path>"
	variant      string // distinguishes representations of the same path
	remoteURL    string
	accept       string
	maxBytes     int64
	mutable      bool // metadata that changes upstream: short TTL, may be served stale
	skipGate     bool // indexes / packuments: not artifacts, nothing to scan
	contentType  string

	dockerRepo               string // enables the registry bearer-token flow
	dockerDigest             string // known content digest (blobs, manifests by digest)
	dockerManifest           bool
	verifyDockerDigestHeader bool
	head                     bool // the client asks for the headers only (set by proxyArtifact)
	scanned                  bool // the manifest of an image, which is scanned (set by recordManifest)

	checks  []integrityCheck // always-on integrity checks
	hintKey string           // integrity recorded from upstream metadata, if any

	checksumHeader string                                                  // response header with the file's SHA-256
	bodyHeader     string                                                  // response header to store instead of the body, when there is one
	verify         func(ctx context.Context, file, sha256Hex string) error // checks the download before it is stored
	convert        func(src, dst string) error                             // repackages the download before it is stored
	etag           string                                                  // instead of one made from the stored file
	moves          bool                                                    // the URL names something else later, though the file never changes

	repositoryID uuid.UUID // the remote repository requested, if any (set by proxyArtifact)
	thisServer   bool      // keep it out of the shared tier: the repository is confined

	afterFetch func(file string)                                  // runs once per download, before serving
	rewrite    func(c *gin.Context, body []byte) ([]byte, string) // serve-time transform (links)
}

func (s *proxySpec) cacheKey() string {
	key := fmt.Sprintf("%s:%s", s.artifactType, s.artifactPath)
	if s.variant != "" {
		key += "#" + s.variant
	}
	return key
}

func (s *proxySpec) ttl(cfg proxyConfig) time.Duration {
	if s.mutable {
		return cfg.metadataTTL
	}
	return cfg.artifactTTL
}

func (h *RemoteProxyHandler) requestPath(c *gin.Context, artifactType string) (string, bool) {
	p, ok := cleanProxyPath(c.Param("path"))
	if !ok {
		respondProxyError(c, artifactType, http.StatusBadRequest, "invalid_path", "invalid artifact path")
	}
	return p, ok
}

// ProxyMaven handles Maven Central proxy - GET /api/v1/proxy/maven/*path
func (h *RemoteProxyHandler) ProxyMaven(c *gin.Context) {
	artifactPath, ok := h.requestPath(c, "maven")
	if !ok {
		return
	}
	base := artifactPath[strings.LastIndex(artifactPath, "/")+1:]
	h.proxyArtifact(c, &proxySpec{
		artifactType: "maven",
		artifactPath: artifactPath,
		remoteURL:    h.cfg.upstreams.maven + "/" + artifactPath,
		maxBytes:     h.cfg.maxArtifactBytes,
		mutable:      strings.HasPrefix(base, "maven-metadata"),
		skipGate:     strings.HasPrefix(base, "maven-metadata"),
	})
}

var (
	pypiProjectRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`)
	pypiBlakePathRe = regexp.MustCompile(`^packages/([0-9a-f]{2})/([0-9a-f]{2})/([0-9a-f]{60})/([^/]+)$`)
	pypiDistExts    = []string{".whl", ".tar.gz", ".zip", ".egg", ".tar.bz2", ".tgz", ".tar.xz", ".exe", ".msi", ".rpm", ".dmg", ".deb"}
)

// ProxyPyPI handles PyPI proxy - GET /api/v1/proxy/pypi/*path
func (h *RemoteProxyHandler) ProxyPyPI(c *gin.Context) {
	artifactPath, ok := h.requestPath(c, "pypi")
	if !ok {
		return
	}

	// PyPI simple API (PEP 503 HTML; links are rewritten so files come through this proxy)
	if strings.HasPrefix(artifactPath, "simple/") {
		project := strings.TrimSuffix(strings.TrimPrefix(artifactPath, "simple/"), "/")
		if !pypiProjectRe.MatchString(project) {
			respondProxyError(c, "pypi", http.StatusBadRequest, "invalid_path", "invalid PyPI project name")
			return
		}
		filesBase := h.cfg.upstreams.pypiFiles
		h.proxyArtifact(c, &proxySpec{
			artifactType: "pypi",
			artifactPath: "simple/" + project + "/",
			remoteURL:    h.cfg.upstreams.pypiIndex + "/simple/" + project + "/",
			accept:       "text/html",
			maxBytes:     h.cfg.maxMetadataBytes,
			mutable:      true,
			skipGate:     true,
			contentType:  "text/html; charset=utf-8",
			afterFetch: func(file string) {
				data, err := readFileLimited(file, h.cfg.maxMetadataBytes)
				if err != nil {
					return
				}
				for p, sum := range pypiSimpleHashes(data, filesBase) {
					h.store.putHint("pypi:"+p, integrityHint{Sha256: sum})
				}
			},
			rewrite: func(c *gin.Context, body []byte) ([]byte, string) {
				return rewritePyPISimple(h.filterPyPISimple(c, project, body), filesBase, h.proxyBase(c)+"/packages"), ""
			},
		})
		return
	}

	// PyPI package files
	if strings.HasPrefix(artifactPath, "packages/") {
		spec := &proxySpec{
			artifactType: "pypi",
			artifactPath: artifactPath,
			remoteURL:    h.cfg.upstreams.pypiFiles + "/" + artifactPath,
			maxBytes:     h.cfg.maxArtifactBytes,
			hintKey:      "pypi:" + artifactPath,
		}
		// files.pythonhosted.org stores each file under its BLAKE2b-256 digest.
		if m := pypiBlakePathRe.FindStringSubmatch(artifactPath); m != nil && hasAnySuffix(m[4], pypiDistExts) {
			if want, err := hex.DecodeString(m[1] + m[2] + m[3]); err == nil {
				spec.checks = append(spec.checks, integrityCheck{algo: "blake2b-256", want: want, source: "PyPI storage path"})
			}
		}
		h.proxyArtifact(c, spec)
		return
	}

	respondProxyError(c, "pypi", http.StatusBadRequest, "invalid_path", "Invalid PyPI path")
}

// ProxyHelm handles Helm Charts proxy - GET /api/v1/proxy/helm/*path
func (h *RemoteProxyHandler) ProxyHelm(c *gin.Context) {
	artifactPath, ok := h.requestPath(c, "helm")
	if !ok {
		return
	}
	spec := &proxySpec{
		artifactType: "helm",
		artifactPath: artifactPath,
		remoteURL:    h.cfg.upstreams.helm + "/" + artifactPath,
		maxBytes:     h.cfg.maxArtifactBytes,
	}
	if artifactPath == "index.yaml" {
		helmBase := h.cfg.upstreams.helm
		spec.maxBytes = h.cfg.maxMetadataBytes
		spec.mutable, spec.skipGate = true, true
		spec.rewrite = func(c *gin.Context, body []byte) ([]byte, string) {
			return bytes.ReplaceAll(body, []byte(helmBase+"/"), []byte(h.proxyBase(c)+"/")), ""
		}
	}
	h.proxyArtifact(c, spec)
}

const dockerNamePattern = `[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*`

var (
	dockerManifestRe = regexp.MustCompile(`^v2/(` + dockerNamePattern + `)/manifests/([A-Za-z0-9_][A-Za-z0-9_.-]{0,127}|sha256:[a-f0-9]{64})$`)
	dockerBlobRe     = regexp.MustCompile(`^v2/(` + dockerNamePattern + `)/blobs/(sha256:[a-f0-9]{64})$`)
	dockerTagsRe     = regexp.MustCompile(`^v2/(` + dockerNamePattern + `)/tags/list$`)
)

// normalizeDockerRepo maps Docker Hub short names ("alpine") to "library/alpine".
func normalizeDockerRepo(name string) string {
	if !strings.Contains(name, "/") {
		return "library/" + name
	}
	return name
}

func (h *RemoteProxyHandler) dockerBlobSpec(repo, digest string) *proxySpec {
	check, _ := digestCheck(digest, "Docker blob digest")
	return &proxySpec{
		artifactType: "docker",
		artifactPath: "v2/" + repo + "/blobs/" + digest,
		remoteURL:    h.cfg.upstreams.docker + "/v2/" + repo + "/blobs/" + digest,
		maxBytes:     h.cfg.maxArtifactBytes,
		dockerRepo:   repo,
		dockerDigest: digest,
		checks:       []integrityCheck{check},
	}
}

// ProxyDocker handles Docker Hub proxy - GET /api/v1/proxy/docker/v2/*path
func (h *RemoteProxyHandler) ProxyDocker(c *gin.Context) {
	if p := strings.Trim(c.Param("path"), "/"); p == "v2" {
		c.Header("Docker-Distribution-API-Version", "registry/2.0")
		c.JSON(http.StatusOK, gin.H{})
		return
	}
	artifactPath, ok := h.requestPath(c, "docker")
	if !ok {
		return
	}
	base := h.cfg.upstreams.docker

	if m := dockerBlobRe.FindStringSubmatch(artifactPath); m != nil {
		h.proxyArtifact(c, h.dockerBlobSpec(normalizeDockerRepo(m[1]), m[2]))
		return
	}
	if m := dockerManifestRe.FindStringSubmatch(artifactPath); m != nil {
		repo, ref := normalizeDockerRepo(m[1]), m[2]
		spec := &proxySpec{
			artifactType:   "docker",
			artifactPath:   "v2/" + repo + "/manifests/" + ref,
			remoteURL:      base + "/v2/" + repo + "/manifests/" + ref,
			accept:         dockerManifestAcceptTypes,
			maxBytes:       min(h.cfg.maxMetadataBytes, proxyMaxDockerManifest),
			dockerRepo:     repo,
			dockerManifest: true,
		}
		if check, ok := digestCheck(ref, "Docker manifest digest"); ok {
			spec.dockerDigest = ref
			spec.checks = []integrityCheck{check}
		} else {
			spec.mutable = true // tags move
			spec.verifyDockerDigestHeader = true
		}
		h.proxyArtifact(c, spec)
		return
	}
	if m := dockerTagsRe.FindStringSubmatch(artifactPath); m != nil {
		repo := normalizeDockerRepo(m[1])
		h.proxyArtifact(c, &proxySpec{
			artifactType: "docker",
			artifactPath: "v2/" + repo + "/tags/list",
			remoteURL:    base + "/v2/" + repo + "/tags/list",
			maxBytes:     h.cfg.maxMetadataBytes,
			mutable:      true,
			skipGate:     true,
			dockerRepo:   repo,
		})
		return
	}
	respondProxyError(c, "docker", http.StatusNotFound, "unsupported", "unsupported registry API path")
}

// ProxyNpm handles npm registry proxy - GET /api/v1/proxy/npm/*path
func (h *RemoteProxyHandler) ProxyNpm(c *gin.Context) {
	artifactPath, ok := h.requestPath(c, "npm")
	if !ok {
		return
	}
	remoteURL := h.cfg.upstreams.npm + "/" + artifactPath

	switch {
	case strings.Contains(artifactPath, "/-/") && strings.HasSuffix(artifactPath, ".tgz"):
		// Tarball: verified against dist.integrity recorded from the packument.
		h.proxyArtifact(c, &proxySpec{
			artifactType: "npm",
			artifactPath: artifactPath,
			remoteURL:    remoteURL,
			maxBytes:     h.cfg.maxArtifactBytes,
			hintKey:      "npm:" + artifactPath,
		})
	case strings.HasPrefix(artifactPath, "-/"):
		// Registry API endpoints (ping, search, ...): pass through, not cached for long.
		h.proxyArtifact(c, &proxySpec{
			artifactType: "npm", artifactPath: artifactPath, remoteURL: remoteURL,
			maxBytes: h.cfg.maxMetadataBytes, mutable: true, skipGate: true,
		})
	default:
		abbreviated := strings.Contains(c.GetHeader("Accept"), npmAbbreviatedAccept)
		h.proxyArtifact(c, h.npmPackumentSpec(artifactPath, abbreviated))
	}
}

// npmPackumentSpec fetches a package's document; dist.tarball is rewritten so
// installs download through this proxy.
func (h *RemoteProxyHandler) npmPackumentSpec(artifactPath string, abbreviated bool) *proxySpec {
	spec := &proxySpec{
		artifactType: "npm",
		artifactPath: artifactPath,
		remoteURL:    h.cfg.upstreams.npm + "/" + artifactPath,
		accept:       "application/json",
		maxBytes:     h.cfg.maxMetadataBytes,
		mutable:      true,
		skipGate:     true,
		contentType:  "application/json",
	}
	if abbreviated {
		spec.variant = "abbreviated"
		spec.accept = npmAbbreviatedAccept + ", application/json;q=0.8"
		spec.contentType = npmAbbreviatedAccept
	}
	npmBase := h.cfg.upstreams.npm
	spec.afterFetch = func(file string) {
		data, err := readFileLimited(file, h.cfg.maxMetadataBytes)
		if err != nil {
			return
		}
		_, dists, err := rewriteNpmPackument(data, npmBase, "")
		if err != nil {
			return
		}
		for _, d := range dists {
			h.store.putHint("npm:"+d.path, integrityHint{Integrity: d.integrity, Shasum: d.shasum})
		}
	}
	spec.rewrite = func(c *gin.Context, body []byte) ([]byte, string) {
		out, _, err := rewriteNpmPackument(h.filterNpmPackument(c, artifactPath, body), npmBase, h.proxyBase(c))
		if err != nil {
			slog.WarnContext(c.Request.Context(), "npm packument not rewritten", "artifact_path", artifactPath, "error", err)
			return body, ""
		}
		return out, ""
	}
	return spec
}

// nugetMetadataSpec fetches a NuGet document.
func (h *RemoteProxyHandler) nugetMetadataSpec(path, remoteURL string, mutable bool) *proxySpec {
	return &proxySpec{
		artifactType: "nuget", artifactPath: path, remoteURL: remoteURL,
		accept: "application/json", maxBytes: h.cfg.maxMetadataBytes,
		mutable: mutable, skipGate: true, contentType: "application/json",
	}
}

var (
	nugetFlatRe = regexp.MustCompile(`^v3/flatcontainer/([a-z0-9_.-]{1,100})/(?:index\.json|([0-9a-z.-]{1,128})/([a-z0-9_.-]{1,300}))$`)
	nugetRegRe  = regexp.MustCompile(`^v3/registration/([a-z0-9_.-]{1,100})/(?:index\.json|page/[0-9a-z.-]{1,128}/[0-9a-z.-]{1,128}\.json|[0-9a-z.-]{1,128}\.json)$`)
	// nugetSearchParams are the search parameters passed upstream (and part of the cache key).
	nugetSearchParams = []string{"q", "skip", "take", "prerelease", "semVerLevel", "packageType"}
)

// ProxyNuGet handles the nuget.org proxy - GET /api/v1/proxy/nuget/*path. It
// answers the same paths as the native feed (/nuget/<repo>/): v3/index.json,
// v3/flatcontainer/..., v3/registration/... and v3/search, and maps them to
// nuget.org's flat container, SemVer 2.0 registrations and search service.
func (h *RemoteProxyHandler) ProxyNuGet(c *gin.Context) {
	if p := strings.Trim(c.Param("path"), "/"); p == "v3/index.json" || p == "index.json" {
		base := h.proxyBase(c)
		c.JSON(http.StatusOK, gin.H{"version": "3.0.0", "resources": []gin.H{
			{"@id": base + "/v3/flatcontainer/", "@type": "PackageBaseAddress/3.0.0"},
			{"@id": base + "/v3/registration/", "@type": "RegistrationsBaseUrl/3.6.0"},
			{"@id": base + "/v3/registration/", "@type": "RegistrationsBaseUrl"},
			{"@id": base + "/v3/search", "@type": "SearchQueryService/3.5.0"},
			{"@id": base + "/v3/search", "@type": "SearchQueryService"},
		}})
		return
	}
	artifactPath, ok := h.requestPath(c, "nuget")
	if !ok {
		return
	}
	artifactPath = strings.ToLower(artifactPath)
	up := h.cfg.upstreams
	rewrite := func(c *gin.Context, body []byte) ([]byte, string) {
		return rewriteNuGetLinks(body, up.nugetAPI, h.proxyBase(c)), ""
	}
	metadata := h.nugetMetadataSpec

	if artifactPath == "v3/search" {
		q := url.Values{}
		for _, k := range nugetSearchParams {
			if v := strings.TrimSpace(c.Query(k)); v != "" {
				q.Set(k, v)
			}
		}
		query := q.Encode()
		if len(query) > 1024 {
			respondProxyError(c, "nuget", http.StatusBadRequest, "invalid_query", "search query too long")
			return
		}
		spec := metadata(artifactPath, up.nugetSearch+"/query?"+query, true)
		spec.variant, spec.rewrite = query, rewrite
		h.proxyArtifact(c, spec)
		return
	}
	if m := nugetFlatRe.FindStringSubmatch(artifactPath); m != nil {
		id, version, file := m[1], m[2], m[3]
		remoteURL := up.nugetAPI + "/v3-flatcontainer/" + strings.TrimPrefix(artifactPath, "v3/flatcontainer/")
		switch {
		case version == "":
			spec := metadata(artifactPath, remoteURL, true) // version list
			spec.rewrite = func(c *gin.Context, body []byte) ([]byte, string) { return h.filterNuGet(c, id, body), "" }
			h.proxyArtifact(c, spec)
		case file == id+"."+version+".nupkg":
			h.proxyArtifact(c, &proxySpec{
				artifactType: "nuget", artifactPath: artifactPath, remoteURL: remoteURL,
				maxBytes: h.cfg.maxArtifactBytes, contentType: "application/octet-stream",
			})
		case file == id+".nuspec":
			spec := metadata(artifactPath, remoteURL, false)
			spec.accept, spec.contentType = "application/xml", "application/xml"
			h.proxyArtifact(c, spec)
		default:
			respondProxyError(c, "nuget", http.StatusNotFound, "unsupported", "unsupported NuGet path")
		}
		return
	}
	if m := nugetRegRe.FindStringSubmatch(artifactPath); m != nil {
		// The SemVer 2.0 hive lists every version; nuget.org serves it gzip-compressed
		spec := metadata(artifactPath, up.nugetAPI+"/v3/registration5-gz-semver2/"+strings.TrimPrefix(artifactPath, "v3/registration/"), true)
		spec.rewrite = func(c *gin.Context, body []byte) ([]byte, string) { return rewrite(c, h.filterNuGet(c, m[1], body)) }
		h.proxyArtifact(c, spec)
		return
	}
	respondProxyError(c, "nuget", http.StatusNotFound, "unsupported", "unsupported NuGet path")
}

// rewriteNuGetLinks points nuget.org's package and registration links at the proxy.
func rewriteNuGetLinks(body []byte, apiBase, proxyBase string) []byte {
	for _, r := range []struct{ from, to string }{
		{apiBase + "/v3-flatcontainer/", proxyBase + "/v3/flatcontainer/"},
		{apiBase + "/v3/registration5-gz-semver2/", proxyBase + "/v3/registration/"},
		{apiBase + "/v3/registration5-gz-semver1/", proxyBase + "/v3/registration/"},
		{apiBase + "/v3/registration5-semver1/", proxyBase + "/v3/registration/"},
	} {
		body = bytes.ReplaceAll(body, []byte(r.from), []byte(r.to))
	}
	return body
}

// ---------------------------------------------------------------------------
// Core proxy flow

// proxyArtifact serves one proxied request: cache lookup (or a single shared
// upstream download), the calling tenant's download-gate check, then the file.
func (h *RemoteProxyHandler) proxyArtifact(c *gin.Context, spec *proxySpec) {
	startTime := time.Now()
	ctx := c.Request.Context()
	artifactType, artifactPath := spec.artifactType, spec.artifactPath

	if h.store == nil {
		respondProxyError(c, artifactType, http.StatusServiceUnavailable, "cache_unavailable", "proxy cache is not available")
		return
	}

	cacheKey := spec.cacheKey()
	spec.head = c.Request.Method == http.MethodHead
	tenantID := h.resolveTenantID(c)
	spec.ownedBy(ctx)

	// Known malware and versions that are too new are refused before anything is fetched
	if h.respondIfBlocked(c, spec.artifactType, h.screen(ctx, tenantID, spec, cacheKey)) {
		h.recordDownload(ctx, artifactType, artifactPath, false, "blocked", time.Since(startTime))
		return
	}

	// Step 1: on-disk cache (shared by tenants: it holds public upstream content)
	entry, hit := h.store.lookup(cacheKey)
	source := "disk"
	fetched := false
	if hit && time.Now().Before(entry.ExpiresAt) {
		h.store.touch(cacheKey)
	} else {
		// Step 2: one upstream download per key, however many clients ask at once
		fresh, leader, err := h.flights.do(ctx, cacheKey, func() (*proxyCacheEntry, error) {
			return h.fetchAndStore(spec, cacheKey)
		})
		switch {
		case err == nil:
			entry, source = fresh, fresh.origin
			fetched = leader && fresh.origin == "remote"
			if source == "stale" {
				c.Header("Warning", `110 - "Response is Stale"`)
			}
		case hit && spec.mutable && time.Now().Before(entry.ExpiresAt.Add(h.cfg.staleGrace)):
			slog.WarnContext(ctx, "upstream failed, serving stale cache entry", "cache_key", cacheKey, "error", err)
			c.Header("Warning", `110 - "Response is Stale"`)
			source = "stale"
		default:
			slog.ErrorContext(ctx, "proxy upstream fetch failed", "cache_key", cacheKey, "artifact_type", artifactType, "error", err)
			respondFetchError(c, artifactType, err)
			h.recordDownload(ctx, artifactType, artifactPath, false, "remote", time.Since(startTime))
			return
		}
	}

	file, err := os.Open(h.store.objectPath(entry.Object))
	if err != nil {
		h.store.invalidate(cacheKey)
		respondProxyError(c, artifactType, http.StatusServiceUnavailable, "cache_unavailable", "cached artifact disappeared; retry")
		return
	}
	defer file.Close()

	// Step 3: the download gate runs for this tenant on every request, hit or miss
	var check proxyCheck
	var manifest *proxiedManifest
	if spec.dockerManifest {
		manifest = readProxiedManifest(tenantID, spec, entry, file)
		h.recordManifest(tenantID, spec, cacheKey, entry, manifest)
	}
	if h.gateEnabled() && !spec.skipGate {
		if manifest != nil {
			check = h.checkDockerManifest(ctx, tenantID, cacheKey, manifest, spec.head)
		} else {
			check = h.checkProxied(ctx, tenantID, spec, cacheKey, file.Name())
		}
	}

	if check.unavailable != nil {
		slog.ErrorContext(ctx, "proxy could not download an image", "cache_key", cacheKey, "error", check.unavailable)
		respondFetchError(c, artifactType, check.unavailable)
		h.recordDownload(ctx, artifactType, artifactPath, false, "remote", time.Since(startTime))
		return
	}

	// Step 4: per-tenant bookkeeping, background scan, mirroring and replication (async)
	go h.afterServe(tenantID, spec, cacheKey, entry, manifest, check, fetched)

	if h.respondIfBlocked(c, spec.artifactType, check.verdict) {
		h.recordDownload(ctx, artifactType, artifactPath, !fetched, "blocked", time.Since(startTime))
		return
	}

	// Step 5: serve from disk
	h.serveEntry(c, spec, entry, file, source, startTime)
	h.recordDownload(ctx, artifactType, artifactPath, !fetched, source, time.Since(startTime))
}

// fetchAndStore fills the local cache for cacheKey: from the shared tier when
// it holds a fresh copy, otherwise from the upstream (verified, committed and
// published to the shared tier). When the upstream fails for mutable metadata,
// an expired shared copy within the stale grace is used instead.
func (h *RemoteProxyHandler) fetchAndStore(spec *proxySpec, cacheKey string) (*proxyCacheEntry, error) {
	// Detached from the client: a shared download must not die with the first caller.
	ctx, cancel := context.WithTimeout(context.Background(), h.cfg.fetchTimeout)
	defer cancel()

	var staleShared *proxyCacheEntry
	if h.shared != nil && !spec.thisServer {
		if e, stale := h.shared.lookup(ctx, cacheKey); e != nil {
			switch {
			case !stale:
				err := h.shared.pull(ctx, e, spec.maxBytes)
				if err == nil {
					e.origin = "shared"
					slog.Debug("proxy cache filled from shared tier", "cache_key", cacheKey, "size_bytes", e.Size)
					return e, nil
				}
				slog.Warn("proxy shared cache pull failed, fetching upstream", "cache_key", cacheKey, "error", err)
			case spec.mutable:
				staleShared = e
			}
		}
	}

	entry, err := h.fetchUpstream(ctx, spec, cacheKey)
	if err != nil {
		if staleShared != nil && h.shared.pull(ctx, staleShared, spec.maxBytes) == nil {
			slog.Warn("upstream failed, serving stale entry from the shared cache", "cache_key", cacheKey, "error", err)
			staleShared.origin = "stale"
			return staleShared, nil
		}
		return nil, err
	}
	entry.origin = "remote"
	if h.shared != nil && !spec.thisServer {
		h.shared.publish(entry)
	}
	return entry, nil
}

// fetchUpstream downloads spec.remoteURL to disk, verifies it and commits it to the local cache.
func (h *RemoteProxyHandler) fetchUpstream(ctx context.Context, spec *proxySpec, cacheKey string) (*proxyCacheEntry, error) {
	checks := append([]integrityCheck(nil), spec.checks...)
	if spec.hintKey != "" {
		if hint, ok := h.store.getHint(spec.hintKey); ok {
			checks = append(checks, hint.checks()...)
		}
	}

	res, err := h.fetchToFile(ctx, fetchRequest{
		url:                      spec.remoteURL,
		accept:                   spec.accept,
		dockerRepo:               spec.dockerRepo,
		maxBytes:                 spec.maxBytes,
		fileName:                 spec.artifactPath,
		checks:                   checks,
		verifyDockerDigestHeader: spec.verifyDockerDigestHeader,
		checksumHeader:           spec.checksumHeader,
		bodyHeader:               spec.bodyHeader,
	})
	if err != nil {
		return nil, err
	}
	defer res.cleanup()
	if spec.verify != nil {
		if err := spec.verify(ctx, res.file, res.sha256Hex); err != nil {
			return nil, err
		}
	}
	if spec.convert != nil {
		if err := res.convert(spec.convert); err != nil {
			return nil, fmt.Errorf("repackage %s: %w", cacheKey, err)
		}
	}

	if spec.artifactType == "docker" {
		switch {
		case spec.dockerDigest != "":
			res.dockerDigest = spec.dockerDigest
		case res.dockerDigest == "" || !strings.HasPrefix(res.dockerDigest, "sha256:"):
			res.dockerDigest = "sha256:" + res.sha256Hex
		}
	} else {
		res.dockerDigest = ""
	}
	if spec.afterFetch != nil {
		spec.afterFetch(res.file)
	}

	entry, err := h.store.commit(cacheKey, res, spec.remoteURL, spec.ttl(h.cfg))
	if err != nil {
		return nil, fmt.Errorf("store %s: %w", cacheKey, err)
	}
	slog.Info("proxy fetched artifact", "cache_key", cacheKey, "size_bytes", entry.Size, "sha256_prefix", entry.Object[:12], "integrity_checks", len(checks))
	return entry, nil
}

func entryDockerDigest(e *proxyCacheEntry) string {
	if e.DockerDigest != "" {
		return e.DockerDigest
	}
	return "sha256:" + e.Object
}

// serveEntry writes a cached file, honouring Range / conditional requests.
func (h *RemoteProxyHandler) serveEntry(c *gin.Context, spec *proxySpec, entry *proxyCacheEntry, file *os.File, source string, startTime time.Time) {
	contentType := entry.ContentType
	if spec.contentType != "" && !strings.HasPrefix(contentType, strings.SplitN(spec.contentType, ";", 2)[0]) {
		// e.g. PyPI simple pages must stay text/html for pip
		contentType = spec.contentType
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	if h.cfg.cacheStatusHeaders {
		c.Header("X-Cache-Source", source)
		c.Header("X-Cache-Hit", strconv.FormatBool(source != "remote"))
	}
	c.Header("X-Checksum-Sha256", entry.Object)
	c.Header("X-Content-Type-Options", "nosniff")
	if spec.artifactType == "docker" {
		c.Header("Docker-Distribution-API-Version", "registry/2.0")
		c.Header("Docker-Content-Digest", entryDockerDigest(entry))
	}
	c.Header("X-Response-Time", fmt.Sprintf("%dms", time.Since(startTime).Milliseconds()))

	if spec.rewrite != nil {
		body, err := io.ReadAll(io.LimitReader(file, h.cfg.maxMetadataBytes+1))
		if err != nil || int64(len(body)) > h.cfg.maxMetadataBytes {
			respondProxyError(c, spec.artifactType, http.StatusInternalServerError, "cache_read_failed", "failed to read cached metadata")
			return
		}
		out, ct := spec.rewrite(c, body)
		if ct != "" {
			contentType = ct
		}
		c.Header("Cache-Control", "no-cache")
		c.Data(http.StatusOK, contentType, out)
		return
	}

	c.Header("Content-Type", contentType)
	if spec.artifactType == "docker" {
		c.Header("ETag", `"`+entryDockerDigest(entry)+`"`)
	} else if spec.etag != "" {
		c.Header("ETag", `"`+spec.etag+`"`)
	} else {
		c.Header("ETag", `"sha256:`+entry.Object+`"`)
	}
	if spec.moves {
		c.Header("Cache-Control", "no-cache")
	} else if !spec.mutable {
		c.Header("Cache-Control", "public, max-age=31536000, immutable")
	}
	http.ServeContent(c.Writer, c.Request, "", entry.FetchedAt, file)
}

// afterServe persists the tenant's cache record, records or runs the security
// scan, and replicates newly fetched artifacts.
func (h *RemoteProxyHandler) afterServe(tenantID uuid.UUID, spec *proxySpec, cacheKey string, entry *proxyCacheEntry, manifest *proxiedManifest, check proxyCheck, fetched bool) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("recovered from panic in proxy after-serve", "cache_key", cacheKey, "panic", r)
		}
	}()

	// The row must exist before a scan result can be recorded against it.
	if manifest == nil { // recordManifest did it for those
		h.persistCachedArtifact(tenantID, spec, cacheKey, entry)
	}

	if fetched && spec.copied() {
		h.replicate(tenantID, spec, entry)
	}

	if h.gate == nil || spec.skipGate || h.gateRecordScan == nil {
		return
	}
	bg := context.Background()
	applicable := h.proxyScanApplicable(spec)
	scan := func() (proxyScanResult, error) {
		return h.scanInSlot(bg, tenantID, spec, h.store.objectPath(entry.Object))
	}
	if manifest != nil {
		if manifest.image == nil || spec.head {
			return
		}
		cacheKey, applicable = manifest.key, true
		scan = func() (proxyScanResult, error) { return h.scanImage(bg, manifest) }
		defer h.showImageScan(bg, tenantID, manifest)
	}
	if check.scanFailed {
		h.recordScanFailure(bg, tenantID, cacheKey)
		return
	}
	found := check.scanned
	// With the gate enforcing, checkProxied already scanned synchronously when
	// needed. Otherwise scan in the background whenever this tenant has no
	// result yet, not only on a fresh download: another tenant, another
	// replica or the shared tier may have fetched the bytes first, and the
	// tenant's record would then stay pending for good.
	if found == nil && !h.gateEnabled() && applicable && h.scanFile != nil && h.needsScan(bg, tenantID, cacheKey, fetched) {
		guard := tenantID.String() + "|" + cacheKey
		if _, running := h.backgroundScans.LoadOrStore(guard, struct{}{}); running {
			return
		}
		defer h.backgroundScans.Delete(guard)
		res, err := scan()
		if err != nil {
			slog.Warn("download gate background scan failed", "cache_key", cacheKey, "error", err)
			h.recordScanFailure(bg, tenantID, cacheKey)
			return
		}
		found = &res
	}
	if found != nil {
		// Quarantine is for what the scan found. A missing malware scan can be made up for.
		policy := h.gate.Policy()
		policy.RequireMalwareScan = false
		verdict := policy.Evaluate(found.state())
		quarantined, reason := verdict.Blocked, verdict.Reason
		if found.Malware > 0 {
			// Malware quarantines the cached copy whatever the gate's mode, so
			// it stays on record (and is refused once the gate blocks).
			quarantined, reason = true, found.malwareReason()
			slog.Warn("malware detected in proxied artifact", "cache_key", cacheKey, "tenant_id", tenantID,
				"artifact_path", spec.artifactPath, "signature", found.Signature, "detections", found.Malware)
		}
		if err := h.gateRecordScan(bg, tenantID, cacheKey, found.Counts, found.MalwareScanned, quarantined, reason); err != nil {
			slog.Error("download gate failed to record scan", "cache_key", cacheKey, "error", err)
		}
	}
}

// needsScan reports whether the tenant has no scan result for the item yet.
// Without a way to read the state it falls back to scanning fresh downloads.
func (h *RemoteProxyHandler) needsScan(ctx context.Context, tenantID uuid.UUID, cacheKey string, fetched bool) bool {
	if h.gateCachedState == nil {
		return fetched
	}
	state, _, err := h.gateCachedState(ctx, tenantID, cacheKey)
	if err != nil {
		slog.Warn("could not read cached scan state", "cache_key", cacheKey, "error", err)
		return fetched
	}
	return !state.Scanned && !state.Quarantined
}

// recordScanFailure marks the tenant's scan of the item as failed, so it does
// not show as waiting for a scan that is not coming.
func (h *RemoteProxyHandler) recordScanFailure(ctx context.Context, tenantID uuid.UUID, cacheKey string) {
	if h.gateRecordFailure == nil {
		return
	}
	if err := h.gateRecordFailure(ctx, tenantID, cacheKey); err != nil {
		slog.Error("failed to record failed proxy scan", "cache_key", cacheKey, "error", err)
	}
}

// copied reports whether the item goes to the replication nodes. Version lists and other indexes do
// not: they are out of date within minutes, and a list can have the name of the folder that its
// files are in (npm).
func (s *proxySpec) copied() bool { return !s.mutable || !s.skipGate }

func (h *RemoteProxyHandler) replicate(tenantID uuid.UUID, spec *proxySpec, entry *proxyCacheEntry) {
	if h.replicationMixin == nil || !h.replicationMixin.IsEnabled() || tenantID == uuid.Nil {
		return
	}
	if entry.Size > h.cfg.legacyCacheMaxBytes {
		slog.Info("not replicating proxied artifact, size exceeds PROXY_LEGACY_CACHE_MAX_MB",
			"artifact_type", spec.artifactType, "artifact_path", spec.artifactPath, "size_bytes", entry.Size)
		return
	}
	data, err := readFileLimited(h.store.objectPath(entry.Object), h.cfg.legacyCacheMaxBytes)
	if err != nil {
		return
	}
	// Below the repository's folder, so that it goes when the repository does
	bucket := "proxy/" + spec.artifactType
	if spec.repositoryID != uuid.Nil {
		bucket = spec.repositoryID.String() + "/" + bucket
	}
	h.replicationMixin.ReplicateAsync(&replicate.ReplicationRequest{
		TenantID:     tenantID.String(),
		RepositoryID: spec.repositoryID,
		ArtifactID:   fmt.Sprintf("%s-%s", spec.artifactType, spec.artifactPath),
		ArtifactType: spec.artifactType,
		Data:         data,
		Metadata: map[string]string{
			"remote_url":   spec.remoteURL,
			"content_type": entry.ContentType,
			"checksum":     entry.Object,
		},
		BucketName: bucket,
		FileName:   spec.artifactPath,
	})
}

// respondProxyError writes an error in the client's protocol format.
func respondProxyError(c *gin.Context, artifactType string, status int, code, message string) {
	if artifactType == "docker" {
		c.Header("Docker-Distribution-API-Version", "registry/2.0")
		c.JSON(status, gin.H{"errors": []gin.H{{"code": strings.ToUpper(code), "message": message}}})
		return
	}
	switch artifactType {
	case "conan", "go": // show the text to their user
		c.String(status, "%s", message)
		return
	case "terraform":
		c.JSON(status, gin.H{"errors": []string{message}})
		return
	case "cargo":
		c.JSON(status, gin.H{"errors": []gin.H{{"detail": message}}})
		return
	case "model", "dataset":
		registry.HFError(c, status, "", message)
		return
	}
	c.JSON(status, gin.H{"error": message, "code": code})
}

// respondFetchError maps an upstream failure to a client response without leaking internals.
func respondFetchError(c *gin.Context, artifactType string, err error) {
	var se *upstreamStatusError
	switch {
	case errors.Is(err, errProxyTooLarge):
		respondProxyError(c, artifactType, http.StatusBadGateway, "upstream_too_large", "artifact exceeds the proxy size limit (PROXY_MAX_ARTIFACT_MB; PROXY_MAX_MODEL_MB for models and datasets)")
	case errors.Is(err, errProxyIntegrity):
		respondProxyError(c, artifactType, http.StatusBadGateway, "integrity_mismatch", "upstream content failed integrity verification")
	case errors.Is(err, errProxyRefused):
		respondProxyError(c, artifactType, http.StatusBadGateway, "upstream_refused", "upstream request refused by proxy policy")
	case errors.Is(err, errProxyStalled), errors.Is(err, context.DeadlineExceeded):
		respondProxyError(c, artifactType, http.StatusGatewayTimeout, "upstream_timeout", "upstream timed out")
	case errors.As(err, &se):
		switch se.status {
		case http.StatusNotFound, http.StatusGone:
			respondProxyError(c, artifactType, http.StatusNotFound, "not_found", "artifact not found upstream")
		case http.StatusUnauthorized, http.StatusForbidden:
			respondProxyError(c, artifactType, http.StatusNotFound, "not_found", "artifact not found upstream or requires authorization")
		case http.StatusTooManyRequests:
			if se.retryAfter != "" {
				c.Header("Retry-After", se.retryAfter)
			}
			respondProxyError(c, artifactType, http.StatusTooManyRequests, "toomanyrequests", "upstream rate limit reached")
		default:
			respondProxyError(c, artifactType, http.StatusBadGateway, "upstream_error", se.Error())
		}
	default:
		respondProxyError(c, artifactType, http.StatusBadGateway, "upstream_error", "failed to fetch artifact from upstream")
	}
}

// ---------------------------------------------------------------------------
// Upstream download

// integrityCheck is an expected digest of the downloaded bytes.
type integrityCheck struct {
	algo   string // sha256, sha512, sha1, blake2b-256
	want   []byte
	source string
}

func newProxyHasher(algo string) hash.Hash {
	switch algo {
	case "sha256":
		return sha256.New()
	case "sha512":
		return sha512.New()
	case "sha1":
		return sha1.New()
	case "blake2b-256":
		hh, _ := blake2b.New256(nil)
		return hh
	}
	if size, ok := strings.CutPrefix(algo, gitBlob); ok {
		hh := sha1.New()
		fmt.Fprintf(hh, "blob %s\x00", size)
		return hh
	}
	return nil
}

// gitBlob and a size in bytes is the algorithm of the ID that Git gives a file of that size.
const gitBlob = "git-blob-"

// digestCheck parses an OCI digest ("sha256:<hex>"); other algorithms are not checkable.
func digestCheck(digest, source string) (integrityCheck, bool) {
	hexPart, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hexPart) != 64 {
		return integrityCheck{}, false
	}
	want, err := hex.DecodeString(hexPart)
	if err != nil {
		return integrityCheck{}, false
	}
	return integrityCheck{algo: "sha256", want: want, source: source}, true
}

// integrityHint is integrity data published in upstream metadata (npm packument, PyPI index).
type integrityHint struct {
	Integrity string `json:"integrity,omitempty"` // npm dist.integrity (SRI)
	Shasum    string `json:"shasum,omitempty"`    // npm dist.shasum (sha1 hex)
	Sha256    string `json:"sha256,omitempty"`    // PyPI #sha256= fragment
}

func (h integrityHint) checks() []integrityCheck {
	var out []integrityCheck
	if c, ok := parseSRI(h.Integrity); ok {
		out = append(out, c)
	} else if want, err := hex.DecodeString(h.Shasum); err == nil && len(want) == sha1.Size {
		out = append(out, integrityCheck{algo: "sha1", want: want, source: "npm dist.shasum"})
	}
	if want, err := hex.DecodeString(h.Sha256); err == nil && len(want) == sha256.Size {
		out = append(out, integrityCheck{algo: "sha256", want: want, source: "PyPI sha256"})
	}
	return out
}

// parseSRI picks the strongest supported hash from a Subresource Integrity string.
func parseSRI(sri string) (integrityCheck, bool) {
	rank := map[string]int{"sha1": 1, "sha256": 2, "sha512": 3}
	sizes := map[string]int{"sha1": sha1.Size, "sha256": sha256.Size, "sha512": sha512.Size}
	var best integrityCheck
	for _, f := range strings.Fields(sri) {
		algo, b64, ok := strings.Cut(f, "-")
		if !ok || rank[algo] == 0 || rank[algo] <= rank[best.algo] {
			continue
		}
		b64, _, _ = strings.Cut(b64, "?")
		want, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(want) != sizes[algo] {
			continue
		}
		best = integrityCheck{algo: algo, want: want, source: "npm dist.integrity"}
	}
	return best, best.algo != ""
}

type fetchRequest struct {
	method                   string // GET when empty
	url                      string
	accept                   string
	dockerRepo               string
	maxBytes                 int64
	fileName                 string
	checks                   []integrityCheck
	verifyDockerDigestHeader bool
	checksumHeader           string
	bodyHeader               string
}

type fetchResult struct {
	dir, file    string
	size         int64
	sha256Hex    string
	contentType  string
	dockerDigest string
}

func (r *fetchResult) cleanup() { os.RemoveAll(r.dir) }

// convert replaces the file by what fn makes of it.
func (r *fetchResult) convert(fn func(src, dst string) error) error {
	dst := filepath.Join(r.dir, "converted")
	if err := fn(r.file, dst); err != nil {
		return err
	}
	f, err := os.Open(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	sum := sha256.New()
	if r.size, err = io.Copy(sum, f); err != nil {
		return err
	}
	r.sha256Hex = hex.EncodeToString(sum.Sum(nil))
	return os.Rename(dst, r.file)
}

// idleReader cancels the download when the body makes no progress for too long.
type idleReader struct {
	r     io.Reader
	timer *time.Timer
	idle  time.Duration
}

func (p *idleReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.timer.Reset(p.idle)
	}
	return n, err
}

// fetchToFile streams an upstream response to a private temp file, enforcing the
// size cap and computing every digest needed for verification while streaming.
func (h *RemoteProxyHandler) fetchToFile(ctx context.Context, fr fetchRequest) (*fetchResult, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	resp, err := h.doUpstream(ctx, fr)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if v := resp.Header.Get(fr.bodyHeader); fr.bodyHeader != "" && v != "" && resp.StatusCode/100 == 2 {
		resp.StatusCode, resp.ContentLength, resp.Body = http.StatusOK, int64(len(v)), io.NopCloser(strings.NewReader(v))
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, &upstreamStatusError{status: resp.StatusCode, retryAfter: resp.Header.Get("Retry-After")}
	}
	if resp.ContentLength > fr.maxBytes {
		return nil, fmt.Errorf("%w: upstream declares %d bytes, limit is %d", errProxyTooLarge, resp.ContentLength, fr.maxBytes)
	}

	checks := fr.checks
	dockerDigest := strings.TrimSpace(resp.Header.Get("Docker-Content-Digest"))
	if fr.verifyDockerDigestHeader && dockerDigest != "" {
		if c, ok := digestCheck(dockerDigest, "Docker-Content-Digest header"); ok {
			checks = append(checks, c)
		}
	}

	if v := strings.TrimSpace(resp.Header.Get(fr.checksumHeader)); fr.checksumHeader != "" && v != "" {
		c, ok := digestCheck("sha256:"+v, fr.checksumHeader+" header")
		if !ok {
			return nil, fmt.Errorf("%w: unusable %s header", errProxyIntegrity, fr.checksumHeader)
		}
		checks = append(checks, c)
	}

	dir, err := h.store.tempDir()
	if err != nil {
		return nil, err
	}
	res := &fetchResult{dir: dir, file: filepath.Join(dir, safeArtifactFileName(fr.fileName))}
	ok := false
	defer func() {
		if !ok {
			res.cleanup()
		}
	}()

	f, err := os.OpenFile(res.file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	hashers := map[string]hash.Hash{"sha256": sha256.New()}
	writers := []io.Writer{f, hashers["sha256"]}
	for _, c := range checks {
		if _, seen := hashers[c.algo]; !seen {
			hh := newProxyHasher(c.algo)
			if hh == nil {
				f.Close()
				return nil, fmt.Errorf("%w: unsupported digest %s", errProxyIntegrity, c.algo)
			}
			hashers[c.algo] = hh
			writers = append(writers, hh)
		}
	}

	var stalled atomic.Bool
	timer := time.AfterFunc(h.cfg.idleTimeout, func() { stalled.Store(true); cancel() })
	n, copyErr := io.Copy(io.MultiWriter(writers...), io.LimitReader(&idleReader{r: resp.Body, timer: timer, idle: h.cfg.idleTimeout}, fr.maxBytes+1))
	timer.Stop()
	closeErr := f.Close()
	switch {
	case copyErr != nil && stalled.Load():
		return nil, fmt.Errorf("%w: no data for %s", errProxyStalled, h.cfg.idleTimeout)
	case copyErr != nil:
		return nil, fmt.Errorf("download: %w", copyErr)
	case closeErr != nil:
		return nil, closeErr
	case n > fr.maxBytes:
		return nil, fmt.Errorf("%w: more than %d bytes", errProxyTooLarge, fr.maxBytes)
	case resp.ContentLength >= 0 && n != resp.ContentLength:
		return nil, fmt.Errorf("download truncated: got %d of %d bytes", n, resp.ContentLength)
	}

	for _, c := range checks {
		got := hashers[c.algo].Sum(nil)
		if subtle.ConstantTimeCompare(got, c.want) != 1 {
			return nil, fmt.Errorf("%w: %s %s mismatch for %s (expected %x, got %x)",
				errProxyIntegrity, c.source, c.algo, fr.url, c.want, got)
		}
	}

	res.size = n
	res.sha256Hex = hex.EncodeToString(hashers["sha256"].Sum(nil))
	res.contentType = resp.Header.Get("Content-Type")
	res.dockerDigest = dockerDigest
	ok = true
	return res, nil
}

// doUpstream sends the GET, answering a registry Bearer challenge once when dockerRepo is set.
func (h *RemoteProxyHandler) doUpstream(ctx context.Context, fr fetchRequest) (*http.Response, error) {
	u, err := url.Parse(fr.url)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid URL", errProxyRefused)
	}
	if err := h.validateUpstream(u); err != nil {
		slog.WarnContext(ctx, "ssrf protection blocked upstream request", "host", u.Host, "error", err)
		return nil, err
	}

	send := func(token string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, cmp.Or(fr.method, http.MethodGet), fr.url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", proxyUserAgent)
		if fr.accept != "" {
			req.Header.Set("Accept", fr.accept)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := h.client.Do(req)
		return resp, withoutURL(err)
	}

	registry := canonicalHost(u)
	scope := ""
	token := ""
	if fr.dockerRepo != "" {
		scope = "repository:" + fr.dockerRepo + ":pull"
		token = h.tokens.get(registry, scope)
	}
	resp, err := send(token)
	if err != nil || resp.StatusCode != http.StatusUnauthorized || fr.dockerRepo == "" {
		return resp, err
	}

	challenge := resp.Header.Get("WWW-Authenticate")
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	ch, ok := parseBearerChallenge(challenge)
	if !ok {
		return nil, &upstreamStatusError{status: http.StatusUnauthorized}
	}
	if ch.scope == "" {
		ch.scope = scope
	}
	token, ttl, err := h.fetchRegistryToken(ctx, ch)
	if err != nil {
		return nil, err
	}
	h.tokens.put(registry, ch.scope, token, ttl)
	if ch.scope != scope {
		h.tokens.put(registry, scope, token, ttl)
	}
	return send(token)
}

type bearerChallenge struct{ realm, service, scope string }

// parseBearerChallenge parses `Bearer realm="...",service="...",scope="..."`.
func parseBearerChallenge(header string) (bearerChallenge, bool) {
	header = strings.TrimSpace(header)
	if len(header) < 7 || !strings.EqualFold(header[:6], "bearer") || header[6] != ' ' {
		return bearerChallenge{}, false
	}
	params := parseAuthParams(header[7:])
	ch := bearerChallenge{realm: params["realm"], service: params["service"], scope: params["scope"]}
	return ch, ch.realm != ""
}

func parseAuthParams(s string) map[string]string {
	out := map[string]string{}
	for {
		s = strings.TrimLeft(s, " \t,")
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			return out
		}
		key := strings.ToLower(strings.TrimSpace(s[:eq]))
		s = strings.TrimLeft(s[eq+1:], " \t")
		var val string
		if strings.HasPrefix(s, `"`) {
			var b strings.Builder
			i := 1
			for ; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				b.WriteByte(s[i])
			}
			val = b.String()
			if i < len(s) {
				i++
			}
			s = s[i:]
		} else {
			end := strings.IndexByte(s, ',')
			if end < 0 {
				end = len(s)
			}
			val = strings.TrimSpace(s[:end])
			s = s[end:]
		}
		out[key] = val
	}
}

// fetchRegistryToken gets a pull token from the challenge's realm (anonymous,
// or with DOCKERHUB_USERNAME / DOCKERHUB_TOKEN when configured).
func (h *RemoteProxyHandler) fetchRegistryToken(ctx context.Context, ch bearerChallenge) (string, time.Duration, error) {
	realm, err := url.Parse(ch.realm)
	if err != nil {
		return "", 0, fmt.Errorf("%w: invalid token realm", errProxyRefused)
	}
	if err := h.validateUpstream(realm); err != nil {
		return "", 0, err
	}
	q := realm.Query()
	if ch.service != "" {
		q.Set("service", ch.service)
	}
	if ch.scope != "" {
		q.Set("scope", ch.scope)
	}
	realm.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", proxyUserAgent)
	if h.cfg.dockerUsername != "" && h.cfg.dockerToken != "" {
		req.SetBasicAuth(h.cfg.dockerUsername, h.cfg.dockerToken)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, &upstreamStatusError{status: resp.StatusCode, retryAfter: resp.Header.Get("Retry-After")}
	}
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, proxyTokenResponseLimit)).Decode(&body); err != nil {
		return "", 0, fmt.Errorf("token response: %w", err)
	}
	token := body.Token
	if token == "" {
		token = body.AccessToken
	}
	if token == "" {
		return "", 0, errors.New("token response had no token")
	}
	ttl := 60 * time.Second // distribution spec default
	if body.ExpiresIn > 0 {
		ttl = time.Duration(body.ExpiresIn) * time.Second
	}
	return token, ttl, nil
}

// registryTokenCache keeps pull tokens per registry and scope until shortly before expiry.
type registryTokenCache struct {
	mu     sync.Mutex
	tokens map[string]cachedRegistryToken
}

type cachedRegistryToken struct {
	value   string
	expires time.Time
}

func newRegistryTokenCache() *registryTokenCache {
	return &registryTokenCache{tokens: map[string]cachedRegistryToken{}}
}

func (tc *registryTokenCache) get(registry, scope string) string {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	key := registry + "|" + scope
	t, ok := tc.tokens[key]
	if !ok {
		return ""
	}
	if time.Now().After(t.expires) {
		delete(tc.tokens, key)
		return ""
	}
	return t.value
}

func (tc *registryTokenCache) put(registry, scope, token string, ttl time.Duration) {
	ttl -= 10 * time.Second // clock skew / in-flight margin
	if ttl <= 0 {
		return
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	now := time.Now()
	if len(tc.tokens) >= maxCachedRegistryTokens {
		for k, t := range tc.tokens {
			if now.After(t.expires) {
				delete(tc.tokens, k)
			}
		}
		if len(tc.tokens) >= maxCachedRegistryTokens {
			tc.tokens = map[string]cachedRegistryToken{}
		}
	}
	tc.tokens[registry+"|"+scope] = cachedRegistryToken{value: token, expires: now.Add(ttl)}
}

// flightGroup collapses concurrent downloads of the same key into one.
type flightGroup struct {
	mu    sync.Mutex
	calls map[string]*flightCall
}

type flightCall struct {
	done  chan struct{}
	entry *proxyCacheEntry
	err   error
}

// do runs fn once per key at a time; leader reports whether this caller ran it.
func (g *flightGroup) do(ctx context.Context, key string, fn func() (*proxyCacheEntry, error)) (entry *proxyCacheEntry, leader bool, err error) {
	g.mu.Lock()
	if c, ok := g.calls[key]; ok {
		g.mu.Unlock()
		select {
		case <-c.done:
			return c.entry, false, c.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	c := &flightCall{done: make(chan struct{})}
	g.calls[key] = c
	g.mu.Unlock()

	func() {
		defer func() {
			if r := recover(); r != nil {
				c.err = fmt.Errorf("proxy fetch panicked: %v", r)
			}
		}()
		c.entry, c.err = fn()
	}()

	g.mu.Lock()
	delete(g.calls, key)
	g.mu.Unlock()
	close(c.done)
	return c.entry, true, c.err
}

// ---------------------------------------------------------------------------
// Metadata rewriting

type npmDist struct{ path, integrity, shasum string }

// rewriteNpmPackument points every dist.tarball on the npm upstream at proxyBase
// (when proxyBase is non-empty) and returns the tarballs' integrity data.
func rewriteNpmPackument(data []byte, upstreamBase, proxyBase string) ([]byte, []npmDist, error) {
	up, err := url.Parse(upstreamBase)
	if err != nil {
		return nil, nil, err
	}
	upPath := strings.TrimSuffix(up.Path, "/")

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, err
	}
	versions, _ := doc["versions"].(map[string]any)
	var dists []npmDist
	for _, v := range versions {
		vm, _ := v.(map[string]any)
		dist, _ := vm["dist"].(map[string]any)
		tarball, _ := dist["tarball"].(string)
		tu, err := url.Parse(tarball)
		if err != nil || tarball == "" || !strings.EqualFold(tu.Hostname(), up.Hostname()) || tu.Port() != up.Port() {
			continue
		}
		p := strings.TrimPrefix(strings.TrimPrefix(tu.Path, upPath), "/")
		if _, ok := cleanProxyPath(p); !ok {
			continue
		}
		integrity, _ := dist["integrity"].(string)
		shasum, _ := dist["shasum"].(string)
		dists = append(dists, npmDist{path: p, integrity: integrity, shasum: shasum})
		if proxyBase != "" {
			dist["tarball"] = proxyBase + "/" + strings.TrimPrefix(strings.TrimPrefix(tu.EscapedPath(), upPath), "/")
		}
	}
	if proxyBase == "" {
		return data, dists, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), dists, nil
}

// rewritePyPISimple points file links at this proxy so pip downloads go through the gate.
func rewritePyPISimple(html []byte, filesBase, proxyPackagesBase string) []byte {
	return bytes.ReplaceAll(html, []byte(filesBase+"/packages/"), []byte(proxyPackagesBase+"/"))
}

// pypiSimpleHashes extracts "packages/..." -> sha256 from a PEP 503 page.
func pypiSimpleHashes(html []byte, filesBase string) map[string]string {
	re := regexp.MustCompile(`href="` + regexp.QuoteMeta(filesBase) + `/(packages/[^"#?]+)(?:\?[^"#]*)?#sha256=([0-9a-fA-F]{64})"`)
	out := map[string]string{}
	for _, m := range re.FindAllSubmatch(html, -1) {
		p, err := url.PathUnescape(string(m[1]))
		if err != nil {
			continue
		}
		out[p] = strings.ToLower(string(m[2]))
	}
	return out
}

func hasAnySuffix(s string, suffixes []string) bool {
	for _, suf := range suffixes {
		if strings.HasSuffix(s, suf) {
			return true
		}
	}
	return false
}

func readFileLimited(file string, limit int64) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errProxyTooLarge
	}
	return data, nil
}

// ---------------------------------------------------------------------------
// On-disk proxy cache

// proxyStore is a content-addressed disk cache:
//
//	objects/<ab>/<sha256>      file contents, shared by every key with the same bytes
//	refs/<ab>/<sha256(key)>.json  key -> object, content type, digest, expiry
//	hints/<ab>/<sha256(key)>.json integrity published in upstream metadata
//	tmp/                        in-flight downloads
type proxyStore struct {
	dir string
	mu  sync.Mutex // serialises garbage collection with purge

	usageMu sync.Mutex
	usage   ProxyCacheUsage // measured by gc, reset by purge
}

func (s *proxyStore) setUsage(u ProxyCacheUsage) {
	s.usageMu.Lock()
	s.usage = u
	s.usageMu.Unlock()
}

func (s *proxyStore) lastUsage() ProxyCacheUsage {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	return s.usage
}

type proxyCacheEntry struct {
	Key          string    `json:"key"`
	Object       string    `json:"object"` // sha256 hex of the content
	Size         int64     `json:"size"`
	ContentType  string    `json:"content_type"`
	DockerDigest string    `json:"docker_digest,omitempty"`
	UpstreamURL  string    `json:"upstream_url"`
	FetchedAt    time.Time `json:"fetched_at"`
	ExpiresAt    time.Time `json:"expires_at"`

	// origin says where a fetch got the entry: "remote" (upstream), "shared"
	// (the shared object-storage tier) or "stale" (an expired shared entry
	// served because the upstream failed). Not stored.
	origin string
}

var sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func openProxyStore(dir string) (*proxyStore, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	for _, sub := range []string{"objects", "refs", "hints", "tmp"} {
		if err := os.MkdirAll(filepath.Join(abs, sub), 0o700); err != nil {
			return nil, err
		}
	}
	probe, err := os.CreateTemp(filepath.Join(abs, "tmp"), "probe-*")
	if err != nil {
		return nil, err
	}
	probe.Close()
	os.Remove(probe.Name())

	s := &proxyStore{dir: abs}
	s.removeStaleTemp(proxyTempMaxAge)
	return s, nil
}

func proxyHashName(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func (s *proxyStore) shardPath(kind, name, ext string) string {
	return filepath.Join(s.dir, kind, name[:2], name+ext)
}

func (s *proxyStore) objectPath(object string) string { return s.shardPath("objects", object, "") }
func (s *proxyStore) refPath(key string) string {
	return s.shardPath("refs", proxyHashName(key), ".json")
}
func (s *proxyStore) hintPath(key string) string {
	return s.shardPath("hints", proxyHashName(key), ".json")
}

func (s *proxyStore) tempDir() (string, error) {
	return os.MkdirTemp(filepath.Join(s.dir, "tmp"), "dl-*")
}

// lookup returns the entry for key, expired or not; a dangling ref is removed.
func (s *proxyStore) lookup(key string) (*proxyCacheEntry, bool) {
	data, err := os.ReadFile(s.refPath(key))
	if err != nil {
		return nil, false
	}
	var e proxyCacheEntry
	if json.Unmarshal(data, &e) != nil || e.Key != key || !sha256HexRe.MatchString(e.Object) {
		os.Remove(s.refPath(key))
		return nil, false
	}
	if _, err := os.Stat(s.objectPath(e.Object)); err != nil {
		os.Remove(s.refPath(key))
		return nil, false
	}
	return &e, true
}

// commit moves a verified download into objects/ and points key at it.
func (s *proxyStore) commit(key string, res *fetchResult, upstreamURL string, ttl time.Duration) (*proxyCacheEntry, error) {
	obj := s.objectPath(res.sha256Hex)
	if err := os.MkdirAll(filepath.Dir(obj), 0o700); err != nil {
		return nil, err
	}
	now := time.Now()
	if _, err := os.Stat(obj); err == nil {
		_ = os.Chtimes(obj, now, now) // already stored under its digest
	} else if err := os.Rename(res.file, obj); err != nil {
		return nil, err
	}
	contentType := res.contentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	e := &proxyCacheEntry{
		Key: key, Object: res.sha256Hex, Size: res.size, ContentType: contentType,
		DockerDigest: res.dockerDigest, UpstreamURL: upstreamURL, FetchedAt: now, ExpiresAt: now.Add(ttl),
	}
	if err := writeJSONAtomic(s.refPath(key), e); err != nil {
		return nil, err
	}
	return e, nil
}

// adopt points key at an entry whose content is already in objects/ (pulled
// from the shared tier), keeping the entry's fetch time and expiry.
func (s *proxyStore) adopt(e *proxyCacheEntry) error {
	if !sha256HexRe.MatchString(e.Object) {
		return fmt.Errorf("invalid object digest")
	}
	if _, err := os.Stat(s.objectPath(e.Object)); err != nil {
		return err
	}
	stored := *e
	stored.origin = ""
	return writeJSONAtomic(s.refPath(e.Key), &stored)
}

// importObject stores size bytes from r under their SHA-256, which must be
// sha. Content that does not match is discarded.
func (s *proxyStore) importObject(sha string, size int64, r io.Reader) error {
	if !sha256HexRe.MatchString(sha) {
		return fmt.Errorf("invalid object digest")
	}
	tmp, err := os.CreateTemp(filepath.Join(s.dir, "tmp"), "shared-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, size+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("read shared object: %w", err)
	}
	if n != size {
		return fmt.Errorf("shared object is %d bytes, ref says %d", n, size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sha {
		return fmt.Errorf("shared object digest mismatch: got %s, want %s", got, sha)
	}
	obj := s.objectPath(sha)
	if err := os.MkdirAll(filepath.Dir(obj), 0o700); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), obj)
}

func (s *proxyStore) touch(key string) {
	now := time.Now()
	_ = os.Chtimes(s.refPath(key), now, now)
}

func (s *proxyStore) invalidate(key string) {
	os.Remove(s.refPath(key))
}

func (s *proxyStore) purge() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sub := range []string{"refs", "objects", "hints"} {
		if err := os.RemoveAll(filepath.Join(s.dir, sub)); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(s.dir, sub), 0o700); err != nil {
			return err
		}
	}
	s.setUsage(ProxyCacheUsage{MeasuredAt: time.Now()})
	return nil
}

func (s *proxyStore) putHint(key string, hint integrityHint) {
	if s == nil || (hint.Integrity == "" && hint.Shasum == "" && hint.Sha256 == "") {
		return
	}
	if old, ok := s.getHint(key); ok && old == hint {
		return
	}
	if err := writeJSONAtomic(s.hintPath(key), hint); err != nil {
		slog.Warn("failed to record proxy integrity hint", "cache_key", key, "error", err)
	}
}

func (s *proxyStore) getHint(key string) (integrityHint, bool) {
	var hint integrityHint
	data, err := os.ReadFile(s.hintPath(key))
	if err != nil || json.Unmarshal(data, &hint) != nil {
		return integrityHint{}, false
	}
	return hint, true
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

func (s *proxyStore) removeStaleTemp(maxAge time.Duration) {
	entries, _ := os.ReadDir(filepath.Join(s.dir, "tmp"))
	for _, e := range entries {
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > maxAge {
			os.RemoveAll(filepath.Join(s.dir, "tmp", e.Name()))
		}
	}
}

func (s *proxyStore) runJanitor(interval time.Duration, maxBytes int64, staleGrace time.Duration) {
	for {
		s.gc(maxBytes, staleGrace)
		time.Sleep(interval)
	}
}

// gc drops refs past expiry+grace, evicts least recently used refs above maxBytes
// (0: unbounded), then deletes objects no ref points to and old hints.
func (s *proxyStore) gc(maxBytes int64, staleGrace time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			slog.Error("proxy cache janitor recovered from panic", "panic", r)
		}
	}()
	s.removeStaleTemp(proxyTempMaxAge)

	type ref struct {
		path  string
		entry proxyCacheEntry
		used  time.Time
	}
	now := time.Now()
	var refs []ref
	_ = filepath.WalkDir(filepath.Join(s.dir, "refs"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return nil
		}
		data, err := os.ReadFile(p)
		var e proxyCacheEntry
		if err != nil || json.Unmarshal(data, &e) != nil || now.After(e.ExpiresAt.Add(staleGrace)) {
			os.Remove(p)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		refs = append(refs, ref{path: p, entry: e, used: info.ModTime()})
		return nil
	})

	users := map[string]int{}
	sizes := map[string]int64{}
	var total int64
	for _, r := range refs {
		if users[r.entry.Object] == 0 {
			total += r.entry.Size
			sizes[r.entry.Object] = r.entry.Size
		}
		users[r.entry.Object]++
	}
	if maxBytes > 0 && total > maxBytes {
		sort.Slice(refs, func(i, j int) bool { return refs[i].used.Before(refs[j].used) })
		for _, r := range refs {
			if total <= maxBytes {
				break
			}
			os.Remove(r.path)
			if users[r.entry.Object]--; users[r.entry.Object] == 0 {
				total -= sizes[r.entry.Object]
				delete(users, r.entry.Object)
			}
		}
	}

	entries := 0
	for _, n := range users {
		entries += n
	}
	s.setUsage(ProxyCacheUsage{Entries: entries, Objects: len(users), Bytes: total, MeasuredAt: now})

	// Objects nobody references; recent ones may belong to a commit in progress.
	_ = filepath.WalkDir(filepath.Join(s.dir, "objects"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if users[d.Name()] > 0 {
			return nil
		}
		if info, err := d.Info(); err == nil && now.Sub(info.ModTime()) > proxyTempMaxAge {
			os.Remove(p)
		}
		return nil
	})
	_ = filepath.WalkDir(filepath.Join(s.dir, "hints"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil && now.Sub(info.ModTime()) > proxyHintMaxAge {
			os.Remove(p)
		}
		return nil
	})
}

// ---------------------------------------------------------------------------
// Bookkeeping

// resolveTenantID returns the caller's tenant from the auth context, or uuid.Nil.
func (h *RemoteProxyHandler) resolveTenantID(c *gin.Context) uuid.UUID {
	if tenantIDVal, exists := c.Get("tenant_id"); exists {
		if tid, ok := tenantIDVal.(uuid.UUID); ok {
			return tid
		}
		slog.WarnContext(c.Request.Context(), "tenant_id in request context has wrong type", "type", fmt.Sprintf("%T", tenantIDVal))
	}

	if userIDVal, exists := c.Get("user_id"); exists {
		if uid, ok := userIDVal.(uuid.UUID); ok && h.repo != nil {
			tenantID, err := h.repo.TenantIDForUser(c.Request.Context(), uid)
			if err != nil {
				slog.WarnContext(c.Request.Context(), "failed to get tenant_id for user", "user_id", uid, "error", err)
				return uuid.Nil
			}
			return tenantID
		}
	}
	return uuid.Nil
}

// proxyPackageExts end the paths of package files: what users count as
// artifacts, as opposed to indexes, POMs and checksums.
var proxyPackageExts = []string{".jar", ".war", ".ear", ".aar", ".whl", ".tar.gz", ".tgz", ".zip", ".egg",
	".tar.bz2", ".tar.xz", ".gem", ".nupkg", ".crate"}

// proxyContentKind says what a proxied item is: "package" (a package file, or
// a Docker image tag), "metadata" (indexes, packuments, POMs, checksums,
// manifests by digest) or "layer" (Docker blobs). Migration 0021 classifies
// older rows the same way; keep the two in step.
func proxyContentKind(spec *proxySpec) string {
	switch {
	case spec.skipGate:
		return "metadata"
	case spec.artifactType == "docker":
		switch {
		case spec.dockerManifest && spec.dockerDigest == "":
			return "package"
		case !spec.dockerManifest && strings.Contains(spec.artifactPath, "/blobs/"):
			return "layer"
		}
		return "metadata"
	case shouldScan(spec.artifactType, spec.artifactPath):
		return "package"
	}
	return "metadata"
}

// proxyScanApplicable reports whether the proxy scans the item: package files
// the scanners read, and the manifests of images (see scanImage). Layers cannot be
// judged one at a time; indexes and metadata hold no code to scan.
func (h *RemoteProxyHandler) proxyScanApplicable(spec *proxySpec) bool {
	if spec.artifactType == "docker" {
		return spec.scanned
	}
	return !spec.skipGate && shouldScan(spec.artifactType, spec.artifactPath)
}

func shouldScan(artifactType, path string) bool {
	switch artifactType {
	case "conan":
		return conanScanned(path)
	case "model", "dataset":
		return hfScanned(artifactType, path)
	}
	return hasAnySuffix(path, proxyPackageExts)
}

func (h *RemoteProxyHandler) recordDownload(ctx context.Context, repoType, artifactPath string, cacheHit bool, source string, responseTime time.Duration) {
	if h.repo == nil {
		return
	}

	repoID := uuid.NewSHA1(uuid.NameSpaceURL, []byte(repoType+"-proxy"))

	tenantID, err := tenant.GetTenantID(ctx)
	if err != nil {
		slog.WarnContext(ctx, "no tenant context for download tracking", "error", err)
		return
	}

	if err := h.repo.RecordDownload(ctx, repository.RemoteProxyDownload{
		RepositoryID: repoID,
		TenantID:     tenantID,
		ArtifactPath: artifactPath,
		ArtifactType: repoType,
		CacheHit:     cacheHit,
		CacheSource:  source,
		ResponseTime: responseTime,
	}); err != nil {
		slog.ErrorContext(ctx, "failed to record download", "error", err)
	}
}

// persistCachedArtifact upserts the tenant's cached_artifacts row (one per tenant
// and key, so scan and quarantine state stay per tenant) and links it to the
// remote repository requested, if any. A changed checksum (a moved tag, a
// republished packument) resets the scan to pending; items no scanner reads
// are recorded as not applicable instead of pending.
func (h *RemoteProxyHandler) persistCachedArtifact(tenantID uuid.UUID, spec *proxySpec, cacheKey string, entry *proxyCacheEntry) {
	artifactType, artifactPath := spec.artifactType, spec.artifactPath
	if h.repo == nil {
		return
	}
	if tenantID == uuid.Nil {
		slog.Warn("no tenant for cached artifact, not recorded", "cache_key", cacheKey)
		return
	}

	artifactName, artifactVersion := h.parseArtifactInfo(artifactPath, artifactType)

	expiryHours := 720
	if artifactType == "docker" {
		expiryHours = 168
	}
	expiryAt := time.Now().Add(time.Duration(expiryHours) * time.Hour)

	metadata := map[string]interface{}{
		"content_type": entry.ContentType,
		"cached_at":    entry.FetchedAt.Format(time.RFC3339),
		"cache_source": "proxy-disk",
	}
	if entry.DockerDigest != "" {
		metadata["docker_digest"] = entry.DockerDigest
	}
	metadataJSON, _ := json.Marshal(metadata)

	scanStatus := "not_applicable"
	if h.proxyScanApplicable(spec) {
		scanStatus = "pending"
	}
	var repositoryID *uuid.UUID
	if spec.repositoryID != uuid.Nil {
		id := spec.repositoryID
		repositoryID = &id
	}

	ctx := context.Background()
	cachedID, err := h.repo.UpsertCachedArtifact(ctx, repository.RemoteProxyCachedArtifact{
		TenantID:         tenantID,
		ArtifactPath:     artifactPath,
		ArtifactType:     artifactType,
		ArtifactName:     artifactName,
		ArtifactVersion:  artifactVersion,
		CacheKey:         cacheKey,
		SizeBytes:        entry.Size,
		Checksum:         entry.Object,
		OriginURL:        entry.UpstreamURL,
		OriginRepository: fmt.Sprintf("%s-proxy", artifactType),
		ExpiryAt:         expiryAt,
		MetadataJSON:     string(metadataJSON),
		ScanStatus:       scanStatus,
		ContentKind:      proxyContentKind(spec),
		RepositoryID:     repositoryID,
	})
	if err != nil {
		slog.Error("failed to persist cached artifact", "tenant_id", tenantID, "artifact_path", artifactPath, "error", err)
		return
	}

	if logErr := h.repo.LogCacheWrite(ctx, tenantID, cachedID); logErr != nil {
		slog.Warn("failed to create cache access log", "tenant_id", tenantID, "cached_artifact_id", cachedID, "error", logErr)
	}
}

func (h *RemoteProxyHandler) parseArtifactInfo(artifactPath, artifactType string) (name, version string) {
	parts := strings.Split(artifactPath, "/")

	switch artifactType {
	case "npm":
		if len(parts) > 0 {
			if strings.HasPrefix(parts[0], "@") && len(parts) > 1 {
				name = parts[0] + "/" + parts[1]
			} else {
				name = parts[0]
			}
		}
	case "maven":
		if len(parts) >= 3 {
			name = strings.Join(parts[0:len(parts)-1], "/")
			version = parts[len(parts)-1]
		}
	case "pypi":
		if strings.HasPrefix(artifactPath, "simple/") && len(parts) > 1 {
			name = parts[1]
		}
	case "nuget":
		// v3/flatcontainer/<id>/<version>/<file>, v3/registration/<id>/...
		if len(parts) >= 3 && parts[0] == "v3" {
			name = parts[2]
			if parts[1] == "flatcontainer" && len(parts) >= 5 {
				version = parts[3]
			}
		}
	case "conan": // <name>/<version>/<user>/<channel>/...
		if len(parts) >= 4 {
			name, version = parts[0], parts[1]
		}
	case "terraform":
		// <registry>/modules/<namespace>/<name>/<system>/<version>/..., <registry>/providers/<namespace>/<type>/<version>/...
		if n := map[bool]int{true: 5, false: 4}[len(parts) > 1 && parts[1] == "modules"]; len(parts) > n {
			name = strings.Join(parts[2:n], "/")
			if parts[n] != "versions" {
				version = parts[n]
			}
		}
	case "go":
		if f, ok := parseGoFile(artifactPath); ok {
			name, version = f.path, f.version
		} else {
			name, _, _ = strings.Cut(artifactPath, "/@")
		}
	case "cargo":
		var ok bool
		if name, version, ok = cargoCrate(artifactPath); !ok {
			name = parts[len(parts)-1]
		}
	case "model", "dataset": // <name>/resolve/<commit>/<file>
		if id, rest, ok := strings.Cut(artifactPath, "/resolve/"); ok {
			name = id
			version, _, _ = strings.Cut(rest, "/")
		}
	case "docker":
		if len(parts) >= 2 {
			name = parts[len(parts)-2]
			if len(parts) >= 4 {
				version = parts[len(parts)-1]
			}
		}
	default:
		if len(parts) > 0 {
			name = parts[len(parts)-1]
		}
	}

	if name == "" {
		name = artifactPath
	}

	return name, version
}

// GetRepositories returns configured remote repositories - GET /api/v1/proxy/repositories
func (h *RemoteProxyHandler) GetRepositories(c *gin.Context) {
	tenantID, err := tenant.GetTenantID(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	if h.repo == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Database unavailable"})
		return
	}

	list, err := h.repo.ListActiveRepositories(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "Database error")
		return
	}

	repos := make([]map[string]interface{}, 0, len(list))
	for _, r := range list {
		var lastHealthCheck interface{}
		if r.LastHealthCheck != nil {
			lastHealthCheck = *r.LastHealthCheck
		}
		repos = append(repos, map[string]interface{}{
			"id":                r.ID,
			"name":              r.Name,
			"type":              r.Type,
			"remote_url":        r.RemoteURL,
			"cache_enabled":     r.CacheEnabled,
			"health_status":     r.HealthStatus,
			"last_health_check": lastHealthCheck,
			"created_at":        r.CreatedAt,
		})
	}

	c.JSON(http.StatusOK, repos)
}

// RegisterRoutes registers all remote proxy routes
// proxyMountContextKey holds the URL prefix that rewritten links (PyPI file
// links, npm tarballs) point back to when a repository endpoint, rather than
// /api/v1/proxy/<format>, serves the request.
const proxyMountContextKey = "proxy.mount"

// ServeRemote answers a read on a remote repository's own endpoint (for
// example /pypi/<repo>/simple/requests/) from the proxy. format is the
// repository's type; path is the path the proxy route for that format takes
// (simple/<project>/, packages/..., <npm package>, v2/<image>/manifests/<ref>,
// a Maven path); mount is the repository's URL prefix, so links in indexes
// lead back to it; tenantID is the caller's tenant, for the download gate;
// repositoryID is the remote repository, linked to every item it caches.
func (h *RemoteProxyHandler) ServeRemote(c *gin.Context, format, path, mount string, tenantID, repositoryID uuid.UUID) {
	c.Set("tenant_id", tenantID)
	c.Set(proxyMountContextKey, mount)
	if repositoryID != uuid.Nil {
		ctx := c.Request.Context()
		c.Request = c.Request.WithContext(withProxyOwner(ctx, proxyOwner{repositoryID, h.shared != nil && h.zones.confined(ctx, tenantID, repositoryID)}))
	}
	replaced := false
	for i := range c.Params {
		if c.Params[i].Key == "path" {
			c.Params[i].Value = "/" + strings.TrimPrefix(path, "/")
			replaced = true
		}
	}
	if !replaced {
		c.Params = append(c.Params, gin.Param{Key: "path", Value: "/" + strings.TrimPrefix(path, "/")})
	}
	switch strings.ToLower(format) {
	case "pypi":
		h.ProxyPyPI(c)
	case "npm":
		h.ProxyNpm(c)
	case "maven":
		h.ProxyMaven(c)
	case "docker":
		h.ProxyDocker(c)
	case "nuget":
		h.ProxyNuGet(c)
	case "conan":
		h.ProxyConan(c)
	case "terraform":
		h.ProxyTerraform(c)
	case "go":
		h.ProxyGo(c)
	case "cargo":
		h.ProxyCargo(c)
	case "model", "dataset":
		h.ProxyHuggingFace(c, strings.ToLower(format))
	default:
		respondProxyError(c, format, http.StatusNotFound, "unsupported", "remote "+format+" repositories are not proxied")
	}
}

func (h *RemoteProxyHandler) RegisterRoutes(router *gin.RouterGroup) {
	slog.Debug("registering remote proxy routes")

	// Repository management
	router.GET("/repositories", h.GetRepositories)

	// Artifact proxy routes (wildcard routes). HEAD is used by Docker and Maven clients.
	for _, r := range []struct {
		path    string
		handler gin.HandlerFunc
	}{
		{"/maven/*path", h.ProxyMaven},
		{"/pypi/*path", h.ProxyPyPI},
		{"/helm/*path", h.ProxyHelm},
		{"/docker/*path", h.ProxyDocker},
		{"/npm/*path", h.ProxyNpm},
		{"/nuget/*path", h.ProxyNuGet},
	} {
		router.GET(r.path, r.handler)
		router.HEAD(r.path, r.handler)
	}

	slog.Info("remote proxy routes registered")
}
