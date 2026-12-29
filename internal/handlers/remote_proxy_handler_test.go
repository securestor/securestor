package handlers

import (
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/downloadgate"
	"golang.org/x/crypto/blake2b"
)

const unusedUpstream = "http://127.0.0.1:1"

// newTestProxy builds a handler whose upstreams are httptest servers.
func newTestProxy(t *testing.T, mutate func(*proxyConfig)) (*RemoteProxyHandler, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	cfg := proxyConfig{
		maxArtifactBytes: 1 << 20,
		maxMetadataBytes: 1 << 20,
		cacheDir:         t.TempDir(),
		artifactTTL:      time.Hour,
		metadataTTL:      time.Minute,
		staleGrace:       time.Hour,
		fetchTimeout:     10 * time.Second,
		idleTimeout:      5 * time.Second,
		upstreams: proxyUpstreams{
			maven: unusedUpstream, pypiIndex: unusedUpstream, pypiFiles: unusedUpstream,
			helm: unusedUpstream, docker: unusedUpstream, npm: unusedUpstream,
			nugetAPI: unusedUpstream, nugetSearch: unusedUpstream,
		},
		allowInsecureUpstreams: true,
		cacheStatusHeaders:     true, // tests read where the bytes came from
	}
	if mutate != nil {
		mutate(&cfg)
	}
	h := newRemoteProxyHandler(nil, nil, cfg)
	if h.store == nil {
		t.Fatal("proxy store not initialised")
	}
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if v := c.GetHeader("X-Test-Tenant"); v != "" {
			c.Set("tenant_id", uuid.MustParse(v))
		}
	})
	h.RegisterRoutes(r.Group("/api/v1/proxy"))
	return h, r
}

func proxyGet(r http.Handler, path string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range headers {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func sha256Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestProxyDockerTokenFlow(t *testing.T) {
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`)
	blob := []byte("layer bytes")
	var tokenCalls, unauthorized atomic.Int32
	var gotAccept atomic.Value

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			tokenCalls.Add(1)
			q := r.URL.Query()
			if q.Get("service") != "registry.test" || q.Get("scope") != "repository:library/alpine:pull" {
				http.Error(w, "bad scope", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok-1", "expires_in": 300})
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			unauthorized.Add(1)
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="registry.test",scope="repository:library/alpine:pull"`, srv.URL))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/library/alpine/manifests/latest":
			gotAccept.Store(r.Header.Get("Accept"))
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			w.Header().Set("Docker-Content-Digest", sha256Digest(manifest))
			_, _ = w.Write(manifest)
		case "/v2/library/alpine/blobs/" + sha256Digest(blob):
			_, _ = w.Write(blob)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	_, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.docker = srv.URL })

	w := proxyGet(r, "/api/v1/proxy/docker/v2/alpine/manifests/latest", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("manifest status = %d, body %s", w.Code, w.Body.String())
	}
	if w.Body.String() != string(manifest) {
		t.Fatalf("manifest body = %q", w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/vnd.oci.image.index.v1+json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if d := w.Header().Get("Docker-Content-Digest"); d != sha256Digest(manifest) {
		t.Fatalf("Docker-Content-Digest = %q", d)
	}
	accept, _ := gotAccept.Load().(string)
	for _, mt := range []string{
		"application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json", "application/vnd.docker.distribution.manifest.v2+json",
	} {
		if !strings.Contains(accept, mt) {
			t.Errorf("Accept %q lacks %s", accept, mt)
		}
	}

	w = proxyGet(r, "/api/v1/proxy/docker/v2/library/alpine/blobs/"+sha256Digest(blob), nil)
	if w.Code != http.StatusOK || w.Body.String() != string(blob) {
		t.Fatalf("blob status = %d body %q", w.Code, w.Body.String())
	}
	if got := tokenCalls.Load(); got != 1 {
		t.Fatalf("token requests = %d, want 1 (token must be cached per scope)", got)
	}
	if got := unauthorized.Load(); got != 1 {
		t.Fatalf("unauthorized upstream requests = %d, want 1", got)
	}

	w = proxyGet(r, "/api/v1/proxy/docker/v2/alpine/manifests/latest", nil)
	if w.Header().Get("X-Cache-Hit") != "true" || w.Header().Get("Content-Type") != "application/vnd.oci.image.index.v1+json" {
		t.Fatalf("cache hit headers = %v", w.Header())
	}

	if w := proxyGet(r, "/api/v1/proxy/docker/v2/", nil); w.Code != http.StatusOK || w.Header().Get("Docker-Distribution-API-Version") == "" {
		t.Fatalf("ping status = %d", w.Code)
	}
}

func TestProxyDockerBlobDigestMismatchRejected(t *testing.T) {
	expected := []byte("the real layer")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("tampered layer"))
	}))
	defer srv.Close()

	h, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.docker = srv.URL })
	path := "/api/v1/proxy/docker/v2/library/alpine/blobs/" + sha256Digest(expected)
	for i := 0; i < 2; i++ {
		w := proxyGet(r, path, nil)
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "INTEGRITY_MISMATCH") {
			t.Fatalf("attempt %d: status = %d body %s", i, w.Code, w.Body.String())
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("upstream hits = %d; mismatched content must not be cached", hits.Load())
	}
	if _, ok := h.store.lookup("docker:v2/library/alpine/blobs/" + sha256Digest(expected)); ok {
		t.Fatal("mismatched blob was cached")
	}
}

func TestProxyNpmTarballRewriteAndIntegrity(t *testing.T) {
	good := []byte("good tarball")
	sum512 := sha512.Sum512(good)
	sum1 := sha1.Sum(good)
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(sum512[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		packument := func(name string) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": name,
				"versions": map[string]any{"1.0.0": map[string]any{
					"name": name, "version": "1.0.0",
					"dist": map[string]any{
						"tarball":   srv.URL + "/" + name + "/-/" + name + "-1.0.0.tgz",
						"integrity": integrity,
						"shasum":    hex.EncodeToString(sum1[:]),
					},
				}},
			})
		}
		switch r.URL.Path {
		case "/lodash", "/evil":
			packument(strings.TrimPrefix(r.URL.Path, "/"))
		case "/lodash/-/lodash-1.0.0.tgz":
			_, _ = w.Write(good)
		case "/evil/-/evil-1.0.0.tgz":
			_, _ = w.Write([]byte("malicious tarball"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	_, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.npm = srv.URL })
	hdr := map[string]string{"Host": "registry.example.test", "X-Forwarded-Proto": "https"}

	w := proxyGet(r, "/api/v1/proxy/npm/lodash", hdr)
	if w.Code != http.StatusOK {
		t.Fatalf("packument status = %d body %s", w.Code, w.Body.String())
	}
	var doc struct {
		Versions map[string]struct {
			Dist struct{ Tarball, Integrity string } `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatalf("packument is not JSON: %v", err)
	}
	want := "https://registry.example.test/api/v1/proxy/npm/lodash/-/lodash-1.0.0.tgz"
	if got := doc.Versions["1.0.0"].Dist.Tarball; got != want {
		t.Fatalf("tarball = %q, want %q", got, want)
	}
	if doc.Versions["1.0.0"].Dist.Integrity != integrity {
		t.Fatal("integrity must be preserved")
	}

	w = proxyGet(r, "/api/v1/proxy/npm/lodash/-/lodash-1.0.0.tgz", hdr)
	if w.Code != http.StatusOK || w.Body.String() != string(good) {
		t.Fatalf("tarball status = %d body %q", w.Code, w.Body.String())
	}

	// Packument published integrity; the tarball does not match it.
	if w := proxyGet(r, "/api/v1/proxy/npm/evil", hdr); w.Code != http.StatusOK {
		t.Fatalf("evil packument status = %d", w.Code)
	}
	w = proxyGet(r, "/api/v1/proxy/npm/evil/-/evil-1.0.0.tgz", hdr)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "integrity_mismatch") {
		t.Fatalf("tampered tarball status = %d body %s", w.Code, w.Body.String())
	}
}

func TestProxySizeCap(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/big.jar":
			_, _ = w.Write(make([]byte, 4096)) // Content-Length declared
		case "/chunked.jar":
			for i := 0; i < 8; i++ { // no Content-Length: must be cut off while streaming
				_, _ = w.Write(make([]byte, 512))
				w.(http.Flusher).Flush()
			}
		case "/small.jar":
			_, _ = w.Write(make([]byte, 100))
		}
	}))
	defer srv.Close()

	h, r := newTestProxy(t, func(c *proxyConfig) {
		c.upstreams.maven = srv.URL
		c.maxArtifactBytes = 1024
	})
	for _, p := range []string{"big.jar", "chunked.jar"} {
		w := proxyGet(r, "/api/v1/proxy/maven/"+p, nil)
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "upstream_too_large") {
			t.Fatalf("%s: status = %d body %s", p, w.Code, w.Body.String())
		}
	}
	if left, _ := os.ReadDir(filepath.Join(h.store.dir, "tmp")); len(left) != 0 {
		t.Fatalf("partial downloads left behind: %d", len(left))
	}

	hits.Store(0)
	for i := 0; i < 2; i++ {
		if w := proxyGet(r, "/api/v1/proxy/maven/small.jar", nil); w.Code != http.StatusOK || w.Body.Len() != 100 {
			t.Fatalf("small.jar status = %d len %d", w.Code, w.Body.Len())
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1 (second request is a cache hit)", hits.Load())
	}
}

func TestProxyRedirectToDisallowedHostRefused(t *testing.T) {
	var otherHits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		_, _ = w.Write([]byte("from elsewhere"))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away.jar":
			http.Redirect(w, r, other.URL+"/x.jar", http.StatusFound)
		case "/moved.jar":
			http.Redirect(w, r, "/real.jar", http.StatusMovedPermanently)
		case "/real.jar":
			_, _ = w.Write([]byte("real"))
		}
	}))
	defer srv.Close()

	_, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.maven = srv.URL })
	w := proxyGet(r, "/api/v1/proxy/maven/away.jar", nil)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "upstream_refused") {
		t.Fatalf("status = %d body %s", w.Code, w.Body.String())
	}
	if otherHits.Load() != 0 {
		t.Fatal("redirect to a non-allowlisted host was followed")
	}
	if w := proxyGet(r, "/api/v1/proxy/maven/moved.jar", nil); w.Code != http.StatusOK || w.Body.String() != "real" {
		t.Fatalf("same-host redirect: status = %d body %q", w.Code, w.Body.String())
	}
}

func TestProxyPyPISimpleRewriteAndFileIntegrity(t *testing.T) {
	file := []byte("sdist contents")
	blake := blake2b.Sum256(file)
	bh := hex.EncodeToString(blake[:])
	filePath := "packages/" + bh[:2] + "/" + bh[2:4] + "/" + bh[4:] + "/demo-1.0.tar.gz"
	sum := sha256.Sum256(file)

	other := blake2b.Sum256([]byte("something else"))
	oh := hex.EncodeToString(other[:])
	badPath := "packages/" + oh[:2] + "/" + oh[2:4] + "/" + oh[4:] + "/demo-0.9.tar.gz"

	var indexHits atomic.Int32
	files := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(file) // every path serves the same bytes
	}))
	defer files.Close()
	index := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		indexHits.Add(1)
		if r.URL.Path != "/simple/demo/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body><a href="%s/%s#sha256=%x">demo-1.0.tar.gz</a></body></html>`, files.URL, filePath, sum)
	}))
	defer index.Close()

	_, r := newTestProxy(t, func(c *proxyConfig) {
		c.upstreams.pypiIndex = index.URL
		c.upstreams.pypiFiles = files.URL
	})
	for i := 0; i < 2; i++ {
		w := proxyGet(r, "/api/v1/proxy/pypi/simple/demo/", map[string]string{"Host": "proxy.test"})
		if w.Code != http.StatusOK {
			t.Fatalf("index status = %d", w.Code)
		}
		if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("attempt %d: Content-Type = %q, pip needs text/html", i, ct)
		}
		if !strings.Contains(w.Body.String(), `href="http://proxy.test/api/v1/proxy/pypi/`+filePath+`#sha256=`) {
			t.Fatalf("links not rewritten: %s", w.Body.String())
		}
		if strings.Contains(w.Body.String(), files.URL) {
			t.Fatal("upstream file host still linked")
		}
	}
	if indexHits.Load() != 1 {
		t.Fatalf("index fetched %d times, want 1", indexHits.Load())
	}

	if w := proxyGet(r, "/api/v1/proxy/pypi/"+filePath, nil); w.Code != http.StatusOK || w.Body.String() != string(file) {
		t.Fatalf("file status = %d", w.Code)
	}
	if w := proxyGet(r, "/api/v1/proxy/pypi/"+badPath, nil); w.Code != http.StatusBadGateway {
		t.Fatalf("file whose BLAKE2b path does not match: status = %d", w.Code)
	}
}

func TestProxyGateRunsPerTenantOnCacheHit(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("jar bytes"))
	}))
	defer srv.Close()

	tenantA, tenantB := uuid.New(), uuid.New()
	h, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.maven = srv.URL })
	h.SetDownloadGate(downloadgate.New(nil, downloadgate.Policy{
		Mode: downloadgate.ModeBlock, MaxCritical: 0, MaxHigh: -1, BlockFailed: true, ScanTimeout: time.Second,
	}))
	var mu sync.Mutex
	asked := map[uuid.UUID]int{}
	h.gateCachedState = func(_ context.Context, tid uuid.UUID, key string) (downloadgate.ScanState, bool, error) {
		mu.Lock()
		asked[tid]++
		mu.Unlock()
		if tid == tenantB {
			return downloadgate.ScanState{Scanned: true, Counts: downloadgate.Counts{Critical: 3}}, true, nil
		}
		return downloadgate.ScanState{Scanned: true}, true, nil
	}
	h.gateRecordScan = func(context.Context, uuid.UUID, string, downloadgate.Counts, bool, bool, string) error { return nil }
	h.scanFile = func(context.Context, string, string, string) (proxyScanResult, error) {
		t.Error("tenants with stored results must not be rescanned")
		return proxyScanResult{}, nil
	}

	if w := proxyGet(r, "/api/v1/proxy/maven/lib.jar", map[string]string{"X-Test-Tenant": tenantA.String()}); w.Code != http.StatusOK {
		t.Fatalf("tenant A status = %d", w.Code)
	}
	w := proxyGet(r, "/api/v1/proxy/maven/lib.jar", map[string]string{"X-Test-Tenant": tenantB.String()})
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "policy_violation") {
		t.Fatalf("tenant B on a cache hit: status = %d body %s", w.Code, w.Body.String())
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", hits.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if asked[tenantA] != 1 || asked[tenantB] != 1 {
		t.Fatalf("gate lookups per tenant = %v", asked)
	}
}

// TestProxyHidesCacheStatusFromTenants checks that, by default, a tenant
// cannot tell from the response whether another tenant already pulled an
// artifact into the shared cache (R13).
func TestProxyHidesCacheStatusFromTenants(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("jar bytes"))
	}))
	defer srv.Close()

	_, r := newTestProxy(t, func(c *proxyConfig) {
		c.upstreams.maven = srv.URL
		c.cacheStatusHeaders = false
	})
	for i, tenant := range []uuid.UUID{uuid.New(), uuid.New()} { // miss, then hit
		w := proxyGet(r, "/api/v1/proxy/maven/lib.jar", map[string]string{"X-Test-Tenant": tenant.String()})
		if w.Code != http.StatusOK || w.Body.String() != "jar bytes" {
			t.Fatalf("request %d: status = %d body %q", i, w.Code, w.Body.String())
		}
		for _, h := range []string{"X-Cache-Hit", "X-Cache-Source"} {
			if v := w.Header().Get(h); v != "" {
				t.Errorf("request %d: %s = %q, want no header", i, h, v)
			}
		}
	}
}

func TestProxyConcurrentMissesShareOneDownload(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(100 * time.Millisecond)
		_, _ = w.Write([]byte("shared"))
	}))
	defer srv.Close()
	_, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.maven = srv.URL })

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w := proxyGet(r, "/api/v1/proxy/maven/a/b/c.jar", nil); w.Code != http.StatusOK || w.Body.String() != "shared" {
				t.Errorf("status = %d body %q", w.Code, w.Body.String())
			}
		}()
	}
	wg.Wait()
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", hits.Load())
	}
}

func TestProxyRejectsTraversalPaths(t *testing.T) {
	_, r := newTestProxy(t, nil)
	for _, p := range []string{
		"/api/v1/proxy/maven/a/../../etc/passwd",
		"/api/v1/proxy/npm/./x",
		"/api/v1/proxy/helm/a//b",
		"/api/v1/proxy/pypi/simple/..%2f..%2fx/",
	} {
		if w := proxyGet(r, p, nil); w.Code != http.StatusBadRequest && w.Code != http.StatusNotFound {
			t.Errorf("%s: status = %d", p, w.Code)
		}
	}
}

func TestProxyUpstreamPolicy(t *testing.T) {
	cfg := proxyConfig{cacheDir: t.TempDir(), upstreams: defaultProxyUpstreams()}
	h := newRemoteProxyHandler(nil, nil, cfg)

	for host, want := range map[string]bool{
		"registry-1.docker.io":                                 true,
		"auth.docker.io":                                       true,
		"production.cloudflare.docker.com":                     true,
		"docker-images-prod.6aa30f8b.r2.cloudflarestorage.com": true,
		"files.pythonhosted.org":                               true,
		"evil.r2.cloudflarestorage.com":                        false,
		"cloudflare.docker.com.evil.example":                   false,
		"registry.npmjs.org.evil.example":                      false,
		"169.254.169.254":                                      false,
	} {
		if got := h.hostAllowed(host); got != want {
			t.Errorf("hostAllowed(%q) = %v, want %v", host, got, want)
		}
	}
	for _, raw := range []string{
		"http://registry.npmjs.org/lodash", // plain http
		"https://evil.example/x",           // not allowlisted
		"https://127.0.0.1/x",              // private
		"https://user:pw@registry.npmjs.org/x",
		"file:///etc/passwd",
	} {
		u, _ := url.Parse(raw)
		if err := h.validateUpstream(u); err == nil {
			t.Errorf("validateUpstream(%q) allowed", raw)
		}
	}

	for ip, want := range map[string]bool{
		"8.8.8.8": true, "127.0.0.1": false, "10.1.2.3": false, "169.254.169.254": false,
		"100.64.0.1": false, "::1": false, "fd00::1": false, "2606:4700::1111": true,
	} {
		if got := isPublicIP(net.ParseIP(ip)); got != want {
			t.Errorf("isPublicIP(%s) = %v, want %v", ip, got, want)
		}
	}
	if err := denyNonPublicDial("tcp", "127.0.0.1:443", nil); err == nil {
		t.Error("dial to loopback allowed")
	}
}

func TestProxyParsers(t *testing.T) {
	ch, ok := parseBearerChallenge(`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/a:pull,push"`)
	if !ok || ch.realm != "https://auth.docker.io/token" || ch.service != "registry.docker.io" || ch.scope != "repository:library/a:pull,push" {
		t.Fatalf("challenge = %+v ok=%v", ch, ok)
	}
	if _, ok := parseBearerChallenge(`Basic realm="x"`); ok {
		t.Fatal("Basic challenge accepted as Bearer")
	}

	data := []byte("x")
	s512 := sha512.Sum512(data)
	s1 := sha1.Sum(data)
	c, ok := parseSRI("sha1-" + base64.StdEncoding.EncodeToString(s1[:]) + " sha512-" + base64.StdEncoding.EncodeToString(s512[:]))
	if !ok || c.algo != "sha512" {
		t.Fatalf("parseSRI picked %+v", c)
	}

	if s := mergeScanStates(downloadgate.ScanState{Scanned: true, Counts: downloadgate.Counts{High: 2}},
		downloadgate.ScanState{Scanned: true, Counts: downloadgate.Counts{Critical: 1}}); s.Counts.Critical != 1 || s.Counts.High != 2 {
		t.Fatalf("merge lost counts: %+v", s)
	}
	if s := mergeScanStates(downloadgate.ScanState{Scanned: true}, downloadgate.ScanState{ScanFailed: true}); !s.ScanFailed || s.Scanned {
		t.Fatalf("a failed lookup must fail closed: %+v", s)
	}
	if s := mergeScanStates(downloadgate.ScanState{}, downloadgate.ScanState{Quarantined: true}); !s.Quarantined {
		t.Fatal("quarantine lost")
	}
}

func TestProxyQuarantinesMalware(t *testing.T) {
	for _, mode := range []downloadgate.Mode{downloadgate.ModeBlock, downloadgate.ModeWarn} {
		t.Run(string(mode), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("jar bytes"))
			}))
			defer srv.Close()

			h, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.maven = srv.URL })
			h.SetDownloadGate(downloadgate.New(nil, downloadgate.Policy{
				Mode: mode, MaxCritical: -1, MaxHigh: -1, ScanTimeout: time.Second,
			}))
			h.gateCachedState = func(context.Context, uuid.UUID, string) (downloadgate.ScanState, bool, error) {
				return downloadgate.ScanState{}, false, nil
			}
			h.scanFile = func(context.Context, string, string, string) (proxyScanResult, error) {
				return proxyScanResult{Malware: 1, Signature: "Eicar-Test-Signature"}, nil
			}
			type record struct {
				quarantined bool
				reason      string
			}
			recorded := make(chan record, 1)
			h.gateRecordScan = func(_ context.Context, _ uuid.UUID, _ string, _ downloadgate.Counts, _, q bool, reason string) error {
				recorded <- record{q, reason}
				return nil
			}

			w := proxyGet(r, "/api/v1/proxy/maven/evil/1.0/evil-1.0.jar", nil)
			if mode == downloadgate.ModeBlock && w.Code != http.StatusForbidden {
				t.Fatalf("block mode: status = %d body %s", w.Code, w.Body.String())
			}
			if mode == downloadgate.ModeWarn && (w.Code != http.StatusOK || !strings.Contains(w.Header().Get("X-SecureStor-Policy-Warning"), "malware")) {
				t.Fatalf("warn mode: status = %d warning %q", w.Code, w.Header().Get("X-SecureStor-Policy-Warning"))
			}
			select {
			case got := <-recorded:
				if !got.quarantined || !strings.Contains(got.reason, "Eicar-Test-Signature") {
					t.Fatalf("recorded %+v, want a quarantine naming the signature", got)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("scan result was not recorded")
			}
		})
	}
}

func TestProxyNuGet(t *testing.T) {
	nupkg := []byte("PK nupkg bytes")
	var searchQuery atomic.Value
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3-flatcontainer/newtonsoft.json/index.json":
			_, _ = w.Write([]byte(`{"versions":["13.0.1","13.0.3"]}`))
		case "/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg":
			_, _ = w.Write(nupkg)
		case "/v3/registration5-gz-semver2/newtonsoft.json/index.json":
			// nuget.org serves registrations gzip-compressed
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/json")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte(`{"items":[{"items":[{"packageContent":"` + srv.URL + `/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg","registration":"` + srv.URL + `/v3/registration5-gz-semver2/newtonsoft.json/index.json"}]}]}`))
			_ = gz.Close()
		case "/query":
			searchQuery.Store(r.URL.RawQuery)
			_, _ = w.Write([]byte(`{"totalHits":1,"data":[{"id":"Newtonsoft.Json","registration":"` + srv.URL + `/v3/registration5-semver1/newtonsoft.json/index.json"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	_, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.nugetAPI, c.upstreams.nugetSearch = srv.URL, srv.URL })
	hdr := map[string]string{"Host": "registry.example.test", "X-Forwarded-Proto": "https"}
	base := "https://registry.example.test/api/v1/proxy/nuget"

	w := proxyGet(r, "/api/v1/proxy/nuget/v3/index.json", hdr)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), base+"/v3/flatcontainer/") {
		t.Fatalf("service index: %d %s", w.Code, w.Body.String())
	}
	w = proxyGet(r, "/api/v1/proxy/nuget/v3/flatcontainer/Newtonsoft.Json/index.json", hdr)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "13.0.3") {
		t.Fatalf("versions: %d %s", w.Code, w.Body.String())
	}
	w = proxyGet(r, "/api/v1/proxy/nuget/v3/flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg", hdr)
	if w.Code != http.StatusOK || w.Body.String() != string(nupkg) {
		t.Fatalf("nupkg: %d %q", w.Code, w.Body.String())
	}
	w = proxyGet(r, "/api/v1/proxy/nuget/v3/registration/newtonsoft.json/index.json", hdr)
	if w.Code != http.StatusOK {
		t.Fatalf("registration: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, base+"/v3/flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg") ||
		!strings.Contains(body, base+"/v3/registration/newtonsoft.json/index.json") || strings.Contains(body, srv.URL) {
		t.Fatalf("registration links not rewritten: %s", body)
	}
	w = proxyGet(r, "/api/v1/proxy/nuget/v3/search?q=json&take=5&prerelease=true&semVerLevel=2.0.0&evil=1", hdr)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), base+"/v3/registration/newtonsoft.json/index.json") {
		t.Fatalf("search: %d %s", w.Code, w.Body.String())
	}
	if q, _ := searchQuery.Load().(string); q != "prerelease=true&q=json&semVerLevel=2.0.0&take=5" {
		t.Fatalf("search query passed upstream = %q", q)
	}
	for _, bad := range []string{
		"/api/v1/proxy/nuget/v3/flatcontainer/newtonsoft.json/13.0.3/other.13.0.3.nupkg",
		"/api/v1/proxy/nuget/v3/flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.exe",
		"/api/v1/proxy/nuget/v3-flatcontainer/newtonsoft.json/index.json",
		"/api/v1/proxy/nuget/v3/catalog0/index.json",
	} {
		if w := proxyGet(r, bad, hdr); w.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", bad, w.Code)
		}
	}
}
