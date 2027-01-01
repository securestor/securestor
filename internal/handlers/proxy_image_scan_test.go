package handlers

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/storage"
)

const (
	mtTestImage  = "application/vnd.oci.image.manifest.v1+json"
	mtTestIndex  = "application/vnd.oci.image.index.v1+json"
	mtTestConfig = "application/vnd.oci.image.config.v1+json"
	mtTestLayer  = "application/vnd.oci.image.layer.v1.tar+gzip"
)

// testHub is a registry with the image library/app.
type testHub struct {
	mu        sync.Mutex
	manifests map[string][]byte // by tag and digest
	types     map[string]string
	blobs     map[string][]byte
	pulls     map[string]int // blob downloads
}

func newTestHub(t *testing.T) (*testHub, string) {
	hub := &testHub{manifests: map[string][]byte{}, types: map[string]string{}, blobs: map[string][]byte{}, pulls: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.mu.Lock()
		defer hub.mu.Unlock()
		ref := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
		if strings.Contains(r.URL.Path, "/blobs/") {
			hub.pulls[ref]++
			if b, ok := hub.blobs[ref]; ok {
				_, _ = w.Write(b)
				return
			}
		} else if b, ok := hub.manifests[ref]; ok {
			w.Header().Set("Content-Type", hub.types[ref])
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return hub, srv.URL
}

// pulled counts the downloads of a blob, or of all when digest is empty.
func (hub *testHub) pulled(digest string) int {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	if digest != "" {
		return hub.pulls[digest]
	}
	n := 0
	for _, c := range hub.pulls {
		n += c
	}
	return n
}

func (hub *testHub) blob(mediaType, data string) map[string]any {
	d := sha256Digest([]byte(data))
	hub.mu.Lock()
	defer hub.mu.Unlock()
	hub.blobs[d] = []byte(data)
	return map[string]any{"mediaType": mediaType, "digest": d, "size": len(data)}
}

// put stores a manifest under its digest and the tags.
func (hub *testHub) put(mediaType string, doc map[string]any, tags ...string) string {
	doc["schemaVersion"], doc["mediaType"] = 2, mediaType
	b, _ := json.Marshal(doc)
	d := sha256Digest(b)
	hub.mu.Lock()
	defer hub.mu.Unlock()
	for _, ref := range append(tags, d) {
		hub.manifests[ref], hub.types[ref] = b, mediaType
	}
	return d
}

func (hub *testHub) image(content string, tags ...string) string {
	return hub.put(mtTestImage, map[string]any{"config": hub.blob(mtTestConfig, `{"os":"`+content+`"}`), "layers": []any{hub.blob(mtTestLayer, content)}}, tags...)
}

func (hub *testHub) index(tag string, images ...string) string {
	var list []any
	for _, d := range images {
		list = append(list, map[string]any{"mediaType": mtTestImage, "digest": d, "size": 1})
	}
	return hub.put(mtTestIndex, map[string]any{"manifests": list}, tag)
}

// imageProxy is a proxy for hub that remembers scan results like the database does.
type imageProxy struct {
	*RemoteProxyHandler
	t       *testing.T
	routes  http.Handler
	mu      sync.Mutex
	states  map[string]downloadgate.ScanState
	scans   []string            // "<type> <name>"
	entries []map[string]string // the files of each scanned tar
	found   proxyScanResult
	err     error
}

func newImageProxy(t *testing.T, url string, policy downloadgate.Policy) *imageProxy {
	h, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.docker = url })
	p := &imageProxy{RemoteProxyHandler: h, t: t, routes: r, states: map[string]downloadgate.ScanState{}}
	h.SetDownloadGate(downloadgate.New(nil, policy))
	key := func(tenant uuid.UUID, k string) string { return tenant.String() + k }
	h.gateCachedState = func(_ context.Context, tenant uuid.UUID, k string) (downloadgate.ScanState, bool, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		s, ok := p.states[key(tenant, k)]
		return s, ok, nil
	}
	h.gateRecordScan = func(_ context.Context, tenant uuid.UUID, k string, c downloadgate.Counts, malware, quarantined bool, _ string) error {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.states[key(tenant, k)] = downloadgate.ScanState{Scanned: true, Counts: c, MalwareScanned: malware, Quarantined: quarantined}
		return nil
	}
	h.gateRecordFailure = func(_ context.Context, tenant uuid.UUID, k string) error {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.states[key(tenant, k)] = downloadgate.ScanState{ScanFailed: true}
		return nil
	}
	h.scanFile = func(_ context.Context, typ, name, file string) (proxyScanResult, error) {
		files := map[string]string{}
		if f, err := os.Open(file); err == nil {
			defer f.Close()
			for tr := tar.NewReader(f); ; {
				e, err := tr.Next()
				if err != nil {
					break
				}
				b, _ := io.ReadAll(tr)
				files[e.Name] = string(b)
			}
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		p.scans, p.entries = append(p.scans, typ+" "+name), append(p.entries, files)
		return p.found, p.err
	}
	return p
}

func (p *imageProxy) request(method, path string, tenant uuid.UUID) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/v1/proxy/docker/v2/app/"+path, nil)
	req.Header.Set("X-Test-Tenant", tenant.String())
	w := httptest.NewRecorder()
	p.routes.ServeHTTP(w, req)
	return w
}

func (p *imageProxy) want(status int, path string, tenant uuid.UUID) {
	p.t.Helper()
	if w := p.request("GET", path, tenant); w.Code != status {
		p.t.Fatalf("%s: %d %s, want %d", path, w.Code, w.Body, status)
	}
}

func (p *imageProxy) scanCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.scans)
}

// recorded waits for the result of an image, which is stored after the answer.
func (p *imageProxy) recorded(tenant uuid.UUID, digest string) downloadgate.ScanState {
	p.t.Helper()
	k := tenant.String() + "docker:v2/library/app/manifests/" + digest
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		p.mu.Lock()
		s, ok := p.states[k]
		p.mu.Unlock()
		if ok {
			return s
		}
	}
	p.t.Fatalf("no result for %s", digest)
	return downloadgate.ScanState{}
}

var strictPolicy = downloadgate.Policy{Mode: downloadgate.ModeBlock, MaxHigh: -1, BlockFailed: true, BlockUnscanned: true, ScanTimeout: time.Second}

func TestProxiedImageIsScannedBeforeItIsServed(t *testing.T) {
	hub, url := newTestHub(t)
	amd, arm := hub.image("amd64"), hub.image("arm64")
	hub.index("1", amd, arm)
	p := newImageProxy(t, url, strictPolicy)
	a, b := uuid.New(), uuid.New()

	p.want(200, "manifests/1", a) // which platform is wanted is not known yet
	if w := p.request("HEAD", "manifests/"+amd, a); w.Code != 200 {
		t.Fatalf("HEAD: %d", w.Code)
	}
	if n := p.scanCount(); n != 0 || hub.pulled("") != 0 {
		t.Fatalf("%d scans and %d layer downloads before the image was asked for", n, hub.pulled(""))
	}

	p.want(200, "manifests/"+amd, a)
	layer := sha256Digest([]byte("amd64"))
	files := p.entries[0]
	if p.scans[0] != "docker image.tar" || files["blobs/sha256/"+strings.TrimPrefix(layer, "sha256:")] != "amd64" || !strings.Contains(files["manifest.json"], strings.TrimPrefix(layer, "sha256:")) {
		t.Fatalf("scanned %s: %v", p.scans[0], files)
	}
	p.recorded(a, amd)
	p.want(200, "blobs/"+layer, a)
	p.want(200, "manifests/"+amd, a)
	if hub.pulled(layer) != 1 || p.scanCount() != 1 {
		t.Errorf("layer downloaded %d times, %d scans", hub.pulled(layer), p.scanCount())
	}

	// Another tenant has a result of its own, and another platform as well
	p.want(200, "manifests/"+amd, b)
	p.recorded(b, amd)
	p.want(200, "manifests/"+arm, a)
	if p.scanCount() != 3 || hub.pulled(layer) != 1 {
		t.Errorf("%d scans, layer downloaded %d times", p.scanCount(), hub.pulled(layer))
	}
}

func TestProxiedImageIsBlocked(t *testing.T) {
	hub, url := newTestHub(t)
	bad := hub.image("bad", "1")
	hub.index("many", bad, hub.image("good"))
	p := newImageProxy(t, url, strictPolicy)
	p.found.Counts.Critical = 2
	tenant := uuid.New()
	w := p.request("GET", "manifests/1", tenant)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "2 critical") || !strings.Contains(w.Body.String(), `"errors":[{"code":"DENIED"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if s := p.recorded(tenant, bad); !s.Quarantined || s.Counts.Critical != 2 {
		t.Errorf("recorded %+v", s)
	}
	if w := p.request("HEAD", "manifests/1", tenant); w.Code != 403 {
		t.Errorf("HEAD of a blocked image: %d", w.Code)
	}
	p.want(200, "manifests/many", tenant) // for its other images

	// The tag moves to a fixed image: the old result is not its result
	good := hub.image("fixed", "1")
	p.found = proxyScanResult{}
	p.InvalidateCacheKey("docker:v2/library/app/manifests/1")
	p.want(200, "manifests/1", tenant)
	p.recorded(tenant, good)
}

func TestProxiedImageScanFailure(t *testing.T) {
	hub, url := newTestHub(t)
	d := hub.image("x", "1")
	p := newImageProxy(t, url, strictPolicy)
	tenant := uuid.New()
	p.err = errors.New("no scanner")
	p.want(403, "manifests/1", tenant)
	if s := p.recorded(tenant, d); !s.ScanFailed {
		t.Fatalf("recorded %+v", s)
	}
	p.mu.Lock()
	p.err = nil
	p.mu.Unlock()
	p.want(200, "manifests/1", tenant) // tried again

	// A layer that cannot be downloaded: the image cannot be judged
	gone := hub.image("gone", "2")
	hub.mu.Lock()
	delete(hub.blobs, sha256Digest([]byte("gone")))
	hub.mu.Unlock()
	n := p.scanCount()
	p.want(404, "manifests/2", tenant) // what the registry said, not "the scan failed"
	p.mu.Lock()
	_, ok := p.states[tenant.String()+"docker:v2/library/app/manifests/"+gone]
	p.mu.Unlock()
	if ok || p.scanCount() != n {
		t.Errorf("%d scans, recorded: %v", p.scanCount()-n, ok)
	}
}

// A layer the registry need not have is scanned if it has it.
func TestForeignLayers(t *testing.T) {
	hub, url := newTestHub(t)
	layer := func(data string) map[string]any {
		l := hub.blob("application/vnd.docker.image.rootfs.foreign.diff.tar.gzip", data)
		l["urls"] = []string{"https://example.com/layer"}
		return l
	}
	hidden, absent := layer("hidden"), layer("absent")
	delete(hub.blobs, sha256Digest([]byte("absent")))
	hub.put(mtTestImage, map[string]any{"config": hub.blob(mtTestConfig, "{}"), "layers": []any{hidden, absent}}, "1")
	p := newImageProxy(t, url, strictPolicy)
	p.want(200, "manifests/1", uuid.New())
	name := func(data string) string {
		return "blobs/sha256/" + strings.TrimPrefix(sha256Digest([]byte(data)), "sha256:")
	}
	if files := p.entries[0]; files[name("hidden")] != "hidden" || files[name("absent")] != "" {
		t.Errorf("scanned %v", files)
	}
}

func TestDownloadErrorsHaveNoAddress(t *testing.T) {
	err := withoutURL(&neturl.Error{Op: "Get", URL: "https://cdn.example/x?Signature=secret", Err: errProxyRefused})
	if !errors.Is(err, errProxyRefused) || strings.Contains(err.Error(), "secret") {
		t.Error(err)
	}
}

// Without the gate the image is served at once and scanned in the background.
func TestProxiedImageBackgroundScan(t *testing.T) {
	hub, url := newTestHub(t)
	d := hub.image("x", "1")
	p := newImageProxy(t, url, downloadgate.Policy{Mode: downloadgate.ModeOff, ScanTimeout: time.Second})
	tenant := uuid.New()
	p.want(200, "manifests/1", tenant)
	if s := p.recorded(tenant, d); !s.Scanned {
		t.Errorf("recorded %+v", s)
	}
}

func TestHostedImageDecidesForTheProxiedOne(t *testing.T) {
	hub, url := newTestHub(t)
	hub.image("x", "1")
	p := newImageProxy(t, url, strictPolicy)
	p.lookupHostedImage = func(context.Context, uuid.UUID, string) (*models.Artifact, error) {
		return nil, errors.New("database is down")
	}
	p.want(403, "manifests/1", uuid.New())
	if p.scanCount() != 0 {
		t.Error("scanned although the lookup failed")
	}
}

func TestWhatAProxiedManifestIsScannedAs(t *testing.T) {
	const statement = `{"_type":"https://in-toto.io/Statement/v0.1"}`
	hub, url := newTestHub(t)
	put := func(tag, config string, layers ...any) {
		hub.put(mtTestImage, map[string]any{"config": hub.blob(config, "{}"), "layers": layers}, tag)
	}
	put("model", "application/vnd.docker.ai.model.config.v0.1+json", hub.blob("application/vnd.docker.ai.gguf.v3", "GGUF"))
	put("chart", "application/vnd.cncf.helm.config.v1+json", hub.blob("application/vnd.cncf.helm.chart.content.v1.tar+gzip", "chart"))
	put("attestation", mtTestConfig, hub.blob("application/vnd.in-toto+json", statement))
	put("disguised", mtTestConfig, hub.blob("application/vnd.in-toto+json", "\x1f\x8b really a layer"))
	put("other", "application/vnd.example.config", hub.blob("application/vnd.example", "x"))
	p := newImageProxy(t, url, strictPolicy)
	tenant := uuid.New()
	for i, c := range [][2]string{
		{"model", "model model.tar"}, {"chart", "helm chart.tgz"}, {"attestation", "generic artifact.tar"},
		{"disguised", "docker image.tar"}, {"other", "generic artifact.tar"},
	} {
		p.want(200, "manifests/"+c[0], tenant)
		if p.scans[i] != c[1] {
			t.Errorf("%s scanned as %q, want %q", c[0], p.scans[i], c[1])
		}
	}

	// What cannot be judged is refused
	put("mixed", mtTestConfig, hub.blob(mtTestLayer, "x"), hub.blob("application/vnd.ollama.image.model", "y"))
	hub.put(mtTestImage, map[string]any{"config": hub.blob(mtTestConfig, "{}"), "layers": []any{}, "manifests": []any{map[string]any{"digest": sha256Digest(nil)}}}, "both")
	hub.put(mtTestImage, map[string]any{"config": map[string]any{"digest": "sha256:../../etc/passwd"}, "layers": []any{}}, "path")
	hub.put(mtTestImage, map[string]any{}, "empty")
	n := p.scanCount()
	for _, tag := range []string{"mixed", "both", "path", "empty"} {
		p.want(403, "manifests/"+tag, tenant)
	}
	if p.scanCount() != n {
		t.Error("scanned a manifest that cannot be judged")
	}
}

func TestProxiedImageManyClients(t *testing.T) {
	hub, url := newTestHub(t)
	hub.image("x", "1")
	p := newImageProxy(t, url, strictPolicy)
	tenant := uuid.New()
	scan := p.scanFile
	p.scanFile = func(ctx context.Context, typ, name, file string) (proxyScanResult, error) {
		time.Sleep(100 * time.Millisecond)
		return scan(ctx, typ, name, file)
	}
	var wg sync.WaitGroup
	codes := make([]string, 8)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = fmt.Sprint(p.request("GET", "manifests/1", tenant).Code)
		}()
	}
	wg.Wait()
	if got := strings.Join(codes, " "); got != strings.TrimSpace(strings.Repeat("200 ", 8)) || p.scanCount() != 1 {
		t.Errorf("%s with %d scans", got, p.scanCount())
	}
}

// "Scan now" on the cache page must read the image, not its manifest, in which nothing is found.
func TestCachedImageForAManualScan(t *testing.T) {
	hub, url := newTestHub(t)
	d := hub.image("content", "1")
	many := hub.index("many", d)
	p := newImageProxy(t, url, strictPolicy)
	tenant := uuid.New()
	p.want(200, "manifests/1", tenant)
	p.want(200, "manifests/"+many, tenant)

	layer := sha256Digest([]byte("content"))
	p.InvalidateCacheKey("docker:v2/library/app/blobs/" + layer) // evicted since
	typ, file, cleanup, err := p.CachedImage(context.Background(), tenant, "v2/library/app/manifests/"+d)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := p.scanFile(context.Background(), typ, "manual", file); err != nil {
		t.Fatal(err)
	}
	if got := p.entries[len(p.entries)-1]["blobs/sha256/"+strings.TrimPrefix(layer, "sha256:")]; typ != "docker" || got != "content" {
		t.Errorf("scan as %s of %q", typ, got)
	}
	for _, ref := range []string{many, sha256Digest(nil)} {
		if _, _, _, err := p.CachedImage(context.Background(), tenant, "v2/library/app/manifests/"+ref); err == nil {
			t.Errorf("%s was read as an image", ref)
		}
	}

	r := &CacheHandler{proxy: p.RemoteProxyHandler}
	file, typ, clean, err := r.scanInput(context.Background(), repository.CacheScanTarget{TenantID: tenant, ArtifactType: "docker", ArtifactPath: "v2/library/app/manifests/" + d})
	if err != nil || typ != "docker" || !strings.HasSuffix(file, "image.tar") {
		t.Fatalf("scan input %s %s: %v", file, typ, err)
	}
	clean()
	if _, err := os.Stat(file); err == nil {
		t.Error("the temporary file is still there")
	}
}

// The layers that a scan downloads follow the rule of the repository, like the
// ones a client asks for: none of a confined one go to the shared tier.
func TestImageScanKeepsConfinedLayersOnThisServer(t *testing.T) {
	for _, confined := range []bool{false, true} {
		hub, url := newTestHub(t)
		image := hub.image("content")
		p := newImageProxy(t, url, strictPolicy)
		store := storage.NewMemoryStore()
		if err := p.EnableSharedCache(context.Background(), store, sharedTestConfig()); err != nil {
			t.Fatal(err)
		}
		repo := uuid.New()
		p.SetZones(func(_ context.Context, _, id uuid.UUID) (scanner.Limits, error) {
			return scanner.Limits{Confined: confined && id == repo}, nil
		})
		r := gin.New()
		r.GET("/*path", func(c *gin.Context) {
			p.ServeRemote(c, "docker", c.Param("path"), "/v2/hub", uuid.New(), repo)
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "/v2/app/manifests/"+image, nil))
		if w.Code != 200 || p.scanCount() != 1 {
			t.Fatalf("confined=%v: %d %s, %d scans", confined, w.Code, w.Body, p.scanCount())
		}
		if !confined {
			waitPublished(t, p.RemoteProxyHandler, p.dockerBlobSpec("library/app", sha256Digest([]byte("content"))).cacheKey())
			continue
		}
		time.Sleep(300 * time.Millisecond) // publishing happens after the answer
		if err := store.List(context.Background(), "", func(key string, size int64) error {
			if size > 0 {
				b, err := store.Get(context.Background(), key, 0, size)
				if err != nil {
					return err
				}
				defer b.Close()
				if data, _ := io.ReadAll(b); strings.Contains(string(data), "content") || strings.Contains(string(data), "sha256") {
					t.Errorf("%s is in the shared tier: %.80q", key, data)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// Scans of what a remote repository fetches obey the zone of that repository,
// and do not run if the zone cannot be looked up.
func TestProxyScansObeyTheZone(t *testing.T) {
	hub, url := newTestHub(t)
	image := hub.image("content")
	repo := uuid.New()
	want := scanner.Limits{Confined: true, Offline: true}
	for _, fail := range []bool{false, true} {
		p := newImageProxy(t, url, strictPolicy)
		var got []scanner.Limits
		scan := p.scanFile
		p.scanFile = func(ctx context.Context, typ, name, file string) (proxyScanResult, error) {
			got = append(got, scanner.LimitsOf(ctx))
			return scan(ctx, typ, name, file)
		}
		p.SetZones(func(_ context.Context, _, id uuid.UUID) (scanner.Limits, error) {
			if fail {
				return scanner.Limits{}, errors.New("no database")
			}
			if id != repo {
				t.Errorf("asked about %s", id)
			}
			return want, nil
		})
		r := gin.New()
		r.GET("/*path", func(c *gin.Context) { p.ServeRemote(c, "docker", c.Param("path"), "/v2/hub", uuid.New(), repo) })
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "/v2/app/manifests/"+image, nil))
		if fail && (w.Code == 200 || len(got) != 0) {
			t.Errorf("zone unknown: %d with %d scans", w.Code, len(got))
		}
		if !fail && (w.Code != 200 || len(got) != 1 || got[0] != want) {
			t.Errorf("%d, scans with %+v", w.Code, got)
		}
	}
	// "Scan now" on the cache page: the strictest of the repositories it was fetched for
	z := ZoneLimits(func(_ context.Context, _, id uuid.UUID) (scanner.Limits, error) {
		return scanner.Limits{Confined: id == repo}, nil
	})
	ctx, err := z.withLimits(context.Background(), uuid.New(), uuid.New(), repo)
	if err != nil || !scanner.LimitsOf(ctx).Confined {
		t.Errorf("%+v, %v", scanner.LimitsOf(ctx), err)
	}
}
