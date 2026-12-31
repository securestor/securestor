package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/storage"
)

// sharedUpstream serves /lib.jar, /other.jar and the npm /-/ping endpoint,
// counting requests; fail makes every request a 502.
type sharedUpstream struct {
	srv  *httptest.Server
	hits atomic.Int32
	fail atomic.Bool
}

func newSharedUpstream(t *testing.T) *sharedUpstream {
	u := &sharedUpstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		if u.fail.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/lib.jar":
			_, _ = w.Write([]byte("jar-content-lib"))
		case "/other.jar":
			_, _ = w.Write([]byte("jar-content-other-and-longer"))
		case "/-/ping":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func sharedTestConfig() ProxySharedCacheConfig {
	return ProxySharedCacheConfig{Mode: "on", Prefix: "proxy-cache", SyncInterval: time.Hour, GCInterval: time.Hour, UploadWorkers: 1}
}

// newSharedReplica is one API replica: its own local disk, the shared store.
func newSharedReplica(t *testing.T, store storage.ObjectStore, up *sharedUpstream, cfg ProxySharedCacheConfig) (*RemoteProxyHandler, *gin.Engine) {
	t.Helper()
	h, r := newTestProxy(t, func(c *proxyConfig) {
		c.upstreams.maven = up.srv.URL
		c.upstreams.npm = up.srv.URL
	})
	if err := h.EnableSharedCache(context.Background(), store, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.shared.stop)
	return h, r
}

// waitPublished waits until the replica's upload of cacheKey reached the store.
func waitPublished(t *testing.T, h *RemoteProxyHandler, cacheKey string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := h.shared.store.Size(context.Background(), h.shared.refKey(h.shared.generation(), cacheKey)); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s was not published to the shared cache", cacheKey)
}

func fetchVia(t *testing.T, r http.Handler, path string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	w := proxyGet(r, path, headers)
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, w.Code, w.Body.String())
	}
	return w
}

func TestSharedCacheServesOtherReplicas(t *testing.T) {
	store, up := storage.NewMemoryStore(), newSharedUpstream(t)
	a, ra := newSharedReplica(t, store, up, sharedTestConfig())
	_, rb := newSharedReplica(t, store, up, sharedTestConfig())

	if w := fetchVia(t, ra, "/api/v1/proxy/maven/lib.jar", nil); w.Header().Get("X-Cache-Source") != "remote" {
		t.Fatalf("first fetch source = %q", w.Header().Get("X-Cache-Source"))
	}
	waitPublished(t, a, "maven:lib.jar")

	w := fetchVia(t, rb, "/api/v1/proxy/maven/lib.jar", nil)
	if w.Header().Get("X-Cache-Source") != "shared" || w.Body.String() != "jar-content-lib" {
		t.Fatalf("replica B: source %q body %q", w.Header().Get("X-Cache-Source"), w.Body.String())
	}
	if w := fetchVia(t, rb, "/api/v1/proxy/maven/lib.jar", nil); w.Header().Get("X-Cache-Source") != "disk" {
		t.Fatalf("replica B second request source = %q, want disk", w.Header().Get("X-Cache-Source"))
	}
	if n := up.hits.Load(); n != 1 {
		t.Fatalf("upstream hits = %d, want 1 for the whole cluster", n)
	}
}

func TestSharedCacheRejectsTamperedContent(t *testing.T) {
	store, up := storage.NewMemoryStore(), newSharedUpstream(t)
	a, ra := newSharedReplica(t, store, up, sharedTestConfig())
	fetchVia(t, ra, "/api/v1/proxy/maven/lib.jar", nil)
	waitPublished(t, a, "maven:lib.jar")

	// Same length, different bytes: only the digest check can catch it.
	obj, _ := a.CachedObject("maven:lib.jar")
	if err := store.Put(context.Background(), a.shared.objectKey(obj.SHA256), strings.NewReader("jar-content-LIB")); err != nil {
		t.Fatal(err)
	}

	_, rb := newSharedReplica(t, store, up, sharedTestConfig())
	w := fetchVia(t, rb, "/api/v1/proxy/maven/lib.jar", nil)
	if w.Header().Get("X-Cache-Source") != "remote" || w.Body.String() != "jar-content-lib" {
		t.Fatalf("tampered shared content was used: source %q body %q", w.Header().Get("X-Cache-Source"), w.Body.String())
	}
	if n := up.hits.Load(); n != 2 {
		t.Fatalf("upstream hits = %d, want 2 (B refetched)", n)
	}
}

func TestSharedCacheSignedRefs(t *testing.T) {
	store, up := storage.NewMemoryStore(), newSharedUpstream(t)
	signed := sharedTestConfig()
	signed.HMACKey = []byte("cluster-secret")
	a, ra := newSharedReplica(t, store, up, signed)
	fetchVia(t, ra, "/api/v1/proxy/maven/lib.jar", nil)
	waitPublished(t, a, "maven:lib.jar")

	_, rb := newSharedReplica(t, store, up, signed)
	if w := fetchVia(t, rb, "/api/v1/proxy/maven/lib.jar", nil); w.Header().Get("X-Cache-Source") != "shared" {
		t.Fatalf("same key: source = %q, want shared", w.Header().Get("X-Cache-Source"))
	}

	other := sharedTestConfig()
	other.HMACKey = []byte("another-secret")
	_, rc := newSharedReplica(t, store, up, other)
	if w := fetchVia(t, rc, "/api/v1/proxy/maven/lib.jar", nil); w.Header().Get("X-Cache-Source") != "remote" {
		t.Fatalf("wrong key: source = %q, want remote (ref rejected)", w.Header().Get("X-Cache-Source"))
	}
}

func TestSharedCacheInvalidateAndPurgeReachOtherReplicas(t *testing.T) {
	store, up := storage.NewMemoryStore(), newSharedUpstream(t)
	ctx := context.Background()
	a, ra := newSharedReplica(t, store, up, sharedTestConfig())
	b, rb := newSharedReplica(t, store, up, sharedTestConfig())

	fetchVia(t, ra, "/api/v1/proxy/maven/lib.jar", nil)
	waitPublished(t, a, "maven:lib.jar")
	fetchVia(t, rb, "/api/v1/proxy/maven/lib.jar", nil)

	// Removing one entry on A removes it from the shared tier and, at B's next sync, from B.
	a.InvalidateCacheKey("maven:lib.jar")
	if a.InCache(ctx, "maven:lib.jar") {
		t.Fatal("A still has the entry")
	}
	if err := b.shared.applyEvents(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.store.lookup("maven:lib.jar"); ok {
		t.Fatal("B kept its local copy after the invalidation")
	}

	// A flush on A empties the shared tier at once and B's cache at its next sync.
	fetchVia(t, ra, "/api/v1/proxy/maven/lib.jar", nil)
	waitPublished(t, a, "maven:lib.jar")
	fetchVia(t, rb, "/api/v1/proxy/maven/other.jar", nil)
	if err := a.PurgeCache(); err != nil {
		t.Fatal(err)
	}
	if a.InCache(ctx, "maven:lib.jar") {
		t.Fatal("entry visible after purge")
	}
	gen, err := b.shared.readGeneration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b.shared.adoptGeneration(gen)
	if _, ok := b.store.lookup("maven:other.jar"); ok {
		t.Fatal("B kept its local cache after the purge")
	}

	// A replica that restarts under the new generation keeps its cache.
	b.shared.mu.Lock()
	b.shared.gen = ""
	b.shared.mu.Unlock()
	fetchVia(t, rb, "/api/v1/proxy/maven/other.jar", nil)
	b.shared.adoptGeneration(gen)
	if _, ok := b.store.lookup("maven:other.jar"); !ok {
		t.Fatal("restart under the same generation dropped the local cache")
	}
}

func TestSharedCacheServesStaleMetadataWhenUpstreamFails(t *testing.T) {
	store, up := storage.NewMemoryStore(), newSharedUpstream(t)
	ctx := context.Background()
	a, ra := newSharedReplica(t, store, up, sharedTestConfig())
	fetchVia(t, ra, "/api/v1/proxy/npm/-/ping", nil)
	waitPublished(t, a, "npm:-/ping")

	// Expire the shared entry (still within the stale grace) and take the upstream down.
	key := a.shared.refKey(a.shared.generation(), "npm:-/ping")
	var ref sharedRef
	if err := a.shared.getJSON(ctx, key, &ref, 64<<10); err != nil {
		t.Fatal(err)
	}
	ref.Entry.ExpiresAt = time.Now().Add(-time.Minute)
	if err := a.shared.putJSON(ctx, key, ref); err != nil {
		t.Fatal(err)
	}
	up.fail.Store(true)

	_, rb := newSharedReplica(t, store, up, sharedTestConfig())
	w := fetchVia(t, rb, "/api/v1/proxy/npm/-/ping", nil)
	if w.Header().Get("X-Cache-Source") != "stale" || !strings.Contains(w.Header().Get("Warning"), "Stale") || w.Body.String() != `{"ok":true}` {
		t.Fatalf("source %q warning %q body %q", w.Header().Get("X-Cache-Source"), w.Header().Get("Warning"), w.Body.String())
	}

	// Immutable artifacts are never served stale.
	if w := proxyGet(rb, "/api/v1/proxy/maven/lib.jar", nil); w.Code == http.StatusOK {
		t.Fatalf("artifact served while upstream is down and nothing is cached: %d", w.Code)
	}
}

func TestSharedCacheJanitor(t *testing.T) {
	store, up := storage.NewMemoryStore(), newSharedUpstream(t)
	ctx := context.Background()
	a, ra := newSharedReplica(t, store, up, sharedTestConfig())
	fetchVia(t, ra, "/api/v1/proxy/maven/lib.jar", nil)
	waitPublished(t, a, "maven:lib.jar")
	fetchVia(t, ra, "/api/v1/proxy/maven/other.jar", nil)
	waitPublished(t, a, "maven:other.jar")
	tier := a.shared
	tier.gcCandidates = map[string]bool{}

	// A ref of an old generation, a ref expired beyond the grace, and content nothing uses.
	oldRef := tier.refKey("g-old", "maven:lib.jar")
	_ = store.Put(ctx, oldRef, strings.NewReader("{}"))
	expiredKey := tier.refKey(tier.generation(), "maven:other.jar")
	var ref sharedRef
	if err := tier.getJSON(ctx, expiredKey, &ref, 64<<10); err != nil {
		t.Fatal(err)
	}
	ref.Entry.ExpiresAt = time.Now().Add(-48 * time.Hour)
	_ = tier.putJSON(ctx, expiredKey, ref)
	orphan := tier.objectKey(strings.Repeat("ab", 32))
	_ = store.Put(ctx, orphan, strings.NewReader("orphan"))

	if err := tier.gc(ctx); err != nil {
		t.Fatal(err)
	}
	exists := func(key string) bool { _, err := store.Size(ctx, key); return err == nil }
	if exists(oldRef) || exists(expiredKey) {
		t.Fatalf("old-generation ref kept %v, expired ref kept %v", exists(oldRef), exists(expiredKey))
	}
	if !exists(orphan) {
		t.Fatal("unreferenced content deleted on the first pass (it may belong to an upload in progress)")
	}
	if err := tier.gc(ctx); err != nil {
		t.Fatal(err)
	}
	if exists(orphan) || exists(tier.objectKey(ref.Entry.Object)) {
		t.Fatal("unreferenced content kept after the second pass")
	}
	if !a.InCache(ctx, "maven:lib.jar") {
		t.Fatal("a live entry was removed")
	}

	u := tier.Usage()
	if u.Entries != 1 || u.Objects != 1 || u.Bytes != int64(len("jar-content-lib")) || u.MeasuredAt.IsZero() {
		t.Fatalf("usage = %+v", u)
	}
	// Other replicas read the janitor's measurement.
	b, _ := newSharedReplica(t, store, up, sharedTestConfig())
	if got := b.CacheUsage().Shared; got == nil || got.Entries != 1 || got.Bytes != u.Bytes {
		t.Fatalf("replica B shared usage = %+v", got)
	}
}

func TestSharedCacheJanitorSizeCap(t *testing.T) {
	store, up := storage.NewMemoryStore(), newSharedUpstream(t)
	ctx := context.Background()
	cfg := sharedTestConfig()
	a, ra := newSharedReplica(t, store, up, cfg)
	fetchVia(t, ra, "/api/v1/proxy/maven/lib.jar", nil)
	waitPublished(t, a, "maven:lib.jar")
	time.Sleep(5 * time.Millisecond) // distinct fetch times
	fetchVia(t, ra, "/api/v1/proxy/maven/other.jar", nil)
	waitPublished(t, a, "maven:other.jar")

	a.shared.cfg.MaxBytes = int64(len("jar-content-other-and-longer")) // room for the newer entry only
	a.shared.gcCandidates = map[string]bool{}
	if err := a.shared.gc(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Size(ctx, a.shared.refKey(a.shared.generation(), "maven:lib.jar")); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("oldest entry kept above the cap: %v", err)
	}
	if _, err := store.Size(ctx, a.shared.refKey(a.shared.generation(), "maven:other.jar")); err != nil {
		t.Fatalf("newest entry evicted: %v", err)
	}
}

// failingStore fails every operation and counts the calls that reach it.
type failingStore struct{ calls atomic.Int32 }

func (f *failingStore) fail() error { f.calls.Add(1); return errors.New("connection refused") }
func (f *failingStore) Put(context.Context, string, io.Reader) error {
	return f.fail()
}
func (f *failingStore) Get(context.Context, string, int64, int64) (io.ReadCloser, error) {
	return nil, f.fail()
}
func (f *failingStore) Size(context.Context, string) (int64, error) { return 0, f.fail() }
func (f *failingStore) Delete(context.Context, string) error        { return f.fail() }
func (f *failingStore) List(context.Context, string, func(string, int64) error) error {
	return f.fail()
}
func (f *failingStore) String() string { return "failing://" }

func TestSharedCacheBreakerBypassesFailingStore(t *testing.T) {
	up := newSharedUpstream(t)
	h, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.maven = up.srv.URL })

	fs := &failingStore{}
	if err := h.EnableSharedCache(context.Background(), fs, sharedTestConfig()); err == nil {
		t.Fatal("an unreachable store must fail startup")
	}

	// A store that fails after startup never fails downloads, and is bypassed after repeated errors.
	mem := storage.NewMemoryStore()
	if err := h.EnableSharedCache(context.Background(), mem, sharedTestConfig()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.shared.stop)
	h.shared.store = fs
	for i := 0; i < sharedBreakerErrors; i++ {
		fetchVia(t, r, "/api/v1/proxy/maven/lib.jar?n="+string(rune('a'+i)), nil)
		h.store.invalidate("maven:lib.jar")
	}
	before := fs.calls.Load()
	if e, _ := h.shared.lookup(context.Background(), "maven:lib.jar"); e != nil || fs.calls.Load() != before {
		t.Fatalf("lookup reached the store while the breaker is open (calls %d -> %d)", before, fs.calls.Load())
	}
}

func TestSharedRefJSONOmitsOrigin(t *testing.T) {
	e := proxyCacheEntry{Key: "k", Object: strings.Repeat("0", 64), origin: "remote"}
	data, _ := json.Marshal(sharedRef{V: 1, Entry: e})
	if bytes.Contains(data, []byte("remote")) {
		t.Fatalf("origin leaked into the stored ref: %s", data)
	}
}

func TestProxySharedCacheConfigFromEnv(t *testing.T) {
	t.Setenv("PROXY_SHARED_CACHE", "")
	t.Setenv("PROXY_SHARED_CACHE_PREFIX", "/team/cache/")
	t.Setenv("PROXY_SHARED_CACHE_MAX_GB", "50")
	t.Setenv("PROXY_SHARED_CACHE_UPLOAD_WORKERS", "0")
	c := ProxySharedCacheConfigFromEnv()
	if c.Mode != "auto" || c.Prefix != "team/cache" || c.MaxBytes != 50<<30 || c.UploadWorkers != 1 || c.SyncInterval != 30*time.Second {
		t.Fatalf("config = %+v", c)
	}
	t.Setenv("PROXY_SHARED_CACHE", "off")
	if ProxySharedCacheConfigFromEnv().Mode != "off" {
		t.Fatal("off not honoured")
	}
}

// lateStore is a store that does not answer until up is set.
type lateStore struct {
	storage.ObjectStore
	up  atomic.Bool
	err error
}

func (s *lateStore) down() error {
	if s.up.Load() {
		return nil
	}
	return s.err
}
func (s *lateStore) Put(ctx context.Context, key string, r io.Reader) error {
	if err := s.down(); err != nil {
		return err
	}
	return s.ObjectStore.Put(ctx, key, r)
}
func (s *lateStore) Get(ctx context.Context, key string, off, n int64) (io.ReadCloser, error) {
	if err := s.down(); err != nil {
		return nil, err
	}
	return s.ObjectStore.Get(ctx, key, off, n)
}

var errNoSuchHost = &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "s3", IsNotFound: true}}

func TestSharedCacheStartsWhileStoreIsDown(t *testing.T) {
	up := newSharedUpstream(t)
	mem := storage.NewMemoryStore()
	cfg := sharedTestConfig()
	cfg.Mode = "auto"

	// Another replica has published both files.
	a, ra := newSharedReplica(t, mem, up, cfg)
	for _, f := range []string{"lib.jar", "other.jar"} {
		fetchVia(t, ra, "/api/v1/proxy/maven/"+f, nil)
		waitPublished(t, a, "maven:"+f)
	}

	late := &lateStore{ObjectStore: mem, err: errNoSuchHost}
	b, rb := newTestProxy(t, func(c *proxyConfig) { c.upstreams.maven = up.srv.URL })
	if err := b.EnableSharedCache(context.Background(), late, cfg); err != nil {
		t.Fatalf("a store that does not answer must not stop the start: %v", err)
	}
	t.Cleanup(b.shared.stop)
	if !b.SharedCacheEnabled() || b.SharedCacheReady() {
		t.Fatalf("enabled %t, ready %t", b.SharedCacheEnabled(), b.SharedCacheReady())
	}

	// Downloads work from upstream, a flush says that it failed, and a removal waits.
	before := up.hits.Load()
	fetchVia(t, rb, "/api/v1/proxy/maven/lib.jar", nil)
	if up.hits.Load() != before+1 {
		t.Fatalf("%d upstream requests, want 1", up.hits.Load()-before)
	}
	if err := b.PurgeCache(); err == nil {
		t.Fatal("a flush that cannot reach the shared tier must fail")
	}
	b.InvalidateCacheKey("maven:lib.jar")

	// The janitor waits; it must not clean a tier it has not read.
	jctx, stopJanitor := context.WithCancel(context.Background())
	janitor := make(chan struct{})
	go func() { b.RunSharedCacheJanitor(jctx); close(janitor) }()

	if err := b.shared.connect(context.Background()); err == nil || b.SharedCacheReady() {
		t.Fatalf("ready while the store is down: %v", err)
	}
	stopJanitor()
	<-janitor

	late.up.Store(true)
	if err := b.shared.connect(context.Background()); err != nil || !b.SharedCacheReady() {
		t.Fatalf("not ready when the store answers: %v", err)
	}
	if b.InCache(context.Background(), "maven:lib.jar") {
		t.Fatal("the entry removed during the outage came back from the shared tier")
	}
	if !b.InCache(context.Background(), "maven:other.jar") {
		t.Fatal("the shared tier is not used after the store answered")
	}
	if err := a.shared.applyEvents(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.store.lookup("maven:lib.jar"); ok {
		t.Fatal("the other replica still has the entry removed during the outage")
	}
}

func TestSharedCacheReconnects(t *testing.T) {
	late := &lateStore{ObjectStore: storage.NewMemoryStore(), err: errNoSuchHost}
	h, _ := newTestProxy(t, nil)
	tier := newProxySharedTier(late, sharedTestConfig(), h.store, 0)
	t.Cleanup(tier.stop)
	tier.retry = time.Millisecond
	tier.run()
	time.Sleep(20 * time.Millisecond)
	if tier.isReady() {
		t.Fatal("ready while the store is down")
	}
	late.up.Store(true)
	select {
	case <-tier.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("the tier was not enabled after the store answered")
	}
}

func TestSharedCacheStopsStartup(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		err        error
	}{
		{"required", "on", errNoSuchHost},
		{"refused by the store", "auto", errors.New("access denied")},
	} {
		h, _ := newTestProxy(t, nil)
		cfg := sharedTestConfig()
		cfg.Mode = tc.mode
		if err := h.EnableSharedCache(context.Background(), &lateStore{ObjectStore: storage.NewMemoryStore(), err: tc.err}, cfg); err == nil || h.SharedCacheEnabled() {
			t.Errorf("%s: started, %v", tc.name, err)
		}
	}
}
