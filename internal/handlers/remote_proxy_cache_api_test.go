package handlers

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// The cache management screen reaches the proxy's store only through
// CachedObject, CacheUsage, InvalidateCacheKey and PurgeCache.
func TestProxyCacheAPIForCacheManagement(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 100))
	}))
	defer srv.Close()

	h, r := newTestProxy(t, func(c *proxyConfig) {
		c.upstreams.maven = srv.URL
		c.cacheMaxBytes = 1 << 20
	})
	var _ ProxyCache = h // the cache handler's view of the proxy

	if _, ok := h.CachedObject("maven:lib.jar"); ok {
		t.Fatal("nothing is cached yet")
	}
	if w := proxyGet(r, "/api/v1/proxy/maven/lib.jar", nil); w.Code != http.StatusOK {
		t.Fatalf("fetch status = %d", w.Code)
	}

	obj, ok := h.CachedObject("maven:lib.jar")
	if !ok || obj.Size != 100 || len(obj.SHA256) != 64 || obj.ExpiresAt.Before(time.Now()) {
		t.Fatalf("CachedObject = %+v, %v", obj, ok)
	}
	if info, err := os.Stat(obj.Path); err != nil || info.Size() != 100 {
		t.Fatalf("object file: %v, %v", info, err)
	}

	h.store.gc(h.cfg.cacheMaxBytes, h.cfg.staleGrace)
	if u := h.CacheUsage(); u.Entries != 1 || u.Objects != 1 || u.Bytes != 100 || u.MaxBytes != 1<<20 || u.MeasuredAt.IsZero() {
		t.Fatalf("CacheUsage = %+v", u)
	}

	h.InvalidateCacheKey("maven:lib.jar")
	if _, ok := h.CachedObject("maven:lib.jar"); ok {
		t.Fatal("entry still cached after InvalidateCacheKey")
	}

	if w := proxyGet(r, "/api/v1/proxy/maven/lib.jar", nil); w.Code != http.StatusOK {
		t.Fatalf("re-fetch status = %d", w.Code)
	}
	if err := h.PurgeCache(); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.CachedObject("maven:lib.jar"); ok {
		t.Fatal("entry still cached after PurgeCache")
	}
	if u := h.CacheUsage(); u.Entries != 0 || u.Bytes != 0 {
		t.Fatalf("CacheUsage after purge = %+v", u)
	}
}
