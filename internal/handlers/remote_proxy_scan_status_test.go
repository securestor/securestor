package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/downloadgate"
)

func TestProxyContentKindAndScanApplicability(t *testing.T) {
	h := &RemoteProxyHandler{}
	digest := "sha256:" + "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"[:64]
	for _, tc := range []struct {
		name    string
		spec    proxySpec
		kind    string
		scanned bool
	}{
		{"npm tarball", proxySpec{artifactType: "npm", artifactPath: "lodash/-/lodash-4.17.21.tgz"}, "package", true},
		{"npm packument", proxySpec{artifactType: "npm", artifactPath: "lodash", skipGate: true}, "metadata", false},
		{"pypi wheel", proxySpec{artifactType: "pypi", artifactPath: "packages/ab/cd/x/requests-2.0-py3-none-any.whl"}, "package", true},
		{"pypi sdist bz2", proxySpec{artifactType: "pypi", artifactPath: "packages/ab/cd/x/old-1.0.tar.bz2"}, "package", false},
		{"pypi index", proxySpec{artifactType: "pypi", artifactPath: "simple/requests/", skipGate: true}, "metadata", false},
		{"maven jar", proxySpec{artifactType: "maven", artifactPath: "org/x/lib/1.0/lib-1.0.jar"}, "package", true},
		{"maven pom", proxySpec{artifactType: "maven", artifactPath: "org/x/lib/1.0/lib-1.0.pom"}, "metadata", false},
		{"maven checksum", proxySpec{artifactType: "maven", artifactPath: "org/x/lib/1.0/lib-1.0.jar.sha1"}, "metadata", false},
		{"helm chart", proxySpec{artifactType: "helm", artifactPath: "nginx-1.0.0.tgz"}, "package", true},
		{"helm index", proxySpec{artifactType: "helm", artifactPath: "index.yaml", skipGate: true}, "metadata", false},
		{"docker tag", proxySpec{artifactType: "docker", artifactPath: "v2/library/alpine/manifests/3.20", dockerManifest: true}, "package", false},
		{"docker digest manifest", proxySpec{artifactType: "docker", artifactPath: "v2/library/alpine/manifests/" + digest, dockerManifest: true, dockerDigest: digest}, "metadata", false},
		{"docker blob", proxySpec{artifactType: "docker", artifactPath: "v2/library/alpine/blobs/" + digest, dockerDigest: digest}, "layer", false},
		{"docker tags list", proxySpec{artifactType: "docker", artifactPath: "v2/library/alpine/tags/list", skipGate: true}, "metadata", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := proxyContentKind(&tc.spec); got != tc.kind {
				t.Errorf("kind = %q, want %q", got, tc.kind)
			}
			if got := h.proxyScanApplicable(&tc.spec); got != tc.scanned {
				t.Errorf("scan applicable = %v, want %v", got, tc.scanned)
			}
		})
	}
}

// With the gate off, a tenant whose record has no result is scanned on a
// cache hit too: the bytes may have been fetched for another tenant first.
func TestProxyBackgroundScanOnCacheHitForUnscannedTenant(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("jar bytes"))
	}))
	defer srv.Close()

	tenantA, tenantB := uuid.New(), uuid.New()
	h, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.maven = srv.URL })
	h.SetDownloadGate(downloadgate.New(nil, downloadgate.Policy{Mode: downloadgate.ModeOff, ScanTimeout: time.Second}))
	h.gateCachedState = func(_ context.Context, tid uuid.UUID, _ string) (downloadgate.ScanState, bool, error) {
		// Tenant A has a result; tenant B does not.
		return downloadgate.ScanState{Scanned: tid == tenantA}, true, nil
	}
	scanned := make(chan struct{}, 4)
	h.scanFile = func(context.Context, string, string, string) (proxyScanResult, error) {
		scanned <- struct{}{}
		return proxyScanResult{}, nil
	}
	recorded := make(chan uuid.UUID, 4)
	h.gateRecordScan = func(_ context.Context, tid uuid.UUID, _ string, _ downloadgate.Counts, _, _ bool, _ string) error {
		recorded <- tid
		return nil
	}

	// Tenant A fetches (it already has a result, so no scan); tenant B hits the cache.
	for _, tid := range []uuid.UUID{tenantA, tenantB} {
		if w := proxyGet(r, "/api/v1/proxy/maven/lib/1.0/lib-1.0.jar", map[string]string{"X-Test-Tenant": tid.String()}); w.Code != http.StatusOK {
			t.Fatalf("status = %d", w.Code)
		}
	}
	select {
	case got := <-recorded:
		if got != tenantB {
			t.Fatalf("recorded a scan for %v, want tenant B", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tenant B was not scanned on a cache hit")
	}
	if n := len(scanned); n != 1 {
		t.Fatalf("%d scans, want 1 (tenant B only)", n)
	}
}

// A background scan that fails is recorded as failed, not left pending.
func TestProxyBackgroundScanFailureIsRecorded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("jar bytes"))
	}))
	defer srv.Close()

	h, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.maven = srv.URL })
	h.SetDownloadGate(downloadgate.New(nil, downloadgate.Policy{Mode: downloadgate.ModeOff, ScanTimeout: time.Second}))
	h.gateCachedState = func(context.Context, uuid.UUID, string) (downloadgate.ScanState, bool, error) {
		return downloadgate.ScanState{}, true, nil
	}
	h.scanFile = func(context.Context, string, string, string) (proxyScanResult, error) {
		return proxyScanResult{}, errors.New("scanner unavailable")
	}
	h.gateRecordScan = func(context.Context, uuid.UUID, string, downloadgate.Counts, bool, bool, string) error {
		t.Error("a failed scan must not be recorded as a result")
		return nil
	}
	failed := make(chan string, 1)
	h.gateRecordFailure = func(_ context.Context, _ uuid.UUID, key string) error {
		failed <- key
		return nil
	}

	if w := proxyGet(r, "/api/v1/proxy/maven/lib/1.0/lib-1.0.jar", nil); w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	select {
	case key := <-failed:
		if key != "maven:lib/1.0/lib-1.0.jar" {
			t.Fatalf("failure recorded for %q", key)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scan failure was not recorded")
	}
}

// pip gives up on a download after 15 seconds and retries. The scan it was waiting for must
// carry on, and the retry must join it instead of starting over.
func TestProxyScanSurvivesClientTimeoutAndIsShared(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("jar bytes"))
	}))
	defer srv.Close()
	h, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.maven = srv.URL })
	h.SetDownloadGate(downloadgate.New(nil, downloadgate.Policy{Mode: downloadgate.ModeBlock, BlockFailed: true, ScanTimeout: 10 * time.Second}))
	h.gateCachedState = func(context.Context, uuid.UUID, string) (downloadgate.ScanState, bool, error) {
		return downloadgate.ScanState{}, true, nil
	}
	started, release := make(chan struct{}, 4), make(chan struct{})
	h.scanFile = func(ctx context.Context, _, _, _ string) (proxyScanResult, error) {
		started <- struct{}{}
		select {
		case <-release:
			return proxyScanResult{}, nil
		case <-ctx.Done():
			return proxyScanResult{}, ctx.Err()
		}
	}
	recorded, failed := make(chan struct{}, 4), make(chan struct{}, 4)
	h.gateRecordScan = func(context.Context, uuid.UUID, string, downloadgate.Counts, bool, bool, string) error {
		recorded <- struct{}{}
		return nil
	}
	h.gateRecordFailure = func(context.Context, uuid.UUID, string) error {
		failed <- struct{}{}
		return nil
	}
	get := func(ctx context.Context) chan int {
		code := make(chan int, 1)
		go func() {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/proxy/maven/lib/1.0/lib-1.0.jar", nil).WithContext(ctx))
			code <- w.Code
		}()
		return code
	}

	ctx, giveUp := context.WithCancel(context.Background())
	first := get(ctx)
	<-started
	giveUp()
	// Joins, gives up as well, and must not count as a failed scan
	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	<-get(short)
	retry := get(context.Background())
	time.Sleep(50 * time.Millisecond) // let the retry join
	close(release)
	<-first
	if code := <-retry; code != http.StatusOK {
		t.Fatalf("retry got %d", code)
	}
	select {
	case <-recorded:
	case <-time.After(5 * time.Second):
		t.Fatal("result not recorded")
	}
	time.Sleep(50 * time.Millisecond)
	if len(started) != 0 || len(recorded) != 0 || len(failed) != 0 {
		t.Fatalf("extra scans %d, extra records %d, failures %d", len(started), len(recorded), len(failed))
	}
}

// npm downloads 15 packages at once. Their scans take turns, and waiting for a turn does not
// count towards a scan's time limit.
func TestProxyScansTakeTurns(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.URL.Path))
	}))
	defer srv.Close()
	h, r := newTestProxy(t, func(c *proxyConfig) { c.upstreams.maven = srv.URL; c.scanConcurrency = 3 })
	h.SetDownloadGate(downloadgate.New(nil, downloadgate.Policy{Mode: downloadgate.ModeBlock, BlockFailed: true, ScanTimeout: 300 * time.Millisecond}))
	h.gateCachedState = func(context.Context, uuid.UUID, string) (downloadgate.ScanState, bool, error) {
		return downloadgate.ScanState{}, true, nil
	}
	h.gateRecordScan = func(context.Context, uuid.UUID, string, downloadgate.Counts, bool, bool, string) error { return nil }
	h.gateRecordFailure = func(context.Context, uuid.UUID, string) error { return nil }
	var running, most atomic.Int32
	h.scanFile = func(ctx context.Context, _, _, _ string) (proxyScanResult, error) {
		n := running.Add(1)
		defer running.Add(-1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		select {
		case <-time.After(100 * time.Millisecond): // five turns take longer than the limit
			return proxyScanResult{}, nil
		case <-ctx.Done():
			return proxyScanResult{}, ctx.Err()
		}
	}
	var wg sync.WaitGroup
	for i := range 15 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w := proxyGet(r, fmt.Sprintf("/api/v1/proxy/maven/lib%d/1.0/lib%d-1.0.jar", i, i), nil); w.Code != http.StatusOK {
				t.Errorf("package %d: %d %s", i, w.Code, w.Body)
			}
		}()
	}
	wg.Wait()
	if most.Load() != 3 {
		t.Errorf("%d scans ran at once, want 3", most.Load())
	}
}
