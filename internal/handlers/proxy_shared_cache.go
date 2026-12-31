package handlers

// Shared object-storage tier of the remote proxy cache.
//
// Every replica keeps its own local disk cache (proxyStore), which serves all
// downloads. Behind it, the shared tier keeps one copy of each proxied
// artifact in the object store the platform already uses for blobs (S3 or an
// S3-compatible service such as MinIO, Ceph RGW or R2; GCS; Azure Blob), so:
//
//   - an artifact is downloaded from the upstream registry once for the whole
//     cluster, not once per replica;
//   - a new or restarted replica (or a pod on an empty volume) fills its local
//     cache from the shared tier instead of the internet;
//   - flushing the cache, or removing one entry, takes effect on every replica.
//
// Layout under the prefix (default "proxy-cache/"):
//
//	generation                     current generation; a purge switches to a new one
//	refs/<gen>/<hh>/<hash>.json    one ref per cache key (hash = sha256 of the key), optionally HMAC-signed
//	objects/<hh>/<sha256>          content, addressed by its SHA-256 and shared by refs
//	events/<unixnano>-<node>-<rnd> invalidations, which every replica applies to its local cache
//	usage.json                     size of the tier, written by the janitor
//
// Consistency: an object is written before the ref that points at it, so a
// reader never sees a ref without content (a janitor or a bucket lifecycle rule
// may still remove content: a dangling ref is a miss). Content pulled from the
// tier is verified against its SHA-256 before it is used, and with an HMAC key
// a ref is only trusted when its signature verifies. A purge writes a new
// generation, which hides every ref of the old one at once; the janitor deletes
// old refs and unreferenced content later. Other replicas see a purge or an
// invalidation within one sync interval (PROXY_SHARED_CACHE_SYNC_INTERVAL).
//
// The tier never makes a download fail: any error is logged and counted, and
// the request falls back to the upstream registry. After repeated errors the
// tier is bypassed for a short while (a circuit breaker), so a slow or
// unreachable bucket does not add latency to every request.
//
// With PROXY_SHARED_CACHE=auto a replica also starts while the store does not
// answer. The tier is then bypassed until it does (see run); entries removed in
// the meantime are removed from the tier before it is used.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securestor/securestor/internal/metrics"
	"github.com/securestor/securestor/internal/storage"
)

// ProxySharedCacheConfig configures the shared tier.
type ProxySharedCacheConfig struct {
	// Mode is "auto" (on when the platform uses an object store), "on" or "off".
	Mode string
	// Bucket optionally puts the tier in its own bucket (same backend and
	// credentials as BLOB_*), e.g. to give it a lifecycle rule or storage class.
	Bucket string
	// Prefix is the key prefix of the tier inside the bucket.
	Prefix string
	// MaxBytes caps the tier's content; the janitor removes the oldest
	// fetched entries above it. 0: no cap (use a bucket lifecycle rule).
	MaxBytes int64
	// SyncInterval is how often a replica applies purges and invalidations.
	SyncInterval time.Duration
	// GCInterval is how often the elected janitor cleans the tier.
	GCInterval time.Duration
	// UploadWorkers bounds concurrent uploads of newly fetched artifacts.
	UploadWorkers int
	// HMACKey, when set, signs refs and rejects refs whose signature does not
	// verify. Every replica must use the same key.
	HMACKey []byte
}

// ProxySharedCacheConfigFromEnv reads PROXY_SHARED_CACHE, PROXY_SHARED_CACHE_BUCKET,
// PROXY_SHARED_CACHE_PREFIX, PROXY_SHARED_CACHE_MAX_GB, PROXY_SHARED_CACHE_SYNC_INTERVAL,
// PROXY_SHARED_CACHE_GC_INTERVAL, PROXY_SHARED_CACHE_UPLOAD_WORKERS and
// PROXY_SHARED_CACHE_HMAC_KEY.
func ProxySharedCacheConfigFromEnv() ProxySharedCacheConfig {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("PROXY_SHARED_CACHE")))
	switch mode {
	case "", "auto":
		mode = "auto"
	case "on", "true", "1":
		mode = "on"
	case "off", "false", "0":
		mode = "off"
	default:
		slog.Warn("invalid PROXY_SHARED_CACHE, using auto", "value", mode)
		mode = "auto"
	}
	prefix := strings.Trim(strings.TrimSpace(os.Getenv("PROXY_SHARED_CACHE_PREFIX")), "/")
	if prefix == "" {
		prefix = "proxy-cache"
	}
	workers := int(envNonNegativeInt64("PROXY_SHARED_CACHE_UPLOAD_WORKERS", 4))
	if workers < 1 {
		workers = 1
	}
	var key []byte
	if k := strings.TrimSpace(os.Getenv("PROXY_SHARED_CACHE_HMAC_KEY")); k != "" {
		key = []byte(k)
	}
	return ProxySharedCacheConfig{
		Mode:          mode,
		Bucket:        strings.TrimSpace(os.Getenv("PROXY_SHARED_CACHE_BUCKET")),
		Prefix:        prefix,
		MaxBytes:      envNonNegativeInt64("PROXY_SHARED_CACHE_MAX_GB", 0) << 30,
		SyncInterval:  envPositiveDuration("PROXY_SHARED_CACHE_SYNC_INTERVAL", 30*time.Second),
		GCInterval:    envPositiveDuration("PROXY_SHARED_CACHE_GC_INTERVAL", 6*time.Hour),
		UploadWorkers: workers,
		HMACKey:       key,
	}
}

const (
	sharedRefTimeout     = 10 * time.Second
	sharedAdminTimeout   = 30 * time.Second
	sharedUploadQueue    = 256
	sharedEventRetention = 24 * time.Hour
	sharedBreakerErrors  = 5
	sharedBreakerOpenFor = 30 * time.Second
	sharedGCWorkers      = 16
	// Waits between attempts to reach a store that did not answer at startup
	sharedRetryFirst = 5 * time.Second
	sharedRetryMax   = time.Minute
	// sharedGenerationFile records, in the local cache directory, which shared
	// generation the local cache belongs to.
	sharedGenerationFile = "shared-generation"
)

// SharedCacheUsage is the size of the shared tier at the janitor's last pass.
type SharedCacheUsage struct {
	Store      string    `json:"store"`
	Generation string    `json:"generation"`
	Entries    int       `json:"entries"`
	Objects    int       `json:"objects"`
	Bytes      int64     `json:"size_bytes"`
	MaxBytes   int64     `json:"max_bytes"`
	MeasuredAt time.Time `json:"measured_at,omitempty"`
}

type sharedRef struct {
	V     int             `json:"v"`
	Entry proxyCacheEntry `json:"entry"`
	MAC   string          `json:"mac,omitempty"`
}

type sharedEvent struct {
	Type       string    `json:"type"` // "invalidate"
	Key        string    `json:"key"`
	Generation string    `json:"generation"`
	Node       string    `json:"node"`
	At         time.Time `json:"at"`
}

type sharedGeneration struct {
	Generation string    `json:"generation"`
	SetAt      time.Time `json:"set_at"`
}

// proxySharedTier is the shared tier of one replica.
type proxySharedTier struct {
	store      storage.ObjectStore
	prefix     string // with a trailing "/"
	cfg        ProxySharedCacheConfig
	local      *proxyStore
	staleGrace time.Duration
	node       string
	uploads    chan *proxyCacheEntry
	// life bounds the tier's background work (upload workers, sync loop);
	// stop ends it. It is independent of the context start is called with.
	life  context.Context
	stop  context.CancelFunc
	retry time.Duration // the first wait of reconnect

	// ready is closed once the tier has been read for the first time. Until
	// then it is bypassed.
	ready chan struct{}

	mu      sync.Mutex
	pending map[string]bool // cache keys to remove before the tier is ready
	gen     string
	applied map[string]bool // event keys already applied
	usage   *SharedCacheUsage

	breakerMu   sync.Mutex
	failures    int
	bypassUntil time.Time

	// gcCandidates are objects the janitor found unreferenced on its last pass;
	// they are deleted if still unreferenced on the next one. Leader only.
	gcCandidates map[string]bool
}

func newProxySharedTier(store storage.ObjectStore, cfg ProxySharedCacheConfig, local *proxyStore, staleGrace time.Duration) *proxySharedTier {
	host, _ := os.Hostname()
	if host == "" {
		host = "node"
	}
	host = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, host)
	life, stop := context.WithCancel(context.Background())
	return &proxySharedTier{
		life:       life,
		stop:       stop,
		retry:      sharedRetryFirst,
		store:      store,
		prefix:     strings.Trim(cfg.Prefix, "/") + "/",
		cfg:        cfg,
		local:      local,
		staleGrace: staleGrace,
		node:       host + "-" + randomHex(4),
		uploads:    make(chan *proxyCacheEntry, sharedUploadQueue),
		applied:    map[string]bool{},
		ready:      make(chan struct{}),
		pending:    map[string]bool{},
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sharedCount(op, outcome string) { metrics.ProxySharedCache.WithLabelValues(op, outcome).Inc() }

// --- keys ---------------------------------------------------------------------

func (t *proxySharedTier) generationKey() string { return t.prefix + "generation" }
func (t *proxySharedTier) usageKey() string      { return t.prefix + "usage.json" }
func (t *proxySharedTier) refsPrefix() string    { return t.prefix + "refs/" }
func (t *proxySharedTier) objectsPrefix() string { return t.prefix + "objects/" }
func (t *proxySharedTier) eventsPrefix() string  { return t.prefix + "events/" }

func (t *proxySharedTier) refKey(gen, cacheKey string) string {
	h := proxyHashName(cacheKey)
	return t.refsPrefix() + gen + "/" + h[:2] + "/" + h + ".json"
}

func (t *proxySharedTier) objectKey(sha string) string {
	return t.objectsPrefix() + sha[:2] + "/" + sha
}

func (t *proxySharedTier) generation() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.gen
}

// --- circuit breaker ----------------------------------------------------------

// isReady reports whether the tier has been read since this replica started.
func (t *proxySharedTier) isReady() bool {
	select {
	case <-t.ready:
		return true
	default:
		return false
	}
}

func (t *proxySharedTier) available() bool {
	if !t.isReady() {
		return false
	}
	t.breakerMu.Lock()
	defer t.breakerMu.Unlock()
	return time.Now().After(t.bypassUntil)
}

func (t *proxySharedTier) result(err error) {
	t.breakerMu.Lock()
	defer t.breakerMu.Unlock()
	if err == nil || errors.Is(err, storage.ErrObjectNotFound) {
		t.failures = 0
		return
	}
	t.failures++
	if t.failures >= sharedBreakerErrors {
		t.bypassUntil = time.Now().Add(sharedBreakerOpenFor)
		t.failures = 0
		slog.Warn("proxy shared cache bypassed after repeated errors", "component", "proxy", "store", t.store.String(), "bypass_for", sharedBreakerOpenFor)
		sharedCount("breaker", "open")
	}
}

// --- small JSON objects -------------------------------------------------------

func (t *proxySharedTier) getJSON(ctx context.Context, key string, v any, limit int64) error {
	rc, err := t.store.Get(ctx, key, 0, -1)
	if err != nil {
		return err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return fmt.Errorf("%s: larger than %d bytes", key, limit)
	}
	return json.Unmarshal(data, v)
}

func (t *proxySharedTier) putJSON(ctx context.Context, key string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return t.store.Put(ctx, key, bytes.NewReader(data))
}

// --- signing ------------------------------------------------------------------

func (t *proxySharedTier) mac(e proxyCacheEntry) string {
	if len(t.cfg.HMACKey) == 0 {
		return ""
	}
	data, _ := json.Marshal(e)
	m := hmac.New(sha256.New, t.cfg.HMACKey)
	m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}

func (t *proxySharedTier) verify(r *sharedRef) bool {
	if len(t.cfg.HMACKey) == 0 {
		return true
	}
	want := t.mac(r.Entry)
	return r.MAC != "" && hmac.Equal([]byte(r.MAC), []byte(want))
}

// --- startup and sync ---------------------------------------------------------

// connect loads the current generation, drops the local cache when it belongs
// to another generation, removes the pending entries and makes the tier ready.
func (t *proxySharedTier) connect(ctx context.Context) error {
	gctx, cancel := context.WithTimeout(ctx, sharedAdminTimeout)
	defer cancel()
	gen, err := t.readGeneration(gctx)
	if err != nil {
		return fmt.Errorf("read shared cache generation from %s: %w", t.store.String(), err)
	}
	t.adoptGeneration(gen)
	_ = t.applyEvents(gctx) // mark existing events seen; a failure is retried by the loop
	t.refreshUsage(gctx)

	for {
		t.mu.Lock()
		keys := t.pending
		if len(keys) == 0 {
			close(t.ready)
			t.mu.Unlock()
			return nil
		}
		t.pending = map[string]bool{}
		t.mu.Unlock()
		for key := range keys {
			if err == nil {
				err = t.remove(gctx, key)
			}
			if err != nil {
				t.mu.Lock()
				t.pending[key] = true
				t.mu.Unlock()
			}
		}
		if err != nil {
			return fmt.Errorf("remove entries from the shared cache %s: %w", t.store.String(), err)
		}
	}
}

// run starts the upload workers and the sync loop, until stop. When the tier
// is not ready yet, it first tries again until the store answers.
func (t *proxySharedTier) run() {
	for i := 0; i < t.cfg.UploadWorkers; i++ {
		go t.uploadWorker(t.life)
	}
	go func() {
		if t.reconnect(t.life) {
			t.syncLoop(t.life)
		}
	}()
}

// reconnect returns true once the tier is ready, or false when ctx ends first.
func (t *proxySharedTier) reconnect(ctx context.Context) bool {
	if t.isReady() {
		return true
	}
	for delay := t.retry; ; delay = min(2*delay, sharedRetryMax) {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
		}
		err := t.connect(ctx)
		if err == nil {
			slog.Info("proxy shared cache enabled: the object store answers again", "component", "proxy", "store", t.store.String())
			return true
		}
		if ctx.Err() == nil {
			slog.Warn("proxy shared cache still off", "component", "proxy", "error", err)
		}
	}
}

func (t *proxySharedTier) readGeneration(ctx context.Context) (string, error) {
	var g sharedGeneration
	err := t.getJSON(ctx, t.generationKey(), &g, 4<<10)
	if errors.Is(err, storage.ErrObjectNotFound) {
		g = sharedGeneration{Generation: "g-" + randomHex(8), SetAt: time.Now().UTC()}
		if err := t.putJSON(ctx, t.generationKey(), g); err != nil {
			return "", err
		}
		return g.Generation, nil
	}
	if err != nil {
		return "", err
	}
	if g.Generation == "" || strings.ContainsAny(g.Generation, "/\\") {
		return "", fmt.Errorf("invalid generation %q", g.Generation)
	}
	return g.Generation, nil
}

// adoptGeneration switches this replica to gen, purging the local cache when
// it was filled under another generation (a purge this replica missed while down).
func (t *proxySharedTier) adoptGeneration(gen string) {
	t.mu.Lock()
	prev := t.gen
	t.gen = gen
	t.mu.Unlock()
	if prev == gen {
		return
	}
	marker := filepath.Join(t.local.dir, sharedGenerationFile)
	if prev == "" {
		if data, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(data)) == gen {
			return
		}
	}
	if err := t.local.purge(); err != nil {
		slog.Error("failed to purge local proxy cache for new shared generation", "component", "proxy", "error", err)
		return
	}
	_ = os.WriteFile(marker, []byte(gen), 0o600)
	if prev != "" {
		slog.Info("proxy cache purged on another replica; local cache cleared", "component", "proxy", "generation", gen)
	}
}

func (t *proxySharedTier) syncLoop(ctx context.Context) {
	ticker := time.NewTicker(t.cfg.SyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		sctx, cancel := context.WithTimeout(ctx, sharedAdminTimeout)
		gen, err := t.readGeneration(sctx)
		if err == nil {
			t.adoptGeneration(gen)
			err = t.applyEvents(sctx)
		}
		t.refreshUsage(sctx)
		cancel()
		if err != nil {
			sharedCount("sync", "error")
			slog.Warn("proxy shared cache sync failed", "component", "proxy", "error", err)
		} else {
			sharedCount("sync", "ok")
		}
	}
}

// applyEvents applies invalidations written by any replica that this one has
// not applied yet. Applying one twice, or an old one, only costs a refetch.
func (t *proxySharedTier) applyEvents(ctx context.Context) error {
	var keys []string
	if err := t.store.List(ctx, t.eventsPrefix(), func(key string, _ int64) error {
		keys = append(keys, key)
		return nil
	}); err != nil {
		return err
	}
	listed := make(map[string]bool, len(keys))
	for _, key := range keys {
		listed[key] = true
		t.mu.Lock()
		seen := t.applied[key]
		t.mu.Unlock()
		if seen {
			continue
		}
		var ev sharedEvent
		if err := t.getJSON(ctx, key, &ev, 16<<10); err != nil {
			if errors.Is(err, storage.ErrObjectNotFound) {
				continue
			}
			return err
		}
		if ev.Type == "invalidate" && ev.Key != "" {
			t.local.invalidate(ev.Key)
		}
		t.mu.Lock()
		t.applied[key] = true
		t.mu.Unlock()
	}
	// Forget events the janitor has deleted.
	t.mu.Lock()
	for key := range t.applied {
		if !listed[key] {
			delete(t.applied, key)
		}
	}
	t.mu.Unlock()
	return nil
}

func (t *proxySharedTier) refreshUsage(ctx context.Context) {
	var u SharedCacheUsage
	if err := t.getJSON(ctx, t.usageKey(), &u, 16<<10); err != nil {
		return
	}
	u.Store = t.store.String()
	metrics.ProxySharedCacheBytes.Set(float64(u.Bytes))
	t.mu.Lock()
	t.usage = &u
	t.mu.Unlock()
}

// Usage is the tier's size as last measured by the janitor.
func (t *proxySharedTier) Usage() SharedCacheUsage {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.usage == nil {
		return SharedCacheUsage{Store: t.store.String(), Generation: t.gen, MaxBytes: t.cfg.MaxBytes}
	}
	u := *t.usage
	u.Store, u.MaxBytes = t.store.String(), t.cfg.MaxBytes
	return u
}

// --- reads --------------------------------------------------------------------

// lookup returns the shared entry for cacheKey: fresh, or (stale == true)
// expired but still within the stale grace. A missing, expired, malformed or
// unsigned ref is a miss.
func (t *proxySharedTier) lookup(ctx context.Context, cacheKey string) (entry *proxyCacheEntry, stale bool) {
	if !t.available() {
		sharedCount("lookup", "bypassed")
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, sharedRefTimeout)
	defer cancel()
	var ref sharedRef
	err := t.getJSON(ctx, t.refKey(t.generation(), cacheKey), &ref, 64<<10)
	t.result(err)
	switch {
	case errors.Is(err, storage.ErrObjectNotFound):
		sharedCount("lookup", "miss")
		return nil, false
	case err != nil:
		sharedCount("lookup", "error")
		slog.Warn("proxy shared cache lookup failed", "component", "proxy", "cache_key", cacheKey, "error", err)
		return nil, false
	}
	e := ref.Entry
	if e.Key != cacheKey || !sha256HexRe.MatchString(e.Object) || e.Size < 0 || !t.verify(&ref) {
		sharedCount("lookup", "rejected")
		slog.Warn("proxy shared cache ref rejected (wrong key, digest or signature)", "component", "proxy", "cache_key", cacheKey)
		return nil, false
	}
	now := time.Now()
	if now.After(e.ExpiresAt.Add(t.staleGrace)) {
		sharedCount("lookup", "miss")
		return nil, false
	}
	if now.After(e.ExpiresAt) {
		sharedCount("lookup", "stale")
		return &e, true
	}
	sharedCount("lookup", "hit")
	return &e, false
}

// pull copies the entry's content into the local cache (verifying its size
// and SHA-256) and points the local key at it.
func (t *proxySharedTier) pull(ctx context.Context, e *proxyCacheEntry, maxBytes int64) error {
	err := t.pullObject(ctx, e, maxBytes)
	t.result(err)
	if err != nil {
		sharedCount("pull", "error")
		if errors.Is(err, storage.ErrObjectNotFound) {
			// The content was removed (janitor or bucket lifecycle rule): drop the dangling ref.
			dctx, cancel := context.WithTimeout(context.Background(), sharedRefTimeout)
			_ = t.store.Delete(dctx, t.refKey(t.generation(), e.Key))
			cancel()
		}
		return err
	}
	if err := t.local.adopt(e); err != nil {
		sharedCount("pull", "error")
		return err
	}
	sharedCount("pull", "ok")
	return nil
}

func (t *proxySharedTier) pullObject(ctx context.Context, e *proxyCacheEntry, maxBytes int64) error {
	if maxBytes > 0 && e.Size > maxBytes {
		return fmt.Errorf("shared object of %d bytes exceeds the %d byte limit", e.Size, maxBytes)
	}
	if info, err := os.Stat(t.local.objectPath(e.Object)); err == nil && info.Size() == e.Size {
		return nil // already held locally under its digest
	}
	rc, err := t.store.Get(ctx, t.objectKey(e.Object), 0, -1)
	if err != nil {
		return err
	}
	defer rc.Close()
	return t.local.importObject(e.Object, e.Size, rc)
}

// --- writes -------------------------------------------------------------------

// publish queues a newly fetched entry for upload. When the queue is full the
// entry is skipped: it stays in this replica's cache, and another replica
// uploads it when it fetches it.
func (t *proxySharedTier) publish(e *proxyCacheEntry) {
	cp := *e
	select {
	case t.uploads <- &cp:
	default:
		sharedCount("publish", "dropped")
	}
}

func (t *proxySharedTier) uploadWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-t.uploads:
			if !t.available() {
				sharedCount("publish", "bypassed")
				continue
			}
			err := t.upload(ctx, e)
			t.result(err)
			if err != nil {
				sharedCount("publish", "error")
				slog.Warn("proxy shared cache upload failed", "component", "proxy", "cache_key", e.Key, "error", err)
				continue
			}
			sharedCount("publish", "ok")
		}
	}
}

// upload writes the content (unless the tier already has it) and then the ref.
func (t *proxySharedTier) upload(ctx context.Context, e *proxyCacheEntry) error {
	okey := t.objectKey(e.Object)
	if size, err := t.store.Size(ctx, okey); err != nil || size != e.Size {
		if err != nil && !errors.Is(err, storage.ErrObjectNotFound) {
			return err
		}
		f, err := os.Open(t.local.objectPath(e.Object))
		if err != nil {
			return fmt.Errorf("open local object: %w", err) // evicted locally meanwhile
		}
		err = t.store.Put(ctx, okey, f)
		f.Close()
		if err != nil {
			return fmt.Errorf("upload object: %w", err)
		}
	}
	ref := sharedRef{V: 1, Entry: *e}
	ref.Entry.origin = ""
	ref.MAC = t.mac(ref.Entry)
	rctx, cancel := context.WithTimeout(ctx, sharedRefTimeout)
	defer cancel()
	return t.putJSON(rctx, t.refKey(t.generation(), e.Key), ref)
}

// invalidate removes one entry from the tier and tells every replica to drop
// its local copy. Before the tier is ready, connect does it.
func (t *proxySharedTier) invalidate(ctx context.Context, cacheKey string) error {
	t.mu.Lock()
	if !t.isReady() {
		t.pending[cacheKey] = true
		t.mu.Unlock()
		slog.Warn("the entry is removed from the proxy shared cache when the object store answers", "component", "proxy", "cache_key", cacheKey)
		return nil
	}
	t.mu.Unlock()
	return t.remove(ctx, cacheKey)
}

func (t *proxySharedTier) remove(ctx context.Context, cacheKey string) error {
	ctx, cancel := context.WithTimeout(ctx, sharedAdminTimeout)
	defer cancel()
	gen := t.generation()
	if err := t.store.Delete(ctx, t.refKey(gen, cacheKey)); err != nil {
		sharedCount("invalidate", "error")
		return err
	}
	ev := sharedEvent{Type: "invalidate", Key: cacheKey, Generation: gen, Node: t.node, At: time.Now().UTC()}
	key := fmt.Sprintf("%s%020d-%s-%s.json", t.eventsPrefix(), ev.At.UnixNano(), t.node, randomHex(4))
	if err := t.putJSON(ctx, key, ev); err != nil {
		sharedCount("invalidate", "error")
		return err
	}
	t.mu.Lock()
	t.applied[key] = true
	t.mu.Unlock()
	sharedCount("invalidate", "ok")
	return nil
}

// purge switches the tier to a new generation, which hides every entry at once
// on every replica. The janitor deletes the old generation's refs and content.
func (t *proxySharedTier) purge(ctx context.Context) error {
	if !t.isReady() {
		return errors.New("the object store has not answered since this server started")
	}
	ctx, cancel := context.WithTimeout(ctx, sharedAdminTimeout)
	defer cancel()
	g := sharedGeneration{Generation: "g-" + randomHex(8), SetAt: time.Now().UTC()}
	if err := t.putJSON(ctx, t.generationKey(), g); err != nil {
		sharedCount("purge", "error")
		return err
	}
	t.mu.Lock()
	t.gen = g.Generation
	t.mu.Unlock()
	_ = os.WriteFile(filepath.Join(t.local.dir, sharedGenerationFile), []byte(g.Generation), 0o600)
	sharedCount("purge", "ok")
	slog.Info("proxy shared cache purged", "component", "proxy", "generation", g.Generation, "node", t.node)
	return nil
}

// --- janitor (one replica at a time, under leader election) -----------------

// runJanitor cleans the tier every GCInterval until ctx ends, starting when
// the tier is ready.
func (t *proxySharedTier) runJanitor(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-t.ready:
	}
	t.gcCandidates = map[string]bool{}
	for {
		if err := t.gc(ctx); err != nil && ctx.Err() == nil {
			sharedCount("gc", "error")
			slog.Warn("proxy shared cache janitor failed", "component", "proxy", "error", err)
		} else if ctx.Err() == nil {
			sharedCount("gc", "ok")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(t.cfg.GCInterval):
		}
	}
}

type sharedGCRef struct {
	key   string
	entry proxyCacheEntry
}

// gc deletes refs of old generations, refs expired beyond the stale grace,
// the oldest fetched refs above MaxBytes, content no ref has used for two
// passes and invalidation events older than a day; then records the size.
func (t *proxySharedTier) gc(ctx context.Context) error {
	gen := t.generation()
	if g, err := t.readGeneration(ctx); err == nil {
		gen = g
		t.adoptGeneration(g)
	}
	current := t.refsPrefix() + gen + "/"

	// 1. Refs: old generations go; current ones are read to learn expiry and content.
	var stale, live []string
	if err := t.store.List(ctx, t.refsPrefix(), func(key string, _ int64) error {
		if strings.HasPrefix(key, current) {
			live = append(live, key)
		} else {
			stale = append(stale, key)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("list refs: %w", err)
	}
	t.deleteAll(ctx, stale)

	refs := t.readRefs(ctx, live)
	now := time.Now()
	var expired []string
	kept := refs[:0]
	for _, r := range refs {
		if now.After(r.entry.ExpiresAt.Add(t.staleGrace)) {
			expired = append(expired, r.key)
			continue
		}
		kept = append(kept, r)
	}
	t.deleteAll(ctx, expired)
	refs = kept

	// 2. Content: sizes and reference counts.
	objects := map[string]int64{}
	if err := t.store.List(ctx, t.objectsPrefix(), func(key string, size int64) error {
		objects[key] = size
		return nil
	}); err != nil {
		return fmt.Errorf("list objects: %w", err)
	}
	users := map[string]int{}
	for _, r := range refs {
		users[t.objectKey(r.entry.Object)]++
	}
	var total int64
	for key, size := range objects {
		if users[key] > 0 {
			total += size
		}
	}

	// 3. Size cap: drop the oldest fetched entries first.
	if t.cfg.MaxBytes > 0 && total > t.cfg.MaxBytes {
		sort.Slice(refs, func(i, j int) bool { return refs[i].entry.FetchedAt.Before(refs[j].entry.FetchedAt) })
		var evict []string
		n := 0
		for _, r := range refs {
			if total <= t.cfg.MaxBytes {
				break
			}
			evict = append(evict, r.key)
			okey := t.objectKey(r.entry.Object)
			if users[okey]--; users[okey] == 0 {
				total -= objects[okey]
			}
			n++
		}
		t.deleteAll(ctx, evict)
		refs = refs[n:]
		sharedCount("gc", "evicted")
	}

	// 4. Unreferenced content, deleted on the second pass that finds it unused
	//    (an upload writes content before its ref, so new content is spared).
	var orphans []string
	next := map[string]bool{}
	for key := range objects {
		if users[key] > 0 {
			continue
		}
		if t.gcCandidates[key] {
			orphans = append(orphans, key)
		} else {
			next[key] = true
		}
	}
	t.deleteAll(ctx, orphans)
	t.gcCandidates = next

	// 5. Old invalidation events.
	cutoff := now.Add(-sharedEventRetention).UnixNano()
	var oldEvents []string
	_ = t.store.List(ctx, t.eventsPrefix(), func(key string, _ int64) error {
		name := strings.TrimPrefix(key, t.eventsPrefix())
		if i := strings.IndexByte(name, '-'); i > 0 {
			if ts, err := strconv.ParseInt(name[:i], 10, 64); err == nil && ts < cutoff {
				oldEvents = append(oldEvents, key)
			}
		}
		return nil
	})
	t.deleteAll(ctx, oldEvents)

	// 6. Usage, for every replica's admin screen and metrics.
	inUse := 0
	for _, n := range users {
		if n > 0 {
			inUse++
		}
	}
	u := SharedCacheUsage{Generation: gen, Entries: len(refs), Objects: inUse, Bytes: total,
		MaxBytes: t.cfg.MaxBytes, MeasuredAt: now.UTC()}
	if err := t.putJSON(ctx, t.usageKey(), u); err != nil {
		return fmt.Errorf("write usage: %w", err)
	}
	u.Store = t.store.String()
	metrics.ProxySharedCacheBytes.Set(float64(total))
	t.mu.Lock()
	t.usage = &u
	t.mu.Unlock()
	slog.Info("proxy shared cache janitor pass", "component", "proxy", "entries", len(refs), "objects", inUse, "size_bytes", total,
		"removed_old_generation_refs", len(stale), "removed_expired_refs", len(expired), "removed_objects", len(orphans))
	return nil
}

func (t *proxySharedTier) readRefs(ctx context.Context, keys []string) []sharedGCRef {
	out := make([]sharedGCRef, 0, len(keys))
	var mu sync.Mutex
	sem := make(chan struct{}, sharedGCWorkers)
	var wg sync.WaitGroup
	for _, key := range keys {
		if ctx.Err() != nil {
			break
		}
		key := key
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			var ref sharedRef
			if err := t.getJSON(ctx, key, &ref, 64<<10); err != nil {
				if !errors.Is(err, storage.ErrObjectNotFound) && ctx.Err() == nil {
					// Unreadable ref: remove it so it cannot hold content forever.
					_ = t.store.Delete(ctx, key)
				}
				return
			}
			if !sha256HexRe.MatchString(ref.Entry.Object) || !t.verify(&ref) {
				_ = t.store.Delete(ctx, key)
				return
			}
			mu.Lock()
			out = append(out, sharedGCRef{key: key, entry: ref.Entry})
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func (t *proxySharedTier) deleteAll(ctx context.Context, keys []string) {
	sem := make(chan struct{}, sharedGCWorkers)
	var wg sync.WaitGroup
	for _, key := range keys {
		if ctx.Err() != nil {
			break
		}
		key := key
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			if err := t.store.Delete(ctx, key); err != nil {
				slog.Warn("proxy shared cache delete failed", "component", "proxy", "key", key, "error", err)
			}
		}()
	}
	wg.Wait()
}
