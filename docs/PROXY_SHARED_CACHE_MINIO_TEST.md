# Testing the proxy shared cache with MinIO

Two independent tests. Part 1 is quick: it runs the shared tier's code against
a real MinIO through the real S3 client. Part 2 runs the whole product with two
API instances, to see the behaviour a customer sees.

Background: [PROXY_SHARED_CACHE.md](PROXY_SHARED_CACHE.md).

Requirements: Docker (with access to the Docker daemon), Go 1.26+ for Part 1,
and the compose bundle from [LOCAL.md](../LOCAL.md) for Part 2.

---

## Part 1: component test against MinIO (about 10 minutes)

### 1.1 Start MinIO

```bash
docker run -d --name ss-minio -p 127.0.0.1:9000:9000 -p 127.0.0.1:9001:9001 -e MINIO_ROOT_USER=minioadmin -e MINIO_ROOT_PASSWORD=minioadmin123 minio/minio server /data --console-address :9001
```

Create the bucket:

```bash
docker run --rm --network host --entrypoint sh minio/mc -c "mc alias set local http://127.0.0.1:9000 minioadmin minioadmin123 && mc mb -p local/securestor-test"
```

The MinIO console is at <http://127.0.0.1:9001> (user `minioadmin`, password `minioadmin123`).

### 1.2 Add the test file

Create `internal/handlers/proxy_shared_cache_minio_test.go` with the content below.
The `minio` build tag keeps it out of normal test runs. It reuses the helpers in
`proxy_shared_cache_test.go`: several "replicas" (proxy handlers, each with its
own disk) share one bucket, and a local HTTP server plays the upstream registry.

```go
//go:build minio

package handlers

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/securestor/securestor/internal/storage"
)

// minioStore connects to MinIO with the real S3 client, under a prefix unique
// to this run, and deletes everything under it when the test ends.
func minioStore(t *testing.T) storage.ObjectStore {
	t.Helper()
	endpoint := os.Getenv("MINIO_ENDPOINT")
	if endpoint == "" {
		t.Skip("set MINIO_ENDPOINT (and AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY)")
	}
	bucket := os.Getenv("MINIO_BUCKET")
	if bucket == "" {
		bucket = "securestor-test"
	}
	ctx := context.Background()
	s, err := storage.NewObjectStore(ctx, storage.ObjectStoreConfig{
		Backend: "s3", Bucket: bucket, Region: "us-east-1", Endpoint: endpoint, ForcePathStyle: true,
		Prefix: "it-" + strconv.FormatInt(time.Now().UnixNano(), 36),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("object store: %s", s)
	t.Cleanup(func() {
		var keys []string
		_ = s.List(ctx, "", func(k string, _ int64) error { keys = append(keys, k); return nil })
		for _, k := range keys {
			_ = s.Delete(ctx, k)
		}
	})
	return s
}

func TestMinIOSharedCacheEndToEnd(t *testing.T) {
	store, up, ctx := minioStore(t), newSharedUpstream(t), context.Background()
	a, ra := newSharedReplica(t, store, up, sharedTestConfig())
	b, rb := newSharedReplica(t, store, up, sharedTestConfig())

	t.Run("one upstream download for the cluster", func(t *testing.T) {
		if w := fetchVia(t, ra, "/api/v1/proxy/maven/lib.jar", nil); w.Header().Get("X-Cache-Source") != "remote" {
			t.Fatalf("A source = %q", w.Header().Get("X-Cache-Source"))
		}
		waitPublished(t, a, "maven:lib.jar")
		w := fetchVia(t, rb, "/api/v1/proxy/maven/lib.jar", nil)
		if w.Header().Get("X-Cache-Source") != "shared" || w.Body.String() != "jar-content-lib" {
			t.Fatalf("B source %q body %q", w.Header().Get("X-Cache-Source"), w.Body.String())
		}
		if n := up.hits.Load(); n != 1 {
			t.Fatalf("upstream hits = %d, want 1", n)
		}
	})

	t.Run("tampered content is rejected", func(t *testing.T) {
		obj, _ := a.CachedObject("maven:lib.jar")
		key := a.shared.objectKey(obj.SHA256)
		if err := store.Put(ctx, key, strings.NewReader("jar-content-LIB")); err != nil {
			t.Fatal(err)
		}
		_, rc := newSharedReplica(t, store, up, sharedTestConfig())
		w := fetchVia(t, rc, "/api/v1/proxy/maven/lib.jar", nil)
		if w.Header().Get("X-Cache-Source") != "remote" || w.Body.String() != "jar-content-lib" {
			t.Fatalf("tampered content used: source %q body %q", w.Header().Get("X-Cache-Source"), w.Body.String())
		}
		_ = store.Delete(ctx, key) // leave no bad content for the next steps
	})

	t.Run("removal reaches other replicas", func(t *testing.T) {
		a.InvalidateCacheKey("maven:lib.jar")
		if err := b.shared.applyEvents(ctx); err != nil {
			t.Fatal(err)
		}
		if _, ok := b.store.lookup("maven:lib.jar"); ok || a.InCache(ctx, "maven:lib.jar") {
			t.Fatal("entry still cached after removal")
		}
	})

	t.Run("flush reaches other replicas", func(t *testing.T) {
		fetchVia(t, ra, "/api/v1/proxy/maven/lib.jar", nil)
		waitPublished(t, a, "maven:lib.jar")
		fetchVia(t, rb, "/api/v1/proxy/maven/other.jar", nil)
		waitPublished(t, b, "maven:other.jar")
		if err := a.PurgeCache(); err != nil {
			t.Fatal(err)
		}
		gen, err := b.shared.readGeneration(ctx)
		if err != nil {
			t.Fatal(err)
		}
		b.shared.adoptGeneration(gen)
		if a.InCache(ctx, "maven:lib.jar") || b.InCache(ctx, "maven:other.jar") {
			t.Fatal("entries visible after flush")
		}
	})

	t.Run("janitor cleans and measures", func(t *testing.T) {
		fetchVia(t, ra, "/api/v1/proxy/maven/lib.jar", nil)
		waitPublished(t, a, "maven:lib.jar")
		a.shared.gcCandidates = map[string]bool{}
		for i := 0; i < 2; i++ { // content is removed on the second pass that finds it unused
			if err := a.shared.gc(ctx); err != nil {
				t.Fatal(err)
			}
		}
		current := a.shared.refsPrefix() + a.shared.generation() + "/"
		var refs, objects int
		_ = store.List(ctx, a.shared.refsPrefix(), func(k string, _ int64) error {
			if !strings.HasPrefix(k, current) {
				t.Errorf("old-generation ref left: %s", k)
			}
			refs++
			return nil
		})
		_ = store.List(ctx, a.shared.objectsPrefix(), func(string, int64) error { objects++; return nil })
		if u := a.shared.Usage(); refs != 1 || objects != 1 || u.Entries != 1 || u.Bytes != int64(len("jar-content-lib")) {
			t.Fatalf("refs %d objects %d usage %+v", refs, objects, u)
		}
	})
}
```

### 1.3 Run it

```bash
cd /path/to/securestor && MINIO_ENDPOINT=http://127.0.0.1:9000 MINIO_BUCKET=securestor-test AWS_ACCESS_KEY_ID=minioadmin AWS_SECRET_ACCESS_KEY=minioadmin123 AWS_REGION=us-east-1 go test -tags minio ./internal/handlers -run TestMinIOSharedCacheEndToEnd -count=1 -v
```

Expected:

```
--- PASS: TestMinIOSharedCacheEndToEnd
    --- PASS: .../one_upstream_download_for_the_cluster
    --- PASS: .../tampered_content_is_rejected
    --- PASS: .../removal_reaches_other_replicas
    --- PASS: .../flush_reaches_other_replicas
    --- PASS: .../janitor_cleans_and_measures
```

To look at the layout while a test runs, put a `time.Sleep(time.Minute)` before
the end of a sub-test and list the bucket. (The test deletes its prefix when it finishes.)

```bash
docker run --rm --network host --entrypoint sh minio/mc -c "mc alias set local http://127.0.0.1:9000 minioadmin minioadmin123 >/dev/null && mc ls -r local/securestor-test"
```

You should see `it-<run>/proxy-cache/generation`, `refs/<generation>/..`,
`objects/..` and, after the removal step, `events/..`.

### 1.4 Clean up

```bash
docker rm -f ss-minio
```

Keep the test file if you want to run it again; the build tag keeps it out of
`go test ./...`.

---

## Part 2: whole product, two API instances, MinIO (about 45 minutes)

This uses the compose bundle from [LOCAL.md](../LOCAL.md). Do its steps 1 to 4
(build images, package, `init.sh`, `.env`, mock encryption), but do **not**
start it yet.

Each API instance gets its own local proxy cache volume, as separate pods would,
and both share MinIO. Both are published on localhost so you can call each one
directly.

### 2.1 Add MinIO and a second API instance

In the bundle folder, **replace** `compose.override.yaml` from LOCAL.md step 4 with:

```yaml
x-shared-cache-env: &shared-cache-env
  ENVIRONMENT: development
  ENCRYPTION_MODE: mock
  BLOB_BACKEND: s3
  BLOB_BUCKET: securestor
  BLOB_S3_ENDPOINT: http://minio:9000
  BLOB_S3_REGION: us-east-1
  BLOB_S3_FORCE_PATH_STYLE: "true"
  BLOB_S3_SSE: ""
  AWS_ACCESS_KEY_ID: minioadmin
  AWS_SECRET_ACCESS_KEY: minioadmin123
  AWS_REGION: us-east-1
  PROXY_SHARED_CACHE: "on"
  PROXY_SHARED_CACHE_SYNC_INTERVAL: 10s
  PROXY_SHARED_CACHE_GC_INTERVAL: 5m
  PROXY_CACHE_DIR: /app/proxy-local

services:
  minio:
    image: minio/minio
    command: server /data --console-address :9001
    environment:
      MINIO_ROOT_USER: minioadmin
      MINIO_ROOT_PASSWORD: minioadmin123
    ports: ["127.0.0.1:9000:9000", "127.0.0.1:9001:9001"]
    volumes: [minio_data:/data]
    networks: [edge, backend]
    healthcheck:
      test: ["CMD", "mc", "ready", "local"]
      interval: 5s
      retries: 20

  minio-init:
    image: minio/mc
    depends_on: { minio: { condition: service_healthy } }
    entrypoint: ["sh", "-c", "mc alias set local http://minio:9000 minioadmin minioadmin123 && mc mb -p local/securestor"]
    networks: [backend]

  api:
    environment: *shared-cache-env
    ports: ["127.0.0.1:18080:8080"]
    volumes: [proxy_a:/app/proxy-local]
    depends_on:
      minio-init: { condition: service_completed_successfully }

  api2:
    extends: { file: compose.yaml, service: api }
    environment: *shared-cache-env
    ports: ["127.0.0.1:18081:8080"]
    volumes: [proxy_b:/app/proxy-local]
    depends_on:
      postgres: { condition: service_healthy }
      redis: { condition: service_healthy }
      minio-init: { condition: service_completed_successfully }

volumes:
  minio_data:
  proxy_a:
  proxy_b:
```

**Do not ship this file to a real site** (mock encryption, MinIO root credentials).

Check it:

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test && sudo docker compose config --services
```

The output should list `api`, `api2`, `minio` and `minio-init` among the services.

### 2.2 Start

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test && sudo docker compose up -d && sudo docker compose ps
```

Wait until `api` and `api2` are `healthy`. Both must log that the tier is on:

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test && sudo docker compose logs api api2 | grep -i "proxy shared cache"
```

Expect `proxy shared cache enabled` once per instance, with `store=s3://securestor/`.
If an instance exits with `failed to enable the proxy shared cache`, MinIO or the
bucket is not reachable; check `sudo docker compose logs minio minio-init`.

### 2.3 Get an API key

Sign in at <https://localhost:8443> (LOCAL.md step 5), create an API key in the
UI (API Keys), and export it:

```bash
export SS_KEY='paste-the-key-here'
```

If the proxy calls below return 401 or 403, add `-H "X-Tenant-Slug: <your tenant slug>"`.

### 2.4 One download for the cluster

Fetch an npm tarball through instance A, then through instance B:

```bash
curl -s -o /dev/null -D - -H "X-API-Key: $SS_KEY" http://127.0.0.1:18080/api/v1/proxy/npm/lodash/-/lodash-4.17.21.tgz | grep -iE "^HTTP|x-cache-source|x-checksum-sha256"
```

Expected: `HTTP/1.1 200` and `X-Cache-Source: remote`. Wait two seconds for the
background upload, then:

```bash
curl -s -o /dev/null -D - -H "X-API-Key: $SS_KEY" http://127.0.0.1:18081/api/v1/proxy/npm/lodash/-/lodash-4.17.21.tgz | grep -iE "^HTTP|x-cache-source|x-checksum-sha256"
```

Expected: `X-Cache-Source: shared`, with the **same** `X-Checksum-Sha256` as on A.
Repeat on B: now `X-Cache-Source: disk`.

Look at the bucket:

```bash
docker run --rm --network host --entrypoint sh minio/mc -c "mc alias set local http://127.0.0.1:9000 minioadmin minioadmin123 >/dev/null && mc ls -r local/securestor/proxy-cache"
```

Expected: `generation`, one ref under `refs/g-…/`, one object under `objects/`.

### 2.5 An empty replica fills from the bucket

Simulate a new pod for B (empty local cache):

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test && sudo docker compose rm -sf api2 && sudo docker volume rm "$(basename "$PWD")_proxy_b" && sudo docker compose up -d api2
```

When `api2` is healthy, repeat the request on port 18081. Expected:
`X-Cache-Source: shared` (not `remote`).

### 2.6 Flush reaches every instance

As the platform admin, open *Administration → Cache Management* and click
**Flush Proxy Cache**. The page shows a *Shared Proxy Cache* card next to
*Proxy Cache (this replica)*.

Within 10 seconds (the sync interval set above), B logs that its cache was cleared:

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test && sudo docker compose logs --since 2m api2 | grep -i "local cache cleared"
```

Request the tarball on B: expected `X-Cache-Source: remote`, because the
flushed entry is gone everywhere. The bucket now has a new `generation`; the
janitor removes the old refs and content within `PROXY_SHARED_CACHE_GC_INTERVAL`
(5 minutes here). Its pass is logged by whichever instance leads the job:

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test && sudo docker compose logs --since 10m api api2 | grep -i "janitor pass"
```

### 2.7 Removing one item reaches every instance

Fetch the tarball on A and then on B, so both hold it. In *Cache Management*,
remove the lodash row (trash icon, platform admins). Within 10 seconds, request it
on B: expected `X-Cache-Source: remote`.

### 2.8 Bucket outage does not break downloads

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test && sudo docker compose stop minio
```

Request a tarball that neither instance has fetched yet, e.g.
`/api/v1/proxy/npm/ms/-/ms-2.1.3.tgz`, on A and B a few times. Expected:
`200` each time (`X-Cache-Source: remote`, then `disk`). After a few failures the
logs show `proxy shared cache bypassed after repeated errors`.

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test && sudo docker compose start minio
```

### 2.9 Metrics

```bash
curl -s http://127.0.0.1:18081/metrics | grep -E "securestor_proxy_shared_cache|securestor_leader"
```

Expected series: `securestor_proxy_shared_cache_total{op="lookup",outcome="hit"}`
and similar, `securestor_proxy_shared_cache_bytes`, and
`securestor_leader{job="proxy-shared-cache-gc"} 1` on exactly one of the two
instances. If `/metrics` answers 401, set `METRICS_TOKEN` in `.env` and pass it
as `-H "Authorization: Bearer <token>"`.

### 2.10 Optional: signed refs

Add `PROXY_SHARED_CACHE_HMAC_KEY: test-secret` to the `x-shared-cache-env` block
and run `sudo docker compose up -d`. Existing unsigned refs are now rejected:
the next request is `remote` and is uploaded again, signed. Setting a different
key on only one instance makes it reject the other's refs
(`securestor_proxy_shared_cache_total{op="lookup",outcome="rejected"}` grows).

### 2.11 Clean up

**This deletes the test's data volumes, including MinIO's.**

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test && sudo docker compose down -v
```

---

## Results checklist

| Check | Expected |
|---|---|
| Component test (Part 1) | All five sub-tests pass |
| Second instance, first request | `X-Cache-Source: shared`, same SHA-256 as the first instance |
| Empty instance after restart | `shared`, not `remote` |
| Flush | Other instance clears its disk within the sync interval; next request `remote` |
| Remove one item | Other instance refetches within the sync interval |
| MinIO stopped | Downloads keep working; breaker message in the logs |
| Metrics | Shared cache counters present; janitor leader on exactly one instance |
