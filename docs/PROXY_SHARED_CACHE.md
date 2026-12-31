# Proxy shared cache (object-storage tier)

SecureStor's remote proxy (npm, Maven, PyPI, Helm and Docker pull-through) caches
what it downloads. The cache has two tiers:

| Tier | Where | Serves downloads | Scope |
|---|---|---|---|
| **Local** | Each API replica's disk (`PROXY_CACHE_DIR`, default `$STORAGE_PATH/proxy-cache`) | Yes, always | One replica |
| **Shared** | The object store the platform uses for blobs (S3, MinIO, Ceph RGW, R2, GCS, Azure Blob), under `proxy-cache/` | No: it fills local caches | Whole cluster |

Without the shared tier, every replica fetches every artifact from the internet
on its own, a restarted pod on an `emptyDir` starts cold, and **Flush** in
*Administration → Cache Management* only empties the replica that handled the
request. With it:

- an artifact is fetched from the upstream registry **once for the cluster**;
- new and restarted replicas fill from the bucket at LAN speed instead of the internet;
- **Flush** and **Remove from cache** reach every replica;
- when an upstream registry is down, metadata another replica cached can still be
  served (within `PROXY_STALE_GRACE`), so installs keep working.

## Request flow

```
client ──► replica ──► local disk ── hit ──► download gate (per tenant) ──► serve
                          │ miss
                          ▼
                   shared tier ── fresh ref ──► pull content, verify SHA-256 ──► local disk
                          │ miss / stale / error
                          ▼
                   upstream registry ──► verify (size, upstream digests) ──► local disk
                                                                     └──► upload to shared tier (async)
```

- One download per key per replica, however many clients ask at once.
- Uploads to the shared tier are asynchronous (bounded by
  `PROXY_SHARED_CACHE_UPLOAD_WORKERS`) and never delay the client.
- The **download gate runs for the calling tenant on every request**, whichever tier
  supplied the bytes. Sharing the cache never bypasses a tenant's vulnerability policy.

## Enabling it

It is on by default (`PROXY_SHARED_CACHE=auto`) whenever blob storage uses an
object store (`BLOB_BACKEND=s3|gcs|azure`). The tier uses the same bucket,
credentials and server-side encryption settings, under its own prefix.

Helm:

```yaml
storage:
  objectStore:
    backend: s3
    bucket: securestor-blobs
    s3: { region: eu-central-1, sse: aws:kms, kmsKeyId: alias/securestor }
proxyCache:
  shared:
    mode: auto          # or "on" to refuse to start without it
```

| Setting | Default | Meaning |
|---|---|---|
| `PROXY_SHARED_CACHE` | `auto` | `auto`: on with an object store. `on`: startup fails without one, or when it does not answer. `off`: each replica caches on its own. |
| `PROXY_SHARED_CACHE_BUCKET` | (blob bucket) | Put the tier in its own bucket on the same backend, e.g. to give it a lifecycle rule or cheaper storage class. |
| `PROXY_SHARED_CACHE_PREFIX` | `proxy-cache` | Key prefix inside the bucket (after `BLOB_PREFIX`). |
| `PROXY_SHARED_CACHE_MAX_GB` | `0` | Cap on the tier's content; the janitor removes the oldest fetched entries above it. `0`: no cap (use a lifecycle rule). |
| `PROXY_SHARED_CACHE_SYNC_INTERVAL` | `30s` | How often each replica applies flushes and removals made elsewhere. |
| `PROXY_SHARED_CACHE_GC_INTERVAL` | `6h` | How often the janitor cleans the tier. |
| `PROXY_SHARED_CACHE_UPLOAD_WORKERS` | `4` | Concurrent uploads per replica. When they fall behind, newly fetched artifacts are skipped (counted as `publish/dropped`), not queued without bound. |
| `PROXY_SHARED_CACHE_HMAC_KEY` | (none) | Sign refs; replicas reject refs whose signature does not verify. Must be the same on every replica (Helm: key `proxy-cache-hmac-key` in the Secret). |

The per-replica local cache keeps its own settings (`PROXY_CACHE_MAX_GB`,
`PROXY_ARTIFACT_TTL`, `PROXY_METADATA_TTL`, `PROXY_STALE_GRACE`).

If the object store refuses the request at startup (wrong credentials, missing
bucket, untrusted certificate), the API exits with an error, so a misconfiguration
is visible immediately. If the store does not answer, the API starts without the
tier, logs a warning, and enables the tier once the store answers. With
`PROXY_SHARED_CACHE=on` it exits in this case too. Errors **after** startup never
fail a download (see *Failure behaviour*).

## Layout in the bucket

```
<BLOB_PREFIX>/proxy-cache/
  generation                        current generation (a flush switches to a new one)
  refs/<generation>/<hh>/<hash>.json  one ref per cache key: digest, size, content type, fetch time, expiry (optionally signed)
  objects/<hh>/<sha256>             content, addressed by its SHA-256 and shared by refs
  events/<time>-<node>-<rand>.json  removals, applied by every replica
  usage.json                        size of the tier, written by the janitor
```

Hosted artifacts live under `blobs/` and chunked registry uploads under `uploads/`;
the proxy tier never touches either.

## Consistency

- Content is written **before** the ref that points to it, so a replica never sees a
  ref without content. If content disappears anyway (janitor, lifecycle rule,
  manual deletion), the ref is treated as a miss, deleted, and the artifact is
  fetched upstream again.
- Refs carry the same expiry as the local cache: `PROXY_ARTIFACT_TTL` for
  artifacts, `PROXY_METADATA_TTL` for mutable metadata (packuments, indexes,
  Docker tags). An expired ref is not used, except for metadata within
  `PROXY_STALE_GRACE` when the upstream fails; the response then carries
  `Warning: 110 - "Response is Stale"` (and `X-Cache-Source: stale` when cache
  status headers are on).
- **Flush** writes a new generation. Every ref of the old generation becomes
  invisible at once. Each replica notices within `PROXY_SHARED_CACHE_SYNC_INTERVAL`
  and empties its local disk. A replica that was down during the flush empties its
  disk when it starts. The janitor deletes the old generation's refs and content
  later, so flushing a very large cache is instant.
- **Remove from cache** deletes the ref and writes a removal event. Other replicas
  drop their local copy within one sync interval.
- Two replicas fetching the same artifact at the same moment both upload it. The
  content is identical (same digest) and the last ref written wins.

With `PROXY_CACHE_STATUS_HEADERS=true`, proxy responses carry `X-Cache-Hit` and
`X-Cache-Source` (where the bytes came from: `disk`, `shared`, `remote` or
`stale`). They are off by default because the cache is shared by tenants (see
Tenancy below); turn them on only for a single-tenant install or to
troubleshoot. Cache hits and misses are always in the per-tenant download
records and the metrics.

## Security

- **Integrity.** Content pulled from the bucket is checked against the SHA-256 in
  its ref (and its size) before it is stored or served. Tampered or truncated
  content is discarded and the artifact is fetched upstream.
- **Signed refs.** A ref names the digest, so whoever can write refs decides what is
  served. Restrict write access to the bucket (or prefix) to SecureStor's role. If
  anything else can write there, set `PROXY_SHARED_CACHE_HMAC_KEY`: unsigned or
  wrongly signed refs are rejected (counted as `lookup/rejected`) and removed by the janitor.
- **Encryption at rest** uses the store's server-side encryption (`BLOB_S3_SSE`,
  `BLOB_S3_KMS_KEY_ID`; GCS and Azure encrypt by default, with CMEK/CMK configured on
  the bucket). Proxied artifacts are public upstream content shared by all tenants,
  so they are not envelope-encrypted with tenant keys the way hosted artifacts are.
- **Tenancy.** The tier holds only upstream content, never tenant data. Each tenant's
  record of what it pulled, its scan results and its quarantines stay in the
  database, row-level isolated. The download gate decides per tenant and per request.
- **Cross-tenant side channel (accepted).** Because the cache is shared, an
  artifact another tenant already pulled is served faster than one fetched
  upstream, so a tenant who times its requests can guess what others use.
  Responses do not say whether they were a hit (`PROXY_CACHE_STATUS_HEADERS` is
  off), which removes the direct signal, but not the timing. Upstreams are fixed
  public registries without credentials, so no tenant can place content in the
  cache for another or read another's private packages through it. Removing an
  item from the cache evicts the shared copy for every tenant; they fetch and
  check it again on next use.
- **Credentials** come from the platform chain (IRSA / EKS Pod Identity, GKE Workload
  Identity, Azure Workload Identity), exactly as for blob storage.

Minimal S3 permissions for the prefix: `s3:GetObject`, `s3:PutObject`,
`s3:DeleteObject` on `arn:aws:s3:::<bucket>/<prefix>proxy-cache/*` and
`s3:ListBucket` with condition `s3:prefix` = `<prefix>proxy-cache/*`. If you use
`aws:kms`, also `kms:GenerateDataKey` and `kms:Decrypt` on the key.

## Sizing and retention

Two mechanisms bound the tier. Use either or both:

1. **The janitor** runs on one replica at a time (leader election, job
   `proxy-shared-cache-gc`, see the `securestor_leader` metric). Each pass:
   - deletes refs of old generations;
   - deletes refs expired beyond `PROXY_STALE_GRACE`;
   - deletes the oldest fetched refs above `PROXY_SHARED_CACHE_MAX_GB`;
   - deletes content no ref has used for two consecutive passes (so content whose
     upload is still in progress is never removed);
   - deletes removal events older than 24 hours;
   - writes `usage.json`, which every replica's admin screen shows.

   It reads every ref on each pass (16 at a time). For very large caches
   (hundreds of thousands of entries), raise `PROXY_SHARED_CACHE_GC_INTERVAL`
   and rely on a lifecycle rule for size.

2. **A bucket lifecycle rule** (recommended for large caches; free and runs in the
   store). For example, on S3 with a dedicated bucket or prefix:

   ```json
   {
     "Rules": [
       { "ID": "proxy-cache-content", "Status": "Enabled",
         "Filter": { "Prefix": "proxy-cache/objects/" }, "Expiration": { "Days": 30 } },
       { "ID": "proxy-cache-refs", "Status": "Enabled",
         "Filter": { "Prefix": "proxy-cache/refs/" }, "Expiration": { "Days": 30 } },
       { "ID": "proxy-cache-events", "Status": "Enabled",
         "Filter": { "Prefix": "proxy-cache/events/" }, "Expiration": { "Days": 2 } }
     ]
   }
   ```

   Expiry is by age since upload, not by last use, so a popular artifact is
   occasionally fetched upstream again after its content expires. That is safe: a
   ref whose content is gone is a miss. Do not expire `generation` or `usage.json`.
   Use a cheaper storage class only if its first-byte latency is acceptable
   (not Glacier).

## Failure behaviour

| Situation | Effect |
|---|---|
| Bucket slow or unreachable | Lookups time out after 10 s and the request goes upstream. After 5 consecutive errors the tier is bypassed for 30 s (`breaker/open`), so requests do not each wait. Downloads keep working from local disk and upstream. |
| Bucket unreachable at startup (`auto`) | The tier is bypassed, and tried again after 5 s, then less often, up to once a minute. Entries removed on this replica in the meantime are removed from the tier before it is used; if the replica restarts first, remove them again. A flush fails until the bucket answers. |
| Upload fails | Logged and counted (`publish/error`). The artifact stays in this replica's cache; another replica uploads it when it fetches it. |
| Upload queue full | Skipped and counted (`publish/dropped`). |
| Content corrupt or tampered | Rejected by the digest check (`pull/error`), refetched upstream. |
| Ref unsigned or wrongly signed (with HMAC) | Rejected (`lookup/rejected`), refetched upstream, and the janitor deletes the ref. |
| Upstream down, metadata in shared tier but expired | Served stale within `PROXY_STALE_GRACE`, with a `Warning` header. |
| Upstream down, artifact not cached anywhere | 502, as without the tier. |
| Replica down during a flush | Empties its disk when it starts (generation mismatch), or once the bucket answers. |
| Janitor replica dies | Another replica takes the job over (advisory lock released with its DB session). |

## Monitoring

| Metric | Meaning |
|---|---|
| `securestor_proxy_shared_cache_total{op,outcome}` | `lookup`: hit, miss, stale, error, rejected, bypassed. `pull`: ok, error. `publish`: ok, error, dropped, bypassed. `invalidate`/`purge`/`sync`/`gc`: ok, error (gc also evicted). `breaker`: open. |
| `securestor_proxy_shared_cache_bytes` | Size of the tier at the janitor's last pass. |
| `securestor_leader{job="proxy-shared-cache-gc"}` | 1 on the replica running the janitor. |

Useful alerts: a sustained `lookup/error` or `breaker/open` rate (bucket problems);
`lookup/rejected` above zero (refs not written by SecureStor); `publish/dropped`
growing (raise `PROXY_SHARED_CACHE_UPLOAD_WORKERS`).

Cluster-wide upstream savings: `lookup/hit` ÷ (`lookup/hit` + `lookup/miss`) is
the share of local misses that the shared tier answered without going to the internet.

*Administration → Cache Management* (platform admins) shows both tiers: the
local cache of the replica that served the page and the shared tier
(`usage.json`). The **In cache** column counts an item as cached when either tier holds it.

## Limitations

- npm and PyPI integrity hints (the digests a packument or simple index declares
  for each file) stay on the replica that fetched the metadata. A tarball that
  replica B fetches upstream, before any replica has put it in the shared tier, is
  verified against a hint only if B fetched the metadata itself. Content served
  from the shared tier was verified by the replica that uploaded it.
- The size cap evicts by fetch time, not last use: refs are not rewritten on every hit.
- Removals and flushes reach other replicas within one sync interval, not instantly.
