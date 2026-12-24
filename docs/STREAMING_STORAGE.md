# Streaming storage

Artifacts of any size flow through SecureStor without being held in memory.
Uploads are hashed, encrypted and erasure coded as they arrive. Downloads are
reconstructed and decrypted as they are sent, and any byte range can be served
(HTTP `Range`), including resumed `docker pull`s of encrypted layers.

Memory per transfer is fixed by the layout, not the file size:

| Path | Memory per stream (measured, default settings) |
|---|---|
| Upload, erasure coded (6+3) | ~3 MiB for a 96 MiB blob |
| Download, erasure coded | ~0.6 MiB |
| Upload + download, encrypted | ~2.2 MiB / ~0.7 MiB for 64 MiB |
| Docker push / pull, encrypted, 6+3 | ~3.2 MiB / ~0.8 MiB for a 48 MiB layer |

These figures are bytes allocated during the whole transfer, measured by the
tests (`TestStripedMemoryIsBounded`, `TestEncryptedStreamingMemory`,
`TestLargeEncryptedLayerStreamsThroughErasureStore`). Before this change every
upload and download held the whole artifact in memory several times over, and
all uploads on a server queued behind one lock.

## Request path

```
upload:   client → spool file (hosted uploads) → SHA-256 → AES-256-GCM-STREAM → Reed-Solomon stripes → shard files
download: shard files → verify + rebuild stripe → decrypt segment → client (Range supported)
```

- **Hosted uploads** (`POST /api/v1/artifacts/upload`): the multipart parser
  keeps 1 MiB in memory and spools the file to `$TMPDIR`; the request body is
  capped at 10 GB. The Helm chart sets `TMPDIR=/app/storage/temp`, on the
  storage volume, so large uploads do not fill the pod's ephemeral disk. With
  Docker Compose `/tmp` is the container's own disk.
- **Docker pushes** are staged under `<STORAGE_PATH>/registry-uploads`, then
  hashed and streamed into storage. Nothing is stored under a digest the
  content does not match.
- **PyPI uploads** are spooled like hosted uploads and checked against
  `sha256_digest` before they are stored.
- **npm publish** sends the tarball base64-encoded inside a JSON document. That
  document is read into memory, as the protocol requires; it is capped by
  `REGISTRY_MAX_BLOB_MB`. npm tarball downloads stream.
- **Scans** stream the plaintext straight into a 0600 temporary file for the
  scanners. Docker images are written as an OCI image-layout tar one layer at a
  time. The file is overwritten in 1 MiB chunks and deleted after the scan.
- **Replication** streams each replica from the stored blob. Objects over 256
  MiB go to S3/MinIO as multipart uploads in 128 MiB parts, so they are no
  longer limited by the 5 GiB single-PUT limit.

## Erasure-coded format (format 2, striped)

A blob is cut into stripes of `DataShards × BlockSize` bytes (256 KiB blocks by
default). Each stripe is Reed-Solomon encoded into `DataShards + ParityShards`
blocks, and block *i* of every stripe is appended to shard file *i* with its
SHA-256:

```
<root>/<tenant>/<repo>/<id>/shard-<i>-<generation>.ec  = [block][sha256] [block][sha256] ...
<root>/<tenant>/<repo>/<id>/metadata.json              (primary, plus a copy on every shard volume)
```

- **Healthy reads touch only the data shards.** Data blocks are stored as-is,
  so no decoding is needed.
- **A missing or corrupt block** (its SHA-256 fails) is rebuilt for that stripe
  from any `DataShards` good blocks. The read continues and a warning names the
  shard. If fewer good blocks remain, the read fails rather than return bad data.
- **A read from start to end also re-checks the whole-blob SHA-256**, as a
  second, independent check.
- **Atomic replace:** each upload writes a new *generation* of shard files and
  then switches `metadata.json` (written and synced to a temporary file, then
  renamed). A failed or cancelled upload leaves the previous version intact.
  Readers always see one complete version.
- **Locking is per blob** and held only while the metadata switches or shard
  files open, never while data streams. Uploads of different artifacts run in
  parallel.
- **Durability:** shard files are `fsync`ed before the metadata points at them.
- **Blob keys are validated,** so names with `..` or absolute paths cannot
  escape the storage roots.

`VerifyIntegrity` checks every block of every shard and returns the shards that
are missing, truncated or corrupt.

## Encryption format (`AES-256-GCM-STREAM`)

Envelope encryption as before: each artifact has its own random 256-bit data
key, wrapped by the KMS key and stored with the artifact. The content is sealed
in 64 KiB segments, following the segmented-AEAD design of Tink's streaming
AEAD and of age:

```
nonce(i) = 7-byte random prefix || uint32 BE(i) || last-segment flag
segment  = AES-256-GCM(plaintext[i*64K : (i+1)*64K], AAD = tenant ID) + 16-byte tag
```

- **Reordered, swapped or modified segments fail authentication,** because the
  segment index is in the nonce.
- **Truncation is detected:** the final segment carries the last flag.
- **Ciphertext from another artifact or tenant does not open:** each artifact
  has its own key, and the tenant ID is the associated data.
- **Any range can be decrypted** by reading only the segments it covers.
- Hosted artifacts record the algorithm, wrapped key, nonce prefix, segment size
  and plaintext size on the artifact row (`encryption_metadata`).
- Registry blobs keep a 1 KiB header (`SSREG2`) in front of the ciphertext.
  Sizes for `HEAD` requests are derived from the header without any KMS call.

## Compatibility

No migration is needed.

| Stored by an earlier release | Behaviour now |
|---|---|
| Whole-blob erasure-coded artifacts (`shard-N.bin`) | Read as before (decoded in memory); converted to the striped format when the artifact is re-uploaded |
| Artifacts encrypted with whole-file AES-256-GCM | Decrypted in memory, up to 2 GiB; re-upload larger ones |
| Registry blobs sealed as `SSREG1` | Decrypted in memory, up to 2 GiB |
| Plaintext registry blobs from before encryption was enabled | Served as before |

The old `EncryptStream`/`DecryptStream` helpers used unauthenticated AES-CTR and
were never called; they have been removed.

## Settings

| Setting | Default | |
|---|---|---|
| `ERASURE_DATA_SHARDS`, `ERASURE_PARITY_SHARDS` | 6, 3 | Memory per upload is (data+parity) × 256 KiB: 2.25 MiB for 6+3, 6 MiB for 16+8 |
| `ERASURE_SHARD_PATHS` | | One directory per disk; see the erasure coding notes in `.env.example` |
| `TMPDIR` | `/tmp` | Where hosted and PyPI uploads are spooled; needs room for the largest concurrent uploads |
| `REGISTRY_MAX_BLOB_MB` | 1024 | Largest registry upload; limited by disk, not memory |

## Not yet streaming

- **npm publish** bodies, as described above (protocol limit).
- **Chunk staging** for the chunked upload API (not currently routed). Chunks
  are bounded in size, and each is read into memory once. Chunks are stored
  unencrypted until they are assembled; the assembled artifact is encrypted.
- **Archive safety checks** on hosted uploads (zip-bomb validation) copy the
  file to a second temporary file before it is stored.
