# Testing cloud storage locally

SecureStor can keep blobs in Amazon S3 (or an S3-compatible store), Google Cloud
Storage or Azure Blob Storage. You can try all three on your own machine with
free emulators, without a cloud account.

| Cloud | Emulator | Automated driver test |
|---|---|---|
| S3 | [Versity S3 Gateway](https://github.com/versity/versitygw), or MinIO | `TestS3StoreMeetsTheContract`, runs in CI |
| GCS | [fake-gcs-server](https://github.com/fsouza/fake-gcs-server) | None yet |
| Azure Blob | [Azurite](https://github.com/Azure/Azurite) | None yet |

For each cloud: start the emulator, create a bucket, then give the API the
settings shown. The settings are described in
[production hardening](production-hardening.md).

The settings below assume that the API runs directly on your machine. If it runs
in Docker, see [Restart the API](#3-restart-the-api).

You can also connect S3 without `BLOB_*` settings, in **Platform Admin → Storage**.
Leave `BLOB_BACKEND` unset, start the emulator, and enter its bucket, endpoint and
keys there. Saving keys needs `ENCRYPTION_MODE=local` or a cloud key service, not
`mock`. See [storage zones](production-hardening.md#storage-zones).
The emulators for GCS and Azure need the settings below.

## S3

A bucket is a folder in the gateway's data directory:

```bash
mkdir -p ~/emu/s3/securestor-test
```

```bash
docker run -d --name s3 -p 127.0.0.1:9000:9000 \
  -e ROOT_ACCESS_KEY=s3test -e ROOT_SECRET_KEY=s3test-secret \
  -v ~/emu/s3:/data \
  versity/versitygw:v1.12.0 --port :9000 posix /data
```

Run the driver test:

```bash
TEST_S3_ENDPOINT=http://localhost:9000 TEST_S3_BUCKET=securestor-test \
AWS_ACCESS_KEY_ID=s3test AWS_SECRET_ACCESS_KEY=s3test-secret \
  go test ./internal/storage -run S3 -v
```

API settings:

```ini
BLOB_BACKEND=s3
BLOB_BUCKET=securestor-test
BLOB_S3_REGION=us-east-1
BLOB_S3_ENDPOINT=http://localhost:9000
BLOB_S3_FORCE_PATH_STYLE=true
AWS_ACCESS_KEY_ID=s3test
AWS_SECRET_ACCESS_KEY=s3test-secret
```

For MinIO with two API instances in Docker Compose, see
[Testing the proxy shared cache with MinIO](PROXY_SHARED_CACHE_MINIO_TEST.md).

## Google Cloud Storage

This emulator keeps objects in memory, so they are lost when it stops:

```bash
docker run -d --name gcs -p 127.0.0.1:4443:4443 fsouza/fake-gcs-server \
  -scheme http -port 4443 -public-host localhost:4443 -backend memory
```

Create the bucket:

```bash
curl -X POST -H 'Content-Type: application/json' \
  -d '{"name":"securestor-test"}' \
  'http://localhost:4443/storage/v1/b?project=test'
```

API settings:

```ini
BLOB_BACKEND=gcs
BLOB_BUCKET=securestor-test
STORAGE_EMULATOR_HOST=localhost:4443
```

The Google client library reads `STORAGE_EMULATOR_HOST` and then needs no
credentials. Never set it in production.

## Azure Blob Storage

```bash
docker run -d --name azurite -p 127.0.0.1:10000:10000 \
  mcr.microsoft.com/azure-storage/azurite \
  azurite-blob --blobHost 0.0.0.0 --skipApiVersionCheck
```

Create the container with the Azure CLI (or Azure Storage Explorer):

```bash
az storage container create -n securestor-test \
  --connection-string "UseDevelopmentStorage=true"
```

API settings:

```ini
BLOB_BACKEND=azure
BLOB_BUCKET=securestor-test
BLOB_AZURE_CONNECTION_STRING=DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;
```

The account name and key are Azurite's published defaults, not a secret.
`BLOB_AZURE_CONNECTION_STRING` is for development only; in production use
`BLOB_AZURE_ACCOUNT_URL` with a managed identity.

## Try a storage zone

This needs no settings on the server and leaves the main storage alone. The
server needs `ENCRYPTION_MODE=local` or `aws`; with `mock` the page refuses.

1. Start the S3 emulator as described above.
2. Sign in as a platform administrator and open **Platform Admin → Storage → Add a zone**.
3. Choose **Other S3-compatible storage**, and enter the endpoint, bucket and keys
   from the S3 section above. With Docker Compose, use the emulator's container name
   as the host.
4. Create a repository, choose the zone under "Where are the files kept?", and
   upload a file. In the emulator's folder it has a random name and is not readable.
5. Open the repository's tab **Storage** and move it to **Default**.

## Use the settings in the application

Use a test installation: changing `BLOB_BACKEND` does not move existing
artifacts, so they cannot be downloaded while the emulator is in use. To move
blobs, use `cmd/blobcopy`, described in
[production hardening](production-hardening.md).

### 1. Check that the emulator is running

`s3`, `gcs` or `azurite` should be listed:

```bash
docker ps
```

### 2. Add the settings

Paste one settings block from above at the end of `.env` in the project folder.
Use one block at a time.

### 3. Restart the API

**Directly on your machine:** keep the settings as they are, stop the API and
start it again:

```bash
go run ./cmd/api
```

**With Docker Compose:** inside a container, `localhost` is the container itself,
so use the emulator's container name in `.env`:

| Cloud | Setting |
|---|---|
| S3 | `BLOB_S3_ENDPOINT=http://s3:9000` |
| GCS | `STORAGE_EMULATOR_HOST=gcs:4443`, and start the emulator with `-public-host gcs:4443` |
| Azure | `BlobEndpoint=http://azurite:10000/devstoreaccount1;` in the connection string |

Connect the emulator (here `s3`) to the application's network. It is normally
called `securestor_default`; `docker network ls` shows the name if it differs:

```bash
docker network connect securestor_default s3
```

Recreate the API so that it reads the new `.env`:

```bash
docker compose --env-file .env.compose -f docker-compose.yml -f docker-compose.images.yml up -d --force-recreate api
```

Leave out the two `-f` options if you build the images from source.

### 4. Check that it works

The API log should say `blob storage uses an object store`. With Compose:

```bash
docker compose --env-file .env.compose logs api | grep "object store"
```

Upload an artifact in the web interface, then check that its objects are in the
emulator. For S3:

```bash
find ~/emu/s3/securestor-test -type f
```

For GCS:

```bash
curl http://localhost:4443/storage/v1/b/securestor-test/o
```

For Azure:

```bash
az storage blob list -c securestor-test -o table \
  --connection-string "UseDevelopmentStorage=true"
```

Download the artifact as well, and compare its checksum with the original.

### 5. Go back to local disk

Remove the settings from `.env` and restart the API as in step 3. Artifacts
uploaded during the test stay in the emulator, so they can no longer be
downloaded.

## Clean up

This removes the emulators:

```bash
docker rm -f s3 gcs azurite
```

The S3 test objects stay in `~/emu/s3` until you delete that folder.

## Limits

- **Replication nodes** can be local, S3 or MinIO only. GCS and Azure work as the
  main blob store (`BLOB_BACKEND`), not as replication targets.
- **Emulators do not cover** IAM roles, Workload Identity, managed identities,
  KMS encryption, or real latency and throughput. Check those against a real
  bucket before a release.
