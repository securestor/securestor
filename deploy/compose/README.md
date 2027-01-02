# SecureStor on a single server (Docker Compose)

For one server: evaluations, small teams and offline sites. For several
servers, high availability or a managed database, use the Helm chart in
`charts/securestor` instead.

```
             :443                    ┌──────────┐
  users ─────────► proxy (Caddy) ───►│ frontend │  UI
  docker/npm/pip/     │  TLS         └──────────┘
  dotnet/go/cargo/…   │ /api /v2 /npm /pypi /maven /nuget /go /cargo /apt /rpm /conan /hf /terraform /helm
                      ▼
                 ┌─────────┐   backend network (no internet)
                 │   api   │──► postgres (TLS)  redis  opa
                 └─────────┘
```

Only the proxy publishes ports. PostgreSQL, Redis and OPA sit on an internal
network without internet access. The API connects to PostgreSQL over
certificate-verified TLS.

## Requirements

- Linux host with Docker Engine 24+ and Compose v2. Plan for 4 vCPU and 8 GB
  RAM at least, since the scanners are memory-hungry, plus disk for artifacts.
- A DNS name for the server.
- For encryption, a **local master key** that `init.sh` creates (the default), or
  an **AWS KMS key** that the server can use. Production refuses the mock key
  service.
- `openssl` for `init.sh`.

## Get the images

Ready-made images are on `ghcr.io/securestor`, for Intel/AMD and ARM: see
[Container images](https://github.com/securestor/securestor/blob/main/docs/IMAGES.md). `.env.example`
names them already, so there is nothing to build. Make the bundle for your server from the
release's tag:

```bash
git clone --branch v0.3.0 https://github.com/securestor/securestor.git && cd securestor
deploy/compose/package.sh 0.3.0   # the bundle: dist/securestor-compose-0.3.0.tar.gz
```

### Build the images

To build them yourself, use a computer with Docker, and push them to a registry your server can
reach. Do this in the folder from above:

```bash
REGISTRY=registry.example.com/securestor
docker build --build-arg VERSION=0.3.0 -t $REGISTRY/securestor-api:0.3.0 .
docker build -t $REGISTRY/securestor-frontend:0.3.0 frontend
docker push $REGISTRY/securestor-api:0.3.0
docker push $REGISTRY/securestor-frontend:0.3.0
deploy/compose/package.sh 0.3.0 $REGISTRY   # the bundle with your registry preset
```

Without a registry, copy the images with `docker save` and `docker load`.

## Install

```bash
tar xzf securestor-compose-<version>.tar.gz && cd securestor-compose-<version>
./init.sh                       # secrets, PostgreSQL certificates, .env
vi .env                         # domain, TLS, first admin, KMS, registry
docker compose config --quiet   # checks the settings
docker compose up -d
docker compose ps               # wait for "healthy"
```

Open `https://<SECURESTOR_DOMAIN>` and sign in as `BOOTSTRAP_ADMIN_USERNAME`
with the password in `secrets/admin_password`, then change it. The first start takes a few
minutes while migrations run and scanner databases download.

### Certificates (`SECURESTOR_TLS`)

| Value | Use |
|---|---|
| `internal` | Caddy's own CA. Clients must trust it: `docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt .` |
| `admin@example.com` | Let's Encrypt. The domain must reach this server on ports 80 and 443. |
| `/certs/cert.pem /certs/key.pem` | Your company certificate. Put the files in `certs/tls/`. |

For tenant subdomains (`alpha.<domain>`), uncomment the wildcard block in
`Caddyfile` and add a wildcard DNS record.

### Offline (air-gapped) sites

Ship `images.tar.gz` (see `package.sh`) with the bundle, then load it:
`docker load < images.tar.gz`. Scanner databases must then be mirrored too.

To move artifacts into an offline site, use signed transfer bundles:

1. On the connected site, create an Ed25519 key and give its public key to
   the offline site (commands in `.env.example`, section "air-gapped
   bundles"). Set `BUNDLE_SIGNING_KEY_FILE` and restart the API.
2. On the offline site, put that public key in `secrets/bundle/trusted.pem`,
   set `BUNDLE_TRUSTED_KEYS_FILE`, restart the API, and create the
   repositories the bundle will fill (same names and types).
3. An administrator exports with `POST /api/v1/enterprise/air-gapped/bundles/create`
   (`{"bundle_name": "...", "artifact_ids": [...], "valid_days": 30}`) and
   downloads `.../bundles/<id>/download`.
4. Carry the file across, and import it as an administrator:
   `curl -F bundle=@<id>.tar.gz .../air-gapped/bundles/import`.

Import checks the signature, the expiry date and every artifact's SHA-256
before it stores anything, and refuses a bundle it has already imported.

For post-quantum protection, the exporting site can add an ML-DSA-65 key
(FIPS 204) to its signing key file. Its bundles are then signed with both
Ed25519 and ML-DSA-65. An importing site that lists the ML-DSA-65 public key
right after the exporter's Ed25519 key requires both signatures to verify, so
stripping the ML-DSA-65 one cannot downgrade a bundle. A site that lists only
the Ed25519 key still imports these bundles on the Ed25519 signature, so the
two sites can upgrade one at a time. The commands are in `.env.example`.
Bundle contents are not encrypted: protect the media in transit.

## Operate

| Task | Command |
|---|---|
| Status / logs | `docker compose ps`, `docker compose logs -f api` |
| Back up | `./backup.sh` (online) or `./backup.sh --stop` (exact) |
| Restore | `./restore.sh backups/<timestamp>` |
| Upgrade | `./backup.sh`, set `SECURESTOR_VERSION` in `.env`, `docker compose pull && docker compose up -d` |
| Audit log check | `GET /api/v1/audit/integrity` (see the audit log integrity guide) |

**Upgrades run database migrations automatically, and these cannot be undone.**
To roll back, restore the backup taken before the upgrade with the old
version.

**Upgrading from a version without `APP_DB_PASSWORD`:** run `./init.sh` once
before `docker compose up -d`. It adds the password of `securestor_runtime`,
the least-privilege database user the API now serves requests as (migrations
still run as `securestor`). Compose refuses to start until it is set.
Everyone has to sign in again after this upgrade, because sessions are now
revocable.

### What a backup contains

The database, the storage volume (artifacts and the audit checkpoint key) and
`.env` / `secrets/` / `certs/`. Store backups encrypted and off the server.
**The AWS KMS key is not in the backup.** Without it, encrypted artifacts
cannot be read, so keep deletion protection on the key.

Schedule a daily backup, for example with cron:

```
30 2 * * * cd /opt/securestor && ./backup.sh >> backups/backup.log 2>&1
```

## Settings worth reviewing in `.env`

- `MAX_FILE_SIZE`: the largest upload (default 5 GiB).
- `DOWNLOAD_GATE_*`: blocking downloads with critical CVEs (default: block).
  Set `DOWNLOAD_GATE_BLOCK_UNSCANNED=true` to also hold artifacts until their
  first scan finishes.
- `AUDIT_CHAIN_SIGNING_KEY`: inject the audit checkpoint key from your secret
  store instead of keeping it in the storage volume. Record its public key
  outside SecureStor.
- `ERASURE_SHARD_PATHS`: spread erasure-coded shards over several disks. Mount
  them into `api` with a `compose.override.yaml`.
- `STORAGE_ZONE_DIRS`: folders for storage zones, such as a network drive, as
  `name=/path`. Mount them into `api` with a `compose.override.yaml`, writable
  for user 1000.
- Identity provider: configure OIDC or SAML in the admin UI after sign-in.

## Scan workers

Scanners should run in a separate, sandboxed container without the API's keys, database and
storage. `./init.sh` sets this up for a new installation if the server has Landlock. Otherwise, and
in installations from before, they run in the API container. To change that, set in `.env`:

```
SCAN_EXECUTION=worker
COMPOSE_PROFILES=scan-workers
```

Run `./init.sh` once if `.env` has no `SCAN_WORKER_TOKEN` yet, then
`docker compose up -d`. The host needs Linux 5.13 or later with Landlock and
about 15 GB of disk for vulnerability data. Scans wait during the first
download. For more capacity: `docker compose up -d --scale scan-worker=2`.

If a storage zone has the option "Files may not leave this zone", its files are
scanned only by workers that you trust with them. To trust this one, set
`SCAN_WORKER_ZONE_TOKEN` in `.env` to another value from `openssl rand -hex 32`.

Details, limits and all settings: `docs/SCAN_WORKERS.md` in the SecureStor
repository.

## Troubleshooting

**`password authentication failed for user "securestor"`, and the API stays
unhealthy.** PostgreSQL sets its password only when its data volume is first
created. A new `.env` (for example from a fresh bundle and `./init.sh`) has a
new `POSTGRES_PASSWORD`, which the existing volume does not accept. Do one of
these:

- **Keep the data:** put back the `.env` (and `secrets/`, `certs/`) from your
  backup, then `docker compose up -d`.
- **Keep the data and use the new password:** reset the password in the
  database. Inside the container, PostgreSQL trusts the local socket:

  ```
  docker compose up -d postgres
  docker compose exec postgres sh -c 'psql -U securestor -d securestor -c "ALTER ROLE securestor PASSWORD \$\$$POSTGRES_PASSWORD\$\$"'
  docker compose up -d
  ```

  The API sets the password of `securestor_runtime` from `APP_DB_PASSWORD`
  itself when it starts.
- **Start empty (test installs only):** `docker compose down -v` deletes the
  database and all stored artifacts. Then run `docker compose up -d`.

## Notes

- The API runs as the unprivileged user `securestor` (uid/gid 1000). On the
  first start after upgrading from an image that ran as root, it hands the
  storage volume to that user once. This can take a while on a large store.
  If you bind-mount host directories (for example erasure-coded shard disks),
  they are converted the same way.
- The API image is built with Java and Maven, which are needed for complete
  Maven SBOMs. Build with `--build-arg INCLUDE_JAVA=false` for a smaller image
  if you host no Maven artifacts.
