# Scan workers

The scanner programs (Trivy, Grype, Syft and the others) can run inside the API
container. They open files that anyone with upload rights can supply, as
the same user that can read the API's storage. A scan worker moves them to a
container of their own. That is the default of the Helm chart in production, and of a new
Compose bundle on a server with Landlock. Outside development, the API logs a warning at the
start when scanners run inside it.

| | In the API (`embedded`) | In workers (`worker`) |
|---|---|---|
| Scanner can read the API's files | Yes | No |
| Database password, encryption key, storage access nearby | Yes | No |
| Scanner can open network connections | Yes | No, but see [the exceptions](#network) |
| Scanner can change the artifact other scanners read | Yes | No |
| Scan load | On the API | Separate, add workers to scan more |
| Findings | | The same |

Everything else stays in the API: the queue, workflows, policies, the download
gate and the results.

## Turn it on

**Docker Compose bundle** (`deploy/compose`). `./init.sh` puts a
`SCAN_WORKER_TOKEN` in `.env`, also in an existing one. Then set in `.env`:

```
SCAN_EXECUTION=worker
COMPOSE_PROFILES=scan-workers
```

and run `docker compose up -d`.

**Development Compose file.** Set `SCAN_EXECUTION=worker` and
`SCAN_WORKER_TOKEN` (from `openssl rand -hex 32`) in `.env`, then:

```bash
docker compose --profile default --profile scan-workers up -d --build
```

A new installation has both already if `./init.sh` found Landlock.

**Helm.** `scanWorkers.enabled` is `auto`: on, except with `environment: development`, `dev`,
`local` or `test`. With `secrets.existingSecret`, first add the key `scan-worker-token` to that Secret.

The first start downloads the vulnerability data, which takes some
minutes. Scans wait until it is there. **Scanners → Settings → Where scanners
run** lists the workers and says what each is doing.

To go back, set `SCAN_EXECUTION=embedded` and restart the API. With Helm, set
`scanWorkers.enabled=false`.

## Requirements

- **Linux 5.13 or later with Landlock enabled** on the host. A worker refuses to
  start without it and says so. `SCAN_WORKER_SANDBOX=optional` starts it anyway;
  it is then shown as not fully isolated, because a scanner can read the files
  of other scans and the worker's own.
- **Memory:** 8 GB for each worker is a good start. About 1 GB of it
  keeps ClamAV's signatures loaded, twice that for a minute when they update. A
  worker with less than 3 GB loads them again for every malware scan, which
  takes far longer.
- **Disk:** about 15 GB for vulnerability data, twice as much for Trivy's and
  dep-scan's part while they are updated, plus room for the artifacts being scanned.

## Settings

For the API:

| Variable | Default | |
|---|---|---|
| `SCAN_EXECUTION` | `embedded` | `worker`: use scan workers |
| `SCAN_WORKER_TOKEN` or `SCAN_WORKER_TOKEN_FILE` | | At least 32 characters. The API accepts several, separated by spaces or lines |
| `SCAN_WORKER_ZONE_TOKEN` or `SCAN_WORKER_ZONE_TOKEN_FILE` | | Tokens of workers inside the storage zones. See [Storage zones](#storage-zones) |
| `SCAN_WORKER_LISTEN` | `:8092` | Where workers connect. Do not publish this port |
| `SCAN_WORKER_WAIT` | `10m` | How long a scan waits when no worker is connected. Then it fails; it never counts as clean |
| `SCAN_WORKER_TLS_CERT`, `SCAN_WORKER_TLS_KEY` | | Certificate for the port |

For the worker:

| Variable | Default | |
|---|---|---|
| `SCAN_WORKER_SERVER` | | `http://api:8092`. A name with several addresses means several API replicas; the worker serves them all |
| `SCAN_WORKER_TOKEN` or `SCAN_WORKER_TOKEN_FILE` | | It uses the first token |
| `SCAN_WORKER_CA` | | CA certificate, for `https://` |
| `SCAN_WORKER_SLOTS` | half the CPUs, at least 2 | Jobs at once. One scan is up to three jobs: vulnerabilities, malware, SBOM |
| `SCAN_WORKER_DEPSCAN_DB` | `app` | `app`: 5 GB on disk. `full`: over 40 GB, adds operating system packages. `off` |
| `CLAMAV_USE_CLAMD` | `auto` | Keep ClamAV's signatures loaded: `auto` with 3 GB of memory or more, `true` or `false`. See [ClamAV](#clamav) |
| `SCAN_WORKER_UPDATE` | `true` | `false`: use the data in `/data` as it is |
| `SCAN_WORKER_SANDBOX` | `required` | See above |
| `SCAN_WORKER_DIR`, `SCAN_WORKER_DATA` | `/work`, `/data` | Artifacts being scanned (must be empty and the worker's own), and vulnerability data |
| `SCAN_WORKER_READ_PATHS` | | More folders scanners may read, separated by `:` |

Scanner settings such as `SCAN_VERIFY_SECRETS`, `TRIVY_*`, `GRYPE_*` and
`HTTPS_PROXY` belong on the worker once it does the scanning.

**Change the token:** add the new one to the API next to the old one and
restart it, switch the workers, then remove the old one.

## Storage zones

A [storage zone](production-hardening.md#storage-zones) can have the option
"Files may not leave this zone". A worker receives the files it scans, so these
files go only to workers that you trust with them:

1. Create a second token with `openssl rand -hex 32`.
2. Give it to the API as `SCAN_WORKER_ZONE_TOKEN`.
3. Give the same token, as `SCAN_WORKER_TOKEN`, to the workers that run where these
   files may be.

The bundled Compose files do step 3 when `SCAN_WORKER_ZONE_TOKEN` is set in `.env`. With
Helm, set `scanWorkers.insideZones=true`. If all your workers are inside, you can
leave out `SCAN_WORKER_TOKEN` on the API. The same token in both settings is refused.

**Until such a worker is connected, scans of these files fail** and say why. They never
count as clean. The worker also has to run this version: older ones get none of these files.

## What isolates a scan

1. **The worker's supervisor** holds the token and talks to the API. It never
   reads an artifact's contents.
2. **Each job gets a process of its own** without the token, which can write only a
   scratch folder. That folder is deleted afterwards and every process the job
   started is ended, also when the job's process itself is killed because memory ran out.
3. **Each scanner program** is limited again: it cannot change the artifact and
   has no network, apart from the exceptions below.

Files are limited with Landlock, and system calls and the network with seccomp.
Neither needs privileges: the container runs as an ordinary user with a
read-only file system and no capabilities.

The API tells a worker the file, its name and its type, but no tenant, user or
artifact ID. The file and the result are protected by a token that works for
that one job only.

### Network

These programs still get a network connection while they scan:

| Program | Why |
|---|---|
| OSV-Scanner | Not for repositories in a zone without online lookups. Sends the names and versions of the packages it finds to `api.osv.dev` |
| cdxgen | Resolves a Maven POM's dependencies. Not for a zone that files may not leave, or without online lookups |
| TruffleHog | Only with `SCAN_VERIFY_SECRETS=true`, and not for those zones either |

The worker also downloads vulnerability data, in a separate process that sees no
artifact. So it needs outbound HTTPS.

### ClamAV

Loading ClamAV's signatures takes much longer than scanning a file, so a worker
keeps one ClamAV process (`clamd`) running for all its malware scans. It has a
sandbox of its own:

- It can read only system files and the signatures, and write only its own
  folder. It has no network and no token.
- It cannot open artifacts. The process of a malware job passes it the opened
  file, for reading only.
- Other scanners cannot connect to it, although they run as the same user: the
  worker removes the name of its socket and gives only malware jobs a handle.

If it is still loading, has stopped or cannot scan a file, the job runs
`clamscan` instead. That is slower, but no malware scan is left out.

One difference remains. Every other scanner starts fresh for each job, while
`clamd` lives on. If a crafted file took it over, it could see the files
scanned after that one and report them as clean, until it restarts. It could
not send them anywhere. Set `CLAMAV_USE_CLAMD=false` if that matters more to
you than speed: then each malware scan gets a process of its own.

### What this does not solve

- A flaw in the Linux kernel could let a scanner out of the sandbox. For another
  wall, run the workers under gVisor (`scanWorkers.runtimeClassName`).
- A compromised scanner can still report "nothing found" for the file it scans.
- All workers share one token. Someone who takes over a worker can read the
  artifacts that are scanned from then on, until the token is changed.
- Without TLS, artifacts cross the network between API and worker unencrypted.

## When something goes wrong

| Event | What happens |
|---|---|
| No worker is connected | Scans wait for `SCAN_WORKER_WAIT`, then fail |
| A worker crashes | Its jobs go to another worker after 45 seconds |
| A worker is stopped | Running jobs get 40 seconds, then go back at once |
| A file crashes three workers | Its scan fails |
| The API stops during a scan | The scan queue runs the scan again |
| `clamd` stops | Malware scans use `clamscan` until it is back, after 5 seconds or more |
| A scanner uses too much memory | The kernel ends that job, and its scan fails with a message |
| A data update fails | Scans use the previous data. If there is none, the scanner fails or is shown as degraded |

Metrics: `securestor_scan_workers_connected` and
`securestor_scan_worker_jobs_total` by outcome.

## Offline sites

Fill a `/data` folder with a worker that has internet access, copy it to the
offline worker, and set `SCAN_WORKER_UPDATE=false`. Without dep-scan's
data in that folder, also set `SCAN_WORKER_DEPSCAN_DB=off`, or scans are marked
incomplete. OSV-Scanner and cdxgen need the
network, so their results are missing or incomplete offline.
