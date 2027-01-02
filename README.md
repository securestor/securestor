# SecureStor

**An artifact repository that scans, verifies and documents what you ship.**

[![CI](https://github.com/securestor/securestor/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/securestor/securestor/actions/workflows/ci.yml)
[![Code scanning](https://github.com/securestor/securestor/actions/workflows/code-scanning.yml/badge.svg?branch=main)](https://github.com/securestor/securestor/actions/workflows/code-scanning.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/securestor/securestor/badge)](https://scorecard.dev/viewer/?uri=github.com/securestor/securestor)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18711/badge)](https://www.bestpractices.dev/projects/18711)

SecureStor stores your packages, container images and firmware, scans everything that comes in, can refuse downloads with known vulnerabilities, and keeps the evidence the EU Cyber Resilience Act (CRA) asks for. You host it yourself.

![Demo: uploaded packages are scanned, the findings name the version that fixes them, a package with a critical vulnerability cannot be downloaded, and builds pass checks on the way to production](docs/images/demo.png)

> **Status: public beta.** Ready for evaluation and pilot projects. Before 1.0, a minor version may change behaviour; the [changelog](CHANGELOG.md) says so. The `docker-compose.yml` in this folder is for evaluation and development only; see [Production](#production) for the rest.

[How it works](#how-it-works) · [Features](#features) · [Editions](#editions) · [Quick start](#quick-start) · [Production](#production) · [Documentation](docs/README.md) · [License](#license)

## How it works

```mermaid
flowchart LR
    C[Package clients and CI<br/>docker, npm, pip, mvn, ...] --> P
    B[Browser] --> P
    P[HTTPS proxy<br/>or ingress] --> UI[Web interface]
    P --> API
    subgraph API[SecureStor API]
        direction TB
        R[Registries and REST API] --> G[Access rules and<br/>download gate]
        Q[Scanners, scan queue,<br/>policies, builds, audit log]
    end
    API <--> PUB[Public registries<br/>for remote repositories]
    API --> DB[(PostgreSQL<br/>records and results)]
    API --> RD[(Redis<br/>limits, lockouts)]
    API --> ST[(Artifact storage<br/>disks, S3, GCS or Azure)]
    API --> K[Key service<br/>local key or AWS KMS]
    API <-->|scans, if<br/>turned on| W[Sandboxed<br/>scan workers]
```

1. **Upload**: a client or pipeline pushes with its usual tool. SecureStor checks the access rights, stores the file and queues a scan.
2. **Scan**: scanners look for vulnerabilities, malware, secrets and licenses, in the API container or in separate scan workers. The results go to the database.
3. **Download**: the gate compares the results with your limits and refuses what exceeds them. Remote repositories fetch from the public registry and cache the package.
4. **Release**: builds move from stage to stage when their checks pass, and the audit log records who did what.

Only the proxy needs to be reachable from outside. The API can run as several replicas that share the database, Redis and storage; see [Production](#production).

## Highlight: sandboxed scan workers

Scanners open files that anyone with upload rights can supply. SecureStor can run them in a **separate, sandboxed container**, away from its database, encryption keys and artifact storage.

```mermaid
flowchart LR
    U[Upload] --> API[SecureStor API<br/>queue, policies, results]
    API --> DB[(Database, keys,<br/>artifact storage)]
    API <-->|one file and one<br/>job token at a time| W
    subgraph W[Scan worker container]
        S[Supervisor] --> J[One sandboxed process per job<br/>Trivy, Grype, Syft, ClamAV, ...]
    end
```

- **No secrets nearby**: the worker has no database password, encryption key or storage access, and is not told whose file it scans
- **Locked down by the Linux kernel**: Landlock limits files and seccomp limits system calls. Scanners cannot change the artifact and have no network, [with a few documented exceptions](docs/SCAN_WORKERS.md#network)
- **No extra privileges**: an ordinary user, a read-only file system and no capabilities
- **Fails safely**: if a worker crashes, its jobs go to another one. A scan that cannot run fails; it never counts as clean
- **Scales on its own**: add workers to scan more, without adding API servers

Workers need Linux 5.13 or later with Landlock. In production they are the default: the Helm chart uses them, and so does a new [Compose bundle](deploy/compose/README.md) if `./init.sh` finds Landlock. The quick start below and existing Compose installations run scanners in the API container. To turn workers on in the Compose bundle, run `./init.sh`, set these in `.env`, and start it again:

```bash
SCAN_EXECUTION=worker
COMPOSE_PROFILES=scan-workers
```

See the [scan worker guide](docs/SCAN_WORKERS.md) for requirements and limits.

## Features

| | |
|---|---|
| **Formats** | Docker/OCI, npm, PyPI, NuGet, Maven, Go modules, Rust crates, Debian and RPM packages (APT, YUM/DNF), C/C++ packages (Conan), Terraform and OpenTofu modules and providers, Helm and generic files; AI models and datasets (Hugging Face clients, Docker Model Runner, KitOps); firmware, SDK, FPGA and OTA files |
| **Native clients** | `docker`, `npm`, `pip`, `twine` and `dotnet` work directly ([guide](docs/NATIVE_REGISTRIES.md)) |
| **Repositories** | Local, remote (caches a public registry) and virtual (several behind one address) |
| **Scanning** | Vulnerabilities, malware, secrets and licenses, with Trivy, Grype, OSV-Scanner, dep-scan, Blint, TruffleHog and ClamAV |
| **Download gate** | Refuses artifacts with more critical or high findings than you allow, also through the proxy. Refuses [known malicious packages](docs/MALICIOUS_PACKAGES.md), and can hold back brand-new public versions |
| **Supply chain** | SBOMs (CycloneDX, SPDX), signatures, provenance, VEX, and a [CI/CD gate](docs/CI_CD_INTEGRATION.md) |
| **Promotion** | Builds and lifecycles that move artifacts from stage to stage |
| **Access** | Tenants, roles, API keys, two-step verification, OIDC sign-in |
| **Records** | [Tamper-evident audit log](docs/AUDIT_LOG_INTEGRITY.md), legal holds, retention, GDPR erasure |
| **Storage** | Erasure coding across disks, optional encryption with a key per tenant |

| Findings, with the version that fixes them | A build on its way to production |
|---|---|
| [![Findings of a package: vulnerabilities with severity, installed version and fixed version](docs/images/findings.png)](docs/images/findings.png) | [![A lifecycle with the stages dev, test and production and the checks before each](docs/images/lifecycle.png)](docs/images/lifecycle.png) |

## Editions

This is an open-core project. The Community edition is complete and not limited in users, repositories or storage. Paid plans add features for larger organizations, and support.

| | Community | Team | Enterprise |
|---|---|---|---|
| Everything under [Features](#features) | ✓ | ✓ | ✓ |
| SAML single sign-on | | ✓ | ✓ |
| Compliance policies: write them, with starter templates, and record, warn or block at promotions | | ✓ | ✓ |
| SCIM provisioning | | | ✓ |
| CRA reports, technical file, CSAF advisories, evidence export | | | ✓ |
| Signed transfer bundles for sites without a network | | | ✓ |
| Replication settings: copies on more storage nodes (turning copies off and recalling them is free) | | | ✓ |
| License | Apache-2.0 | Apache-2.0, paid features commercial | Apache-2.0, paid features commercial |

- Compliance policies can stop a build at a promotion, and are kept as evidence for your audits. They do not block downloads: the download gate does, and that is free.
- Protections stay free on purpose: a plan that ends never switches off the gate, signature checks, encryption or erasure. Your data stays readable.
- The paid features are in the Enterprise image. It works as Community until a license key is added, and both images use the same database.

Prices and trials: [securestor.io](https://securestor.io/#pricing) or sales@securestor.io.

## Quick start

For evaluation, with Docker and Compose 2.24.4 or newer. The scanners need about 8 GB of memory. The first start downloads the [ready-made images](docs/IMAGES.md), about 760 MB, and those of the database and other services.

```bash
git clone https://github.com/securestor/securestor.git
cd securestor
./scripts/init-secrets.sh                      # creates passwords for this installation
docker compose --env-file .env.compose -f docker-compose.yml -f docker-compose.images.yml up -d   # downloads and starts everything
until curl -fs http://localhost:8080/api/v1/health/ready; do sleep 5; done   # waits until it is ready
cat secrets/admin_password.txt                 # password of the user "admin"
```

Open http://localhost:3000. Then create a repository and an API key, and follow [Native registries](docs/NATIVE_REGISTRIES.md) to push your first image or package.

To build the images from the source code instead, which takes about 5 to 15 minutes, leave out the two `-f` options: `docker compose --env-file .env.compose up -d`.

### First start

No manual scripts are needed. On startup the API runs, in order: schema migrations → idempotent **bootstrap** → server. Bootstrap is guarded by a Postgres advisory lock, so any number of replicas can start at once and exactly one performs the setup.

On an empty database it creates the default tenant, roles, permissions, OAuth2 scopes and security tools, and a tenant `admin` user. **There are no default credentials.**

```bash
./scripts/init-secrets.sh        # creates protected bootstrap secrets and unique local Compose credentials
cat secrets/admin_password.txt   # the admin password
docker compose --env-file .env.compose -f docker-compose.yml -f docker-compose.images.yml up -d
```

`docker-compose.yml` mounts these as Docker secrets and passes `BOOTSTRAP_ADMIN_PASSWORD_FILE` / `BOOTSTRAP_SUPER_ADMIN_PASSWORD_FILE` to the API, so the password never appears in `.env` or logs. If a password is not supplied (e.g. non-compose runs), a strong one is generated and printed once: `docker compose --env-file .env.compose logs api | grep -A8 "INITIAL CREDENTIALS"`.

Log in, then change the password (a generated password is flagged as "must change").

**Platform operator password:** there is no default. Set `BOOTSTRAP_SUPER_ADMIN_USERNAME` and `BOOTSTRAP_SUPER_ADMIN_EMAIL` in `.env` before the first start; the password comes from `secrets/super_admin_password.txt`. It is only created if no active platform operator exists. On an already-bootstrapped system use `./main admin grant-super-admin --username <user>` and `reset-password`.

| Variable | Purpose | Default |
|---|---|---|
| `BOOTSTRAP_TENANT_NAME` / `BOOTSTRAP_TENANT_SLUG` | First tenant | `Default Organization` / `admin` (must match the frontend `REACT_APP_DEFAULT_TENANT`, default `admin`) |
| `BOOTSTRAP_ADMIN_USERNAME` / `BOOTSTRAP_ADMIN_EMAIL` | Tenant admin identity. **Required outside development**: first-run bootstrap fails unless both are set and the email is not the default `admin@securestor.io`. Existing installs are not affected. | `admin` / `admin@securestor.io` (non-production only) |
| `BOOTSTRAP_ADMIN_PASSWORD` or `_FILE` | Admin password (policy enforced; weak and default values rejected). Unset = generate | generated |
| `BOOTSTRAP_SUPER_ADMIN_USERNAME` / `_EMAIL` / `_PASSWORD[_FILE]` | Optional **platform operator** (see below) | none |
| `BOOTSTRAP_ENABLED` | `false` skips bootstrap on `serve` | `true` |

Use the `*_FILE` variants with Docker/Kubernetes secrets rather than plain env vars.

**Tenant admin vs platform operator.** The `admin` user manages one tenant. The "Platform Admin" menu (tenants, license, usage, administrators, infrastructure) is shown only to users with `is_super_admin = true`. Create one at first boot via `BOOTSTRAP_SUPER_ADMIN_*`, or later with the CLI below. A platform operator is only created if no active one exists.

**Existing installations.** On upgrade, an install that already has tenants is *adopted*: reference data is refreshed, but no users are created or modified.

#### Operations CLI (break-glass)

The same binary provides audited admin commands (written to `super_admin_actions`):

```bash
docker compose --env-file .env.compose exec api ./main admin status
docker compose --env-file .env.compose exec api ./main admin reset-password --username admin            # prints a new password once
docker compose --env-file .env.compose exec api ./main admin reset-password --username admin --password-file /run/secrets/pw
docker compose --env-file .env.compose exec api ./main admin grant-super-admin  --username ops
docker compose --env-file .env.compose exec api ./main admin revoke-super-admin --username admin
# add --tenant <slug-or-name> if the username is not in the default tenant ("admin")
```

Every `docker compose` command in this folder needs `--env-file .env.compose`. `up` also needs the two `-f` options from the quick start; without them it builds the images from source.

Lost admin password: run `reset-password` as above; no SQL required.

#### Kubernetes / CI

Run bootstrap once as a Job (`./main bootstrap` = migrate + bootstrap, then exit), and set `BOOTSTRAP_ENABLED=false` on the API Deployment if you prefer. Inject credentials from a Secret via the `*_FILE` variables.

## Production

| You have | Use |
|---|---|
| One server | The [Compose bundle](deploy/compose/README.md): TLS, generated secrets, backups |
| Kubernetes | The Helm chart in `charts/securestor` ([guide](docs/CUSTOMER_DEPLOYMENT.md)) |

Read [production hardening](docs/production-hardening.md) first. Unless `ENVIRONMENT` is `development`, `dev`, `local` or `test`, the server refuses to start with a weak `JWT_SECRET`, an unverified database connection or the mock key service. For high availability, run several API replicas with shared or object storage (`BLOB_BACKEND=s3`, `gcs` or `azure`), a PostgreSQL cluster and Redis Sentinel (`REDIS_SENTINEL_URL`).

These settings are often changed:

```bash
# Scans at once on each server (default: half the CPUs, at least 2)
SCAN_WORKERS=4

# Refuse downloads of artifacts with more findings than allowed (-1: no limit)
DOWNLOAD_GATE_MODE=block
DOWNLOAD_GATE_MAX_CRITICAL=0
DOWNLOAD_GATE_MAX_HIGH=-1

# Remote repositories serve a public version only when it is this many days old
# (default 0). Known malware is always refused.
DOWNLOAD_GATE_MIN_AGE_DAYS=3

# Keep ClamAV's signatures in memory: about 1 GB, saves about 40 seconds per scan.
# Automatic on servers with 3 GB of memory or more; true forces it.
CLAMAV_USE_CLAMD=true
```

[.env.example](.env.example) describes the others.

### Monitoring and logs

- `GET /api/v1/health/live` and `/api/v1/health/ready` for probes, `GET /api/v1/health` for details (signed in)
- `GET /metrics` for Prometheus; set `METRICS_TOKEN` to protect it
- Logs are JSON lines on stdout. `LOG_LEVEL` is `debug`, `info`, `warn` or `error`; `LOG_FORMAT=text` is easier to read in a terminal.

Every record carries `time` (UTC), `level`, `msg`, `service`, `version` and
`env`; records written while serving a request add `request_id`, `trace_id`
and `span_id` (W3C `traceparent` is honoured and returned) and, once signed
in, `tenant_id` and `user_id`. One `http request` record per request gives
the route template, status, duration and size. Logs never contain usernames,
email addresses, full client IPs (only the /24 or /48 network), tokens or
secrets: such attributes are redacted and such values masked in messages.
Collect stdout with your platform's log agent (Fluent Bit, Vector, the
Datadog or Elastic agent, CloudWatch, Cloud Logging).

## Moving from Artifactory or Nexus

`securestor-migrate` (beta) copies repositories, checks every checksum and can resume. See [Migration](docs/MIGRATION.md).

This tool and `securestor-cli`, for build pipelines, run on Linux, macOS and Windows: [Command line tools](docs/TOOLS.md).

## Contributing and support

- Bugs: [issues](https://github.com/securestor/securestor/issues). Questions and ideas: [discussions](https://github.com/securestor/securestor/discussions).
- Security problems: privately, see [SECURITY.md](SECURITY.md).
- Code: read [CONTRIBUTING.md](CONTRIBUTING.md) first. There is no contributor agreement: sign off your commits with `git commit -s`.
- Paid plans: support@securestor.io

## License

- The open-source core is licensed under the [Apache License 2.0](LICENSE). You may use, change and pass it on for free, also in a company and in commercial products. If you pass it on, keep the license and the [notices](NOTICE). The license does not cover the name and logo of SecureStor.
- Paid features have a commercial license and are not part of the public repository.
- Versions published before this change stay available under the AGPL-3.0.
- Bundled scanners and libraries keep their own licenses: [third-party software](docs/THIRD_PARTY_SOFTWARE.md).
