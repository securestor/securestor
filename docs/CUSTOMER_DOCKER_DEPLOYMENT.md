# Deploying SecureStor with Docker at a customer site

Step-by-step installation of SecureStor on **one Linux server** with Docker
Compose, using the production bundle (`securestor-compose-<version>.tar.gz`).
For Kubernetes, several servers or a cloud deployment, see
[CUSTOMER_DEPLOYMENT.md](CUSTOMER_DEPLOYMENT.md).

Throughout, `artifacts.acme.com` stands for the customer's host name and
`/opt/securestor` for the install folder. Commands run as root (or with
`sudo`) on the server.

---

## 1. What you receive

| Item | Purpose |
|---|---|
| `securestor-compose-<version>.tar.gz` and `.sha256` | The bundle: `compose.yaml`, `Caddyfile`, `.env.example`, `init.sh`, `backup.sh`, `restore.sh`, OPA policies, YARA rules, `README.md` |
| Registry access, **or** `images.tar.gz` for offline sites | The `securestor-api` and `securestor-frontend` images for that version, plus PostgreSQL, Redis, Caddy and OPA |
| The image signing public key (`cosign.pub`) | To verify the images before installing |

## 2. Prepare the server

### Requirements

| | Minimum | Recommended |
|---|---|---|
| OS | 64-bit Linux (Ubuntu 22.04/24.04, RHEL 9, Debian 12) | same |
| CPU / RAM | 4 vCPU / 8 GB | 8 vCPU / 16 GB (scanners are memory-hungry) |
| Disk | 100 GB | Artifacts × 1.5 (erasure coding 6+3 stores 9 shards per 6 of data) + 50 GB for images, database and scanner data |
| Software | Docker Engine 24+, Docker Compose v2, `openssl` | same |

These are starting points. Size the disk from the expected artifact volume,
and grow CPU and RAM with the number of concurrent scans.

Install Docker from the official repository for your distribution, then check:

```bash
docker version && docker compose version && openssl version
```

### Network

**Inbound:** TCP 443 from users and build systems. Open TCP 80 too if you use
Let's Encrypt (it is also redirected to HTTPS). Nothing else needs to be
reachable: the database, Redis and OPA have no published ports.

**Outbound** (allow through the firewall or proxy):

| Destination | Why |
|---|---|
| Your image registry | Pulling SecureStor images (not needed offline) |
| `kms.<region>.amazonaws.com` | AWS KMS, which encrypts artifact keys (**required**) |
| Vulnerability databases: `ghcr.io` / `mirror.gcr.io` (Trivy), `ghcr.io` (dep-scan; without it, set `DEPSCAN_DB=off`), `grype.anchore.io` (Grype), `api.osv.dev` (OSV), `storage.googleapis.com` (SecureStor's own database; without it, set `VULNDB_ENABLED=false`), `database.clamav.net` (ClamAV) | Scanner updates |
| `registry-1.docker.io`, `registry.npmjs.org`, `pypi.org`, `repo1.maven.org` | Only if you configure remote (proxy) repositories |
| `proxy.golang.org`, `sum.golang.org`, `storage.googleapis.com` | Only for remote Go repositories |
| `index.crates.io`, `static.crates.io`, `crates.io` | Only for remote Cargo repositories |
| `center2.conan.io` | Only for remote Conan repositories |
| `huggingface.co`, `*.hf.co` | Only for remote model and dataset repositories |
| `registry.terraform.io` or `registry.opentofu.org`, `codeload.github.com`, `github.com`, `*.githubusercontent.com`, `releases.hashicorp.com` | Only for remote Terraform repositories |
| `acme-v02.api.letsencrypt.org` | Only with Let's Encrypt certificates |
| Your SMTP server and identity provider | E-mail and SSO, if used |

**DNS:** an A/AAAA record `artifacts.acme.com` pointing at the server. For
tenant subdomains (`team.artifacts.acme.com`), also a wildcard record.

**Time:** keep the clock synchronised (chrony/NTP). Tokens, SAML assertions
and audit timestamps depend on it.

## 3. Set up AWS KMS

Production refuses to run without a real key service. **Skip this step to use a
local master key** (`ENCRYPTION_MODE=local`, the default in `.env.example`):
`init.sh` creates it in `secrets/kms/master.key`. With either one, losing the
key means losing access to every encrypted artifact. Back up a local master key
separately from the data.

1. In the AWS account, create a **symmetric** KMS key (e.g. alias
   `alias/securestor-acme`) in the region closest to the server. Enable
   automatic rotation, and keep deletion protection in mind: scheduled
   deletion is irreversible after the waiting period.
2. Create an IAM user (or, on EC2, an instance role) with only this policy:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Action": ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"],
       "Resource": "arn:aws:kms:<region>:<account>:key/<key-id>"
     }]
   }
   ```

3. For an IAM user, create an access key. It goes into `.env` in step 6.

## 4. Verify and load the release

```bash
mkdir -p /opt/securestor && cd /opt/securestor
sha256sum -c securestor-compose-<version>.tar.gz.sha256
tar xzf securestor-compose-<version>.tar.gz
cd securestor-compose-<version>
```

Verify the image signatures (needs [cosign](https://docs.sigstore.dev/)):

```bash
cosign verify --key cosign.pub <registry>/securestor-api:<version>
cosign verify --key cosign.pub <registry>/securestor-frontend:<version>
```

**Offline sites:** load the images instead of pulling them:

```bash
docker load < images.tar.gz
```

## 5. Generate secrets and certificates

```bash
./init.sh
```

This creates, without overwriting anything that exists:

- `.env`: from `.env.example`, with random database, Redis, JWT and other secrets
- `secrets/admin_password`, `secrets/super_admin_password`: passwords for the first accounts
- `certs/postgres/`: a private CA and certificate, so the API reaches PostgreSQL over verified TLS
- `certs/tls/`: an empty folder for your own HTTPS certificate

## 6. Configure `.env`

Edit `.env` and set at least:

| Setting | Example | Notes |
|---|---|---|
| `SECURESTOR_REGISTRY` | `registry.acme.com/securestor` | Where the images are (as loaded or mirrored) |
| `SECURESTOR_VERSION` | `1.4.0` | Pin by digest for production: `1.4.0@sha256:…` |
| `SECURESTOR_DOMAIN` | `artifacts.acme.com` | Host name only, no `https://` |
| `HTTPS_PORT` | `443` | Included in package links when it is not 443 |
| `PUBLIC_URL` | | Only when users come in on another address, such as a load balancer: the full `https://` address |
| `SECURESTOR_TLS` | see [step 7](#7-https-certificate) | |
| `BOOTSTRAP_ADMIN_USERNAME` | `jane.admin` | **Required.** The first administrator |
| `BOOTSTRAP_ADMIN_EMAIL` | `jane@acme.com` | **Required** |
| `BOOTSTRAP_TENANT_NAME` / `BOOTSTRAP_TENANT_SLUG` | `ACME Corp` / `acme` | The first organisation and its short ID |
| `AWS_REGION`, `AWS_KMS_KEY_ID` | `eu-central-1`, `alias/securestor-acme` | From step 3 |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | | From step 3 (leave empty with an EC2 instance role) |
| `SMTP_*`, `FROM_EMAIL` | | For invitations and notifications |
| `LICENSE_KEY` | | If you have a commercial license. Used while no commercial license is in use; renew later under Platform Admin → License |

Worth reviewing:

- `MAX_FILE_SIZE`: largest upload, default 5 GiB.
- `DOWNLOAD_GATE_MODE=block`: blocks downloads of artifacts with critical
  vulnerabilities. Set `DOWNLOAD_GATE_BLOCK_UNSCANNED=true` to also hold new
  artifacts until their first scan finishes. Proxied packages (npm, Maven,
  PyPI and Helm pull-through) are also checked with ClamAV when it is
  installed; a detection quarantines the cached copy.
- `DOWNLOAD_GATE_BLOCK_FAILED=true`: refuses artifacts whose latest scan or
  malware scan failed. Scan them again when the cause is fixed.
- `DOWNLOAD_GATE_REQUIRE_MALWARE_SCAN=false`: set it to `true` to refuse
  everything that ClamAV has not checked. This includes artifacts that are not
  scanned yet and images from remote Docker repositories, which are never
  checked.
- `DEPENDENCY_OUTDATED_CHECK=on`: dependency scans look up each component's
  latest release in its public registry (npm, PyPI, Maven Central, Go proxy,
  crates.io, NuGet, RubyGems) and mark outdated components. Only package
  names are sent. Air-gapped installations set it to `off`, or point
  `DEPENDENCY_REGISTRY_<NPM|PYPI|MAVEN|GO|CARGO|NUGET|RUBYGEMS>_URL` at an
  internal mirror. `DEPENDENCY_OUTDATED_MAX_LOOKUPS` (default 1000) and
  `DEPENDENCY_OUTDATED_TIMEOUT_SECONDS` (default 60) bound each scan.
- `MONITORING_ENABLED=true`: matches every artifact's latest scan against the
  CISA and EU lists of exploited vulnerabilities every 15 minutes, checks
  stored SBOMs whenever there is new vulnerability data (`SBOM_RECHECK_ENABLED`) and re-scans
  artifacts not scanned for a week (`SCAN_REFRESH_AFTER`). A match raises an
  `ALERT_*` alert, emails the tenant's administrators and appears under
  Compliance > CRA Reporting. Air-gapped installations point `KEV_FEED_URL`
  and `KEV_EU_FEED_URL` at mirrored copies of the lists. See [Post-release monitoring](POST_RELEASE_MONITORING.md).
- `CLAMAV_USE_CLAMD=auto`: keeps ClamAV's signatures in memory, about 1 GB, and
  up to twice that for a minute when they update. Loading them for every scan
  instead adds about 40 seconds to each. `auto` does that only with less than
  3 GB of memory; `false` always does, `true` never. While the signatures load
  after a start, scans use the slow way. **Security > Scanners > Settings**
  shows which one is in use.
- `VULNDB_ENABLED=true`: keeps a copy of OSV in Postgres (about 160 MB) and
  compares it with the scanners. It changes no scan result. See
  [SecureStor's own vulnerability database](VULNERABILITY_DATABASE.md).
- `AUDIT_CHAIN_SIGNING_KEY`: inject the audit-log checkpoint key from your
  secret store (`openssl rand -base64 32`) instead of keeping it in the
  storage volume. See [AUDIT_LOG_INTEGRITY.md](AUDIT_LOG_INTEGRITY.md).

Check the result. This reports any missing setting by name:

```bash
docker compose config --quiet && echo OK
```

## 7. HTTPS certificate

| `SECURESTOR_TLS` | When |
|---|---|
| `/certs/cert.pem /certs/key.pem` | **Usual for companies:** a certificate from your internal or commercial CA. Put the full chain in `certs/tls/cert.pem` and the key in `certs/tls/key.pem`. |
| `admin@acme.com` | Let's Encrypt. Only if the server is reachable from the internet on ports 80 and 443. |
| `internal` | Caddy's own CA, for tests or closed networks. Every client must trust `docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt .` |

Docker, npm and pip refuse untrusted certificates, so make sure build machines
trust the issuing CA.

For tenant subdomains, uncomment the wildcard block at the end of `Caddyfile`
and use a wildcard certificate.

## 8. Start

```bash
docker compose up -d
docker compose ps
```

The first start takes a few minutes: the database is migrated and scanner
databases download. Wait until every service is `running` and `api` is
`healthy`. Then:

```bash
curl -fsS https://artifacts.acme.com/api/v1/health/live && echo
curl -fsS https://artifacts.acme.com/api/v1/health/ready && echo
```

**ClamAV signatures** download at the first start and are then checked for
updates 12 times a day. Without internet access, set `CLAMAV_FRESHCLAM=false`
and put the signature files in the `clamav` volume yourself. Until the
signatures are there, malware scans fail, and downloads of what was scanned in
the meantime are refused. Scan those artifacts again afterwards.

## 9. First sign-in and hand-over

1. Open `https://artifacts.acme.com` and sign in as `BOOTSTRAP_ADMIN_USERNAME`
   with the password in `secrets/admin_password`. Change it.
2. Configure single sign-on (OIDC or SAML) in the admin settings. Register
   `https://artifacts.acme.com/api/v1/auth/sso/callback` (OIDC) or
   `https://artifacts.acme.com/api/v1/auth/sso/saml/<provider-id>/acs` (SAML)
   with the identity provider. See [OIDC_INTEGRATION.md](OIDC_INTEGRATION.md)
   and [SAML_SSO.md](SAML_SSO.md).
3. Create repositories, then API keys for build systems.
4. Record the audit-log public key outside SecureStor:
   `GET /api/v1/audit/integrity/public-key`.
5. Take the first backup (step 11) and store it off the server.

## 10. Connect clients

Create an API key in the UI (`<key_id>:<secret>`). Full details are in
[NATIVE_REGISTRIES.md](NATIVE_REGISTRIES.md).

```bash
# Docker
docker login artifacts.acme.com -u ci -p '<key_id>:<secret>'
docker push artifacts.acme.com/<repository>/team/myapp:1.0

# npm
npm config set @acme:registry https://artifacts.acme.com/npm/<repository>/
npm config set //artifacts.acme.com/npm/<repository>/:_authToken '<key_id>:<secret>'

# pip: the API key as shown when created (it already contains the key ID), with its ":" written as %3A
pip install --index-url 'https://__token__:<key_id>%3A<secret>@artifacts.acme.com/pypi/<repository>/simple/' my-package
```

## 11. Backups

```bash
./backup.sh          # online
./backup.sh --stop   # stops the API briefly for an exact copy
```

Each backup in `backups/<timestamp>/` holds the database, the storage volume
(artifacts and the audit checkpoint key) and `.env`, `secrets/`, `certs/`,
with checksums. **It contains every secret of the installation:** copy it,
encrypted, to storage off the server.

The AWS KMS key is **not** in the backup. Without it, restored artifacts
cannot be decrypted.

Schedule it daily, for example in `/etc/cron.d/securestor`:

```
30 2 * * * root cd /opt/securestor/securestor-compose-<version> && ./backup.sh >> backups/backup.log 2>&1
```

Practise a restore on a spare server once:

```bash
./restore.sh backups/<timestamp>
```

## 12. Upgrades

1. `./backup.sh --stop`
2. Unpack the new bundle **next to** the current folder, and copy over `.env`,
   `secrets/`, `certs/` and `backups/`.
3. Set `SECURESTOR_VERSION` in `.env` to the new version.
4. `docker compose pull && docker compose up -d`

The database is migrated on start, and **migrations cannot be undone**. To
go back, restore the backup from step 1 with the old bundle.

From an image that ran the API as root (before the non-root change), the first
start hands the storage volume to the `securestor` user. On a large store this
takes a while.

## 13. Security checklist

- [ ] HTTPS certificate from a CA your clients trust; ports 80/443 only.
- [ ] `.env`, `secrets/`, `certs/` and backups readable by root only, and
      backups stored encrypted off the server.
- [ ] KMS key with rotation enabled and an IAM policy limited to that key.
- [ ] First admin password changed; SSO configured; local accounts limited.
- [ ] `DOWNLOAD_GATE_MODE=block` (the default).
- [ ] Audit public key recorded outside SecureStor; `🚨 [AUDIT]` log lines
      alerted on.
- [ ] Images pinned by digest and their signatures verified.
- [ ] Docker and the OS patched; Docker logs rotated (the bundle limits each
      service to 5 × 50 MB).

## 14. Troubleshooting

```bash
docker compose ps -a
docker compose logs --tail=100 api     # or proxy, frontend, postgres, redis, opa
```

| Symptom | Cause and fix |
|---|---|
| `docker compose config` says `required variable … is missing a value` | Set that variable in `.env` (secrets come from `./init.sh`). |
| `api` unhealthy; log: `BOOTSTRAP_ADMIN_USERNAME must be set explicitly` | Set `BOOTSTRAP_ADMIN_USERNAME` and `BOOTSTRAP_ADMIN_EMAIL`. |
| `api` exits; log mentions `ENCRYPTION_MODE=mock is not allowed` or KMS errors | Check the AWS settings, the key policy and outbound access to `kms.<region>.amazonaws.com`. |
| `api` exits; log mentions `sslmode=verify-full` or a certificate error | `certs/postgres/` is missing or was regenerated after the database started. Run `./init.sh` again (it keeps existing files) and restart. |
| Browser cannot connect | DNS points elsewhere, the firewall blocks 443, or `SECURESTOR_DOMAIN` differs from the host name in the browser (Caddy answers only for that name). |
| Certificate warning, or `docker login` fails with `x509` | The client does not trust the CA that issued the certificate. |
| `opa` log: `rego_parse_error: unexpected package keyword` | Policies from an older bundle. Use the policies from the current bundle. |
| Pushes of large images fail | Raise `MAX_FILE_SIZE`, and check disk space with `df -h` and `docker system df`. |

## Known limitations

- The key service is a local master key or AWS KMS. Others are not supported yet.
- One server: no automatic failover. For high availability use Kubernetes
  ([CUSTOMER_DEPLOYMENT.md](CUSTOMER_DEPLOYMENT.md)).
- The native Docker, npm and PyPI registries are tested at protocol level, not
  yet with every client version. Test your build tools during acceptance.
- Air-gapped transfer bundles (see `README.md`, "Offline sites") carry
  artifacts with their metadata, but a `docker pull` or `npm install` of
  imported content has not yet been tested end to end. Bundle contents are
  signed, not encrypted.
