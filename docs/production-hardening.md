# Production Hardening Guide

This guide covers security hardening and production best practices for SecureStor deployments.

## Table of Contents

- [Security Baseline](#security-baseline)
- [Authentication & Authorization](#authentication--authorization)
- [Network Security](#network-security)
- [Data Protection](#data-protection)
- [System Hardening](#system-hardening)
- [Monitoring & Auditing](#monitoring--auditing)
- [Compliance](#compliance)
- [Incident Response](#incident-response)

## Security Baseline

### Pre-Deployment Security Checklist

- [ ] Change all default passwords
- [ ] Generate strong random secrets
- [ ] Enable TLS/SSL for all services
- [ ] Configure firewall rules
- [ ] Set up network segmentation
- [ ] Enable audit logging
- [ ] Configure backup strategy
- [ ] Set up monitoring and alerts
- [ ] Review and harden container images
- [ ] Implement secrets management
- [ ] Configure rate limiting
- [ ] Enable RBAC
- [ ] Set up vulnerability scanning
- [ ] Document security procedures

Every `ENVIRONMENT` except `development`, `dev`, `local` and `test` has the rules of production, also `staging` or a name with a typing error. Without the setting, the server runs as development. In production the API refuses to start if `JWT_SECRET` is shorter than 32 characters or still a sample placeholder, or if `ENCRYPTION_MODE=mock`. A [published secret](#replace-a-published-secret) is refused in every environment.

## Authentication & Authorization

### Multi-Factor Authentication (MFA)

Password sign-in supports a second step with an authenticator app
(TOTP, RFC 6238), plus ten single-use recovery codes. Users set it up under
**Two-step verification**; tenant administrators choose who must use it.

| Setting | Default | Meaning |
|---|---|---|
| `MFA_MINIMUM_POLICY` | `admins` in production, `off` in development | Platform floor: `off`, `admins` or `all`. Tenants can be stricter, never laxer. |
| `MFA_SECRET_KEY` | derived from `JWT_SECRET` (logged as a warning) | At least 32 bytes. Encrypts authenticator secrets (AES-256-GCM) and signs the sign-in challenge. Set it, and keep it apart from `JWT_SECRET`. |
| `MFA_ISSUER` | `SecureStor` | Name shown in authenticator apps. |

- A required user who has not set it up is taken through setup at sign-in.
- Wrong codes count toward the sign-in lockout. Codes cannot be replayed.
- Turning it off or using a recovery code sends a security notification.
- Users with MFA cannot use their password for registry clients (Docker, npm, pip, Maven, Helm). They use API keys instead.
- Single sign-on users get MFA from their identity provider.

### Single Sign-On

Tenant administrators set up OpenID Connect or SAML providers in the web interface
(Admin → SSO). There are no environment variables for them, except
`OUTBOUND_ALLOW_PRIVATE` when the identity provider has an internal address. See
[OIDC_INTEGRATION.md](OIDC_INTEGRATION.md) and [SAML_SSO.md](SAML_SSO.md).

### API Key Security

Users create keys in their profile and choose the scopes, an expiry date and rate
limits for each key. A key cannot get a scope that its owner's role does not allow, and
it stops working when the owner's account is deactivated.

- Use a separate key for each system, with only the scopes it needs.
- Set an expiry date on every key. Keys without one do not expire.
- Review the keys of the tenant regularly (`GET /api/v1/keys` as an administrator) and
  revoke unused ones.

See [API_KEY_USAGE_GUIDE.md](API_KEY_USAGE_GUIDE.md).

### Role-Based Access Control (RBAC)

The first start creates the roles `admin`, `artifact_admin`, `security_admin`,
`developer`, `auditor` and `viewer`. Give each user the smallest role that fits.
[ACCESS_CONTROL.md](ACCESS_CONTROL.md) lists what each role may do.

## Network Security

### Firewall Configuration

**Ubuntu/Debian (UFW):**

```bash
# Allow SSH (be careful!)
sudo ufw allow 22/tcp

# Allow HTTP/HTTPS
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp

# Deny all other incoming
sudo ufw default deny incoming
sudo ufw default allow outgoing

# Enable firewall
sudo ufw enable

# Check status
sudo ufw status verbose
```

**RHEL/CentOS (firewalld):**

```bash
# Allow HTTP/HTTPS
sudo firewall-cmd --permanent --add-service=http
sudo firewall-cmd --permanent --add-service=https

# Deny PostgreSQL/Redis from external
sudo firewall-cmd --permanent --remove-port=5432/tcp
sudo firewall-cmd --permanent --remove-port=6379/tcp

# Reload firewall
sudo firewall-cmd --reload
```

### TLS/SSL Configuration

**Strong TLS Configuration:**

```nginx
# Nginx TLS hardening
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384';
ssl_prefer_server_ciphers on;
# Post-quantum hybrid key exchange; needs nginx built with OpenSSL 3.5+
ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;
ssl_session_cache shared:SSL:10m;
ssl_session_timeout 10m;
ssl_stapling on;
ssl_stapling_verify on;

# HSTS
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

# Security headers
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-XSS-Protection "1; mode=block" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
```

### Rate Limiting

Protect against DDoS and brute force:

```nginx
# Nginx rate limiting
limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;
limit_req_zone $binary_remote_addr zone=api:10m rate=100r/s;

server {
    location /api/v1/auth/login {
        limit_req zone=login burst=5 nodelay;
    }
    
    location /api {
        limit_req zone=api burst=200 nodelay;
    }
}
```

**Application-level rate limiting** (on by default; shared through Redis
across replicas, in memory when Redis is unavailable; never fails open):

| Setting | Default | Applies to |
|---|---|---|
| `RATE_LIMIT_ENABLED` | `true` | All limits below |
| `RATE_LIMIT_AUTH_PER_MINUTE` | `20` per IP | Sign-in, password reset, invitations, MFA, SSO |
| `RATE_LIMIT_IP_PER_MINUTE` | `3000` per IP | Every other request |
| `RATE_LIMIT_REGISTRY_PER_MINUTE` | `12000` per IP | `/v2`, `/npm`, `/pypi`, `/maven`, `/nuget`, `/go`, `/cargo`, `/apt`, `/rpm`, `/conan`, `/hf`, `/terraform`, `/helm` |
| `RATE_LIMIT_PUBLIC_PER_MINUTE` | `600` per IP | Public security advisories, `/csaf`, and the link to unsubscribe, `/api/notices` |
| `RATE_LIMIT_USER_PER_MINUTE` | `1200` per user | Signed-in API calls |
| `TRUSTED_PROXIES` | loopback and private networks | Peers whose `X-Forwarded-For` is believed. List your load balancers' CIDRs, or `none`. |

Limited requests get `429` with `Retry-After` and `RateLimit` headers.

**Sign-in lockout** works per source, as Microsoft Entra smart lockout does,
so an attacker cannot lock a user out from elsewhere:

- 5 failures for one user from one IP lock that pair for 15 minutes.
- 30 failures from one IP block that IP for 15 minutes.
- 20 failures for one user from unfamiliar IPs in an hour lock the account for 30 minutes, for unfamiliar IPs only. An IP becomes familiar for 30 days after a successful sign-in.

### Network Segmentation

Use Docker networks or Kubernetes NetworkPolicies:

```yaml
# Kubernetes NetworkPolicy
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: securestor-network-policy
  namespace: securestor
spec:
  podSelector:
    matchLabels:
      app: securestor-api
  policyTypes:
  - Ingress
  - Egress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: securestor-frontend
    - podSelector:
        matchLabels:
          app: nginx-ingress
    ports:
    - protocol: TCP
      port: 8080
  egress:
  - to:
    - podSelector:
        matchLabels:
          app: postgres
    ports:
    - protocol: TCP
      port: 5432
  - to:
    - podSelector:
        matchLabels:
          app: redis
    ports:
    - protocol: TCP
      port: 6379
```

## Data Protection

### Encryption at Rest

**Database encryption:** PostgreSQL has no built-in encryption of its data files. Use an
encrypted disk or volume, or the encryption option of your managed database.

**Artifact encryption** (AES-256-GCM, one data key per tenant protected by a key service):

```bash
ENCRYPTION_ENABLED=true
ENCRYPTION_ENFORCED=true      # refuse to store an artifact that cannot be encrypted
ENCRYPTION_MODE=local         # or aws; mock is refused in production
LOCAL_KMS_KEY_FILE=/run/securestor/kms/master.key
```

`local` reads a 256-bit master key (hex) from a file; create it with
`openssl rand -hex 32`. Back it up separately from the data: without it, encrypted
artifacts cannot be read. `aws` uses the AWS KMS key named in `AWS_KMS_KEY_ID`.

### Encryption in Transit

Force TLS for all connections:

```bash
# PostgreSQL - require SSL
ssl = on
ssl_cert_file = '/etc/ssl/certs/server.crt'
ssl_key_file = '/etc/ssl/private/server.key'
ssl_ca_file = '/etc/ssl/certs/ca.crt'

# Require SSL for all connections
hostssl all all 0.0.0.0/0 md5

# Redis - require TLS
tls-port 6379
port 0
tls-cert-file /etc/redis/certs/redis.crt
tls-key-file /etc/redis/certs/redis.key
tls-ca-cert-file /etc/redis/certs/ca.crt
```

### Secrets Management

SecureStor reads its secrets from environment variables and mounted files. To keep them in
HashiCorp Vault or a cloud secret manager, use a tool that turns them into Kubernetes
Secrets or files, such as External Secrets Operator or Vault Agent.

**Using Kubernetes Secrets with encryption:**

```bash
# Enable encryption at rest for Kubernetes secrets
# Add to kube-apiserver configuration:
--encryption-provider-config=/etc/kubernetes/encryption-config.yaml

# encryption-config.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
    - secrets
    providers:
    - aescbc:
        keys:
        - name: key1
          secret: <base64-encoded-32-byte-key>
    - identity: {}
```

### Backup Encryption

Encrypt all backups:

```bash
#!/bin/bash
# Encrypted backup script

DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_DIR="/secure/backups"
ENCRYPTION_KEY="/secure/backup.key"

# Database backup with encryption
pg_dump -U securestor securestor | \
  gzip | \
  openssl enc -aes-256-cbc -salt -pbkdf2 -pass file:$ENCRYPTION_KEY \
  > $BACKUP_DIR/db_${DATE}.sql.gz.enc

# Artifacts backup with encryption
tar -czf - /data/artifacts | \
  openssl enc -aes-256-cbc -salt -pbkdf2 -pass file:$ENCRYPTION_KEY \
  > $BACKUP_DIR/artifacts_${DATE}.tar.gz.enc

# Upload to S3 with server-side encryption
aws s3 cp $BACKUP_DIR/db_${DATE}.sql.gz.enc \
  s3://securestor-backups/ \
  --server-side-encryption AES256
```

### Running more than one API replica

Several replicas behind a load balancer need shared state in four places.

**Blob storage.** Set `BLOB_BACKEND` to `s3`, `gcs` or `azure` and `BLOB_BUCKET` (Helm: `storage.objectStore`). Every replica then reads and writes the same bucket, Docker chunked uploads are staged in it under `uploads/`, and the pod keeps only temporary files. Erasure coding is off in this mode, because the store keeps its own redundancy.

| Setting | Meaning |
|---|---|
| `BLOB_BACKEND` | `s3`, `gcs` or `azure`; empty or `local` for local erasure-coded disks. This is the zone Default; more places can be added as [storage zones](#storage-zones) |
| `BLOB_BUCKET`, `BLOB_PREFIX` | Bucket (Azure: container) and an optional key prefix |
| `BLOB_S3_REGION`, `BLOB_S3_ENDPOINT`, `BLOB_S3_FORCE_PATH_STYLE` | Region; endpoint and path-style addressing for MinIO, Ceph RGW or R2 |
| `BLOB_S3_SSE`, `BLOB_S3_KMS_KEY_ID` | Server-side encryption: `AES256` or `aws:kms` with a key |
| `BLOB_AZURE_ACCOUNT_URL` | `https://<account>.blob.core.windows.net` (Workload Identity or managed identity) |
| `BLOB_PART_SIZE_MB` | Upload part size, default 16 (minimum 5) |

**Platform Admin → Storage** shows the main storage and can test another store for it: it writes, reads, lists and deletes one small object, says which step fails and why, and lists the settings to add.

Credentials come from the platform: IRSA or EKS Pod Identity, GKE Workload Identity, or Azure Workload Identity. Give the role read, write, delete and list on the bucket only. On the bucket:
- Turn on versioning, and replication to a second region for disaster recovery. Backups then cover the database only.
- Add a lifecycle rule that deletes noncurrent versions after your retention period.
- Add a rule that deletes objects under `uploads/` after one day, which clears pushes that clients abandoned.
- Block public access.

To try these settings without a cloud account, see [testing cloud storage locally](CLOUD_STORAGE_TESTING.md).

To move an existing installation to a store set with `BLOB_*`, copy the blobs, then start the API with the `BLOB_*` settings:

```bash
/app/blobcopy -storage /app/storage -dry-run
/app/blobcopy -storage /app/storage
```

`blobcopy` checks every copy's SHA-256 and skips blobs already copied. Run it once while the API is still serving, then again after writes are stopped.

#### Storage zones

A zone is a place for files. The zone **Default** is the storage described above. A platform administrator can add others in **Platform Admin → Storage**, and each repository keeps its files in one zone. So confidential files can stay on your own disks while others are in a cloud.

**Before you add a zone**, update every API server. Until then the page names the servers that are missing and refuses. Zones in object stores need `ENCRYPTION_ENABLED=true` and a real key service, not `ENCRYPTION_MODE=mock`.

**Add a zone.** Choose the provider and enter a bucket that exists and is empty of SecureStor data. The test also uploads a file in parts, reads part of it and lists many objects, because some S3-compatible products differ there. Nothing is saved unless it passes. Notes:

- Without typed keys, the servers use their own identity (IRSA, Workload Identity). Typed keys are saved encrypted.
- For a storage with a certificate of your own authority, paste that certificate under "More settings".
- Choose which organizations may use the zone. Each organization sets its default for new repositories under **Replication**.
- **A folder, such as a network drive.** The page never asks for a path. Approve the folder first, in the settings of every API server: `STORAGE_ZONE_DIRS=nas=/mnt/nas,archive=/mnt/archive`. Each name can have one zone. The folder may not overlap with SecureStor's own folders, and the user of the server (1000 in the image) must be able to write there. With Helm, use `storage.zoneVolumes`. Files in such a zone are not encrypted by the zone, and they do not survive the loss of the drive.
- If `BLOB_BACKEND` is a bucket, you can also add one zone on the servers' disks (`STORAGE_PATH`). All API servers must then share these disks.

**Files may not leave this zone.** With this option:

- files are not copied to storage nodes, and copies that exist are recalled;
- unfinished uploads are kept in the zone, and the shared proxy cache is not used;
- `blobcopy` and `replicate-s3` leave these repositories out and list them;
- only a platform administrator can move a repository out, with a reason that is recorded in the audit log;
- scan workers get the files only if you mark them as [inside the zones](SCAN_WORKERS.md#storage-zones). **With `SCAN_EXECUTION=worker`, set this up first: until then, scans of these files fail;**
- found secrets are not tried at their provider, and a Maven POM cannot choose which servers are asked;
- a file that is uploaded to a repository in another zone as well is reported to the administrators, or refused. Choose which in the zone's settings. Files are compared as a whole: an image by its manifest, not by its layers.

Package names are a choice of their own, for every zone: **Scanners may look up package names on the internet**. Without it, OSV-Scanner does not run, and its scans are marked as incomplete. Newer versions are not looked up either.

It does not cover:

- people and programs that may read the repository: they can download its files;
- the database with names, checksums and scan results, and its backups and replicas;
- SecureStor's backups, which contain the files on disks and in folders. They are encrypted. State on the page where `BACKUP_DIR` is; SecureStor cannot check it;
- temporary copies on the disk of the server or worker that scans or unpacks a file, and the proxy cache on the servers' disks.

**If a drive is not mounted,** its zone is unavailable: requests get `503`, and nothing is written to the empty folder on the server's own disk. The page names the servers that do not see the drive. Files are not reported as deleted, and backups fail instead of leaving them out.

**Move a repository** in its tab **Storage**. New files go to the new zone at once. The others are copied one by one, read back and compared, and only then deleted in the old zone. Uploads and downloads go on, and another server continues if one stops. The tab says what a move waits for. Old files in a bucket are kept for an hour for downloads that are still running. **If the bucket has versioning, the provider keeps deleted files** until its lifecycle rule removes them.

**Encryption and recovery.** Files in object store zones are encrypted with AES-256-GCM before they are sent. Their names in the bucket are random. To read them you need three things: the bucket, a backup of the **database**, and the **master key** (`LOCAL_KMS_KEY_FILE` or the AWS KMS key). Without the last two, nobody can recover them.

**Backups.** SecureStor's own backups contain the files on the servers' disks and in folder zones, but not those in object store zones. Turn on versioning or replication at the provider. A folder zone can be left out if its drive has a backup of its own. To restore one, mount the drive and approve the folder under the same name first. On a new, empty drive, also create the folder that the error message names. **Copies of files from other zones are left out**, because they are made again from the files. So a copy in a folder zone does not bring the files of an object store zone into the backup. Copies less than an hour old can be included. After `backup restore`, SecureStor reads every copy again before it counts, and makes missing ones again. At a cloud provider, this reading can cost money. If you restore the database with other tools, run `UPDATE blob_copies SET state = 'waiting', lease_until = NULL` as a role that row level security does not limit.

**If a bucket does not answer,** only its repositories fail, with `503`. The servers stay ready, and other repositories work as usual. SecureStor never stores a file in another zone instead.

**A copy of the production database**, for staging for example, points at the production buckets. Do not start it with access to the master key or the network of the buckets.

**Copies in another zone** (Enterprise plan). A zone can copy its files to others: choose **Copies** at the zone in **Platform Admin → Storage**. For example, a zone on your disks copies to a second drive, or a cloud zone to a bucket at another provider.

- An upload does not wait for its copies. If a target is down, SecureStor tries again until it has all of them. Files that were there before are copied after new ones. Update every API server first.
- The page shows how many files are copied, since when the oldest waits, and the last error. The alert `StorageZoneCopiesWaiting` reports files that wait for more than an hour. A target that is down does not affect readiness.
- **A zone that files may not leave copies only to zones with the same rule.**
- Only files of organizations that may use the target are copied. The organization's switch for copies and **Never copy** of a repository count here, too, and recalling copies covers zones.
- **Copies are not a backup.** Deleting or overwriting a file does the same to its copies. And without the database and the master key, nobody can read copies in an object store.
- If the plan ends, existing targets go on and stay readable. Only new ones need the plan.

**If a zone with copies fails,** files are read from a copy, and a running download goes on from it. Only a copy of the present version is used. A file without one gives an error. **Uploads to the zone fail** until it is back: SecureStor does not put them elsewhere. The page and the alert `StorageZoneReadFromCopies` say so. If the zone will not be back soon, choose **Change the main zone**. The page first lists the files that have no copy. Nothing switches by itself.

**When a zone is back,** for example with a new drive, choose **Check the files**. Every file in the zone is read, and damaged or missing ones are restored from a copy. At a cloud provider, reading everything can cost money. The page counts and names files that have no good copy: restore those from a backup.

**The check also finds strangers.** After reading the files it lists what the zone really holds, and reports files that the database does not mention. It removes nothing. They can be left from an older version or a restored backup, or somebody put them there. In a bucket it looks only below `files/`, where SecureStor writes, so other objects of yours are not reported. No check runs by itself: start one regularly, for example before you make a report.

**A signed report of where files are** (Enterprise plan). **Compliance → Where Our Files Are** shows administrators and auditors the zones of an organization or a repository, with their rules, moves, exceptions and the results of the latest checks. Two downloads are offered:

- **Signed report (JSON)**: names every file with its version, SHA-256, zone, since when it is there, and its copies. It is an in-toto statement in a DSSE envelope, signed with the key of the audit log, and names no people. The reasons given for moves and exceptions are in it as they were entered.
- **PDF**: for reading, with the first 1,000 files. It is not signed; the signed report is attached to it.

An auditor checks the signed report without SecureStor:

```bash
securestor-cli promotion-keys -o securestor-keys.pem    # once, from your server
securestor-cli verify-storage-report securestor-storage.json --key securestor-keys.pem --csv files.csv
```

Any changed byte is found, so do not reformat the file. `--csv` writes the list of files to a table. The command prints problems and what is incomplete, but exits with 0 if the report is genuine.

- **A report is marked incomplete** while files are being recorded or moved, while old files are not removed yet, or if the audit log does not verify. SecureStor begins to record the place of each file only when there is a second zone. Until then every report is incomplete.
- One report lists up to 200,000 files. Above that, make one for each repository. One report is made at a time on each server. A large one needs several hundred megabytes of memory for a short time.
- **What it cannot say** is part of it: it does not show that nobody copied a disk, a snapshot or a bucket. Where network drives and backups are is repeated as the administrator stated it.

**Going back to an older version** is possible only while no file is outside Default and no zone has copies. Turn the copies off, move the repositories back and delete zones in folders first; the down migration refuses otherwise.

**Background jobs.** The compliance scheduler, tenant purge, audit-chain checkpoints and replication-node health checks each run on one replica at a time. Each job's leader holds a PostgreSQL session advisory lock, and another replica takes over within about 15 seconds of the leader's database session ending. The `securestor_leader{job}` metric shows which replica leads which job. Session-level locks need a direct or session-pooled database connection, not a transaction-mode PgBouncer.

**Scans.** Requests queue scans in PostgreSQL (`scan_jobs`), and every replica runs a fixed number of scan workers that take jobs from the shared queue. If a replica dies mid-scan, the scan's lease runs out and another replica runs it again, up to three attempts. On shutdown, scans still running after `SCAN_DRAIN_SECONDS` go back to the queue instead of failing.

| Setting | Default | Meaning |
|---|---|---|
| `SCAN_WORKERS` | `SCAN_CONCURRENCY` (half the CPUs, at least 2) | Scan workers per replica |
| `SCAN_TENANT_MAX_RUNNING` | `SCAN_WORKERS` | Most scans one tenant may run at once across the cluster |
| `SCAN_QUEUE_MAX_PER_TENANT` | 5000 | Most scans one tenant may have waiting; more get HTTP 429 |
| `SCAN_DRAIN_SECONDS` | 30 | Time running scans get to finish on shutdown |
| `SCAN_POLL_SECONDS` | 2 | How often idle workers check the queue |

Watch `securestor_scan_queue_depth`, `securestor_scan_workers_busy` and `securestor_scan_jobs_total{outcome}`.

**Real-time updates.** With Redis configured, WebSocket events are published on the `securestor:realtime:v1` channel and delivered by every replica to its own clients. Delivery is at most once, and the UI reloads its data when it reconnects. Without Redis, each replica's clients see only that replica's events.

Web-UI resumable uploads (`/api/v1/artifacts/upload/*`) still keep their session in the replica's memory, so enable session affinity on the ingress for that path.

### Database connections

Each API server keeps its own pool of connections to PostgreSQL. When all are in use, requests wait
for a free one. More connections help only until PostgreSQL is busy itself.

| Setting | Default | Meaning |
|---|---|---|
| `DB_MAX_OPEN_CONNS` | `25` (`50` in `deploy/compose`) | Connections one API server opens at most, 20 or more |
| `DB_MAX_IDLE_CONNS` | `5` (`50` in `deploy/compose`) | How many of them stay open while unused |

**Number of API servers × `DB_MAX_OPEN_CONNS` must stay below `max_connections` of PostgreSQL**,
with some room for migrations, backups and your own access. PostgreSQL accepts 100 unless you change
it. With the default of 25, that is enough for three API servers, not for four. Count the highest
number that autoscaling can start (`maxReplicas`), and the extra servers that run during a rolling
update. Beyond the limit, PostgreSQL refuses connections and requests fail.

About a dozen connections are always in use, one for each background job. With several servers they are
spread over all of them. The server refuses to start with a limit below 20, because too few would be
left for requests.

For more servers, raise `max_connections`. In the Helm chart, change the limit in `api.extraEnv`:

```yaml
api:
  extraEnv:
    - { name: DB_MAX_OPEN_CONNS, value: "50" }
```

### Schema migrations

The API server applies pending schema versions at start. In production, run them as a separate step with the schema-owner credentials and let the server only check:

```bash
/app/migrate -db "$DATABASE_MIGRATION_URL" status
/app/migrate -db "$DATABASE_MIGRATION_URL" up
```

Then start the API with `MIGRATE_ON_START=false`: it refuses to start while any version is pending, so the runtime role never needs DDL rights. `migrate down -steps 1` rolls back the latest version; the baseline (version 1) cannot be rolled back. Take a backup before `up` or `down`.

## System Hardening

### Container Security

**Use minimal base images:**

```dockerfile
# Use distroless or alpine base
FROM gcr.io/distroless/static-debian11

# Or use Alpine with security updates
FROM alpine:3.18
RUN apk update && apk upgrade
```

**Run as non-root user:**

```dockerfile
# Create non-root user
RUN addgroup -g 1000 securestor && \
    adduser -D -u 1000 -G securestor securestor

# Switch to non-root user
USER securestor

# Set working directory
WORKDIR /app
```

**Scan images for vulnerabilities:**

```bash
# Using Trivy
trivy image securestor/api:latest

# Using Grype
grype securestor/api:latest

# Using Snyk
snyk container test securestor/api:latest
```

### Resource Limits

**Docker Compose:**

```yaml
services:
  api:
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 4G
          pids: 100
        reservations:
          cpus: '1'
          memory: 2G
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /tmp
```

**Kubernetes:**

```yaml
containers:
- name: api
  resources:
    limits:
      cpu: 2000m
      memory: 4Gi
    requests:
      cpu: 1000m
      memory: 2Gi
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop:
      - ALL
```

### Database Hardening

**PostgreSQL:**

```sql
-- Disable unnecessary extensions
DROP EXTENSION IF EXISTS plpythonu;

-- Restrict network access
-- In pg_hba.conf:
hostssl all all 10.0.0.0/8 md5
host all all 127.0.0.1/32 md5
local all all md5

-- Set connection limits
ALTER ROLE securestor CONNECTION LIMIT 100;

-- Enable query logging
log_statement = 'ddl'
log_duration = on
log_line_prefix = '%t [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h '

-- Enable audit logging
pgaudit.log = 'all'
pgaudit.log_level = 'log'
```

**Redis:**

```bash
# Disable dangerous commands
rename-command FLUSHDB ""
rename-command FLUSHALL ""
rename-command CONFIG ""
rename-command SHUTDOWN ""

# Set maxmemory policy
maxmemory 2gb
maxmemory-policy allkeys-lru

# Enable AOF for persistence
appendonly yes
appendfsync everysec
```

### Tenant Isolation (Row-Level Security)

Every tenant-owned table has a `tenant_isolation` policy. For every
authenticated request (web API, registry clients, Helm), the database
connection is tagged with the caller's tenant (`app.tenant_id`) just before
each statement. Postgres then returns and accepts only that tenant's rows,
even when a query has no tenant condition. Platform-admin routes run with an
explicit system scope.

Requirements:

1. **Connect as a non-owner role.** Superusers and `BYPASSRLS` roles ignore policies. Set `DATABASE_MIGRATION_URL` to the owner and `DATABASE_URL` to the application user. The server provisions it and refuses a privileged role in production.
2. **Use session pooling.** The tenant tag is a session setting applied per statement. PgBouncer in *transaction* mode can move a client between server connections between statements, so use session mode or connect directly. If you cannot, set `TENANT_RLS_SCOPE=false` (isolation then relies on the application's queries).
3. **Strict mode** (`TENANT_RLS_STRICT=true`) also denies statements that run with no scope, such as unmarked background jobs. Before you turn it on, check `GET /api/v1/admin/tenants/rls` on every replica: `unscoped_statements` must stay flat under normal load.

| Setting | Default | Meaning |
|---|---|---|
| `TENANT_RLS_SCOPE` | `true` | Tag connections with the request's tenant |
| `TENANT_RLS_STRICT` | `false` | Deny unscoped statements on tenant tables |

### Copies on storage nodes

SecureStor copies every stored file to the tenant's storage nodes (**Administration →
Replication**). A new installation has none, so files are only in the main storage. There are two ways to
set up nodes:

- **In every edition:** name folders on other disks in `REPLICATION_BUCKETS`, separated by `:`. They become
  nodes of every tenant.
- **With the Enterprise plan:** a platform administrator adds buckets or folders on the Replication page.

If the plan ends, existing nodes stay and still get copies. If a node cannot be reached, its copies are tried
again. This covers uploads, but not packages fetched from public registries: those are copied when they are
fetched again.

**For new installations, [copies in another zone](#storage-zones) are the better choice.** Files are never
read from a node, and nodes get copies of the zone Default only. To turn a node into a zone, choose **Replace by a zone**
in **Platform Admin → Storage**. The zone is in the same bucket or folder. When it has all files, the old copies
are deleted, and the node with them. Until then it can need the space twice. A folder has to be approved first with
`STORAGE_ZONE_DIRS`. Nodes of other organisations in the same place are replaced with it. A node from
`REPLICATION_BUCKETS` stays in the list, switched off; take it out of that setting too.

A copy on the same disk as the original uses space and is lost together with it. Copies do not replace a
[backup](#backups-and-restore): deleting a file deletes its copies too.

**Upgrading.** Earlier versions made three nodes by themselves, the folders `/app/storage/node1` to
`node3`. Tenants that have them keep them, and nothing is deleted. The Replication page warns about nodes
on the same disk as the files and can stop copying and remove the copies. Make a backup on another disk
first. A node that you delete no longer comes back, unless it is in `REPLICATION_BUCKETS`.

**Temporary storage.** `STORAGE_TEMPORARY=true` says that `STORAGE_PATH` is deleted with the server. The
Helm chart sets it when `storage.objectStore.backend` is set. Nodes below `STORAGE_PATH` then get no
copies, and removals do not wait for them. Use a bucket as the node.

You decide whether files are copied, in every edition:

- **For the organisation:** the switch on the Replication page, or
  `PUT /api/v1/copies {"enabled": false}`. For administrators.
- **For one repository:** the tab **Copies**, or
  `PUT /api/v1/repositories/{id}/copies {"policy": "never"}`. For artifact administrators. You can also
  choose it when you create the repository. `inherit` follows the organisation.

Files that SecureStor fetched from public registries are copied as well, up to
`PROXY_LEGACY_CACHE_MAX_MB` each. Version lists and other indexes are not: they change all the time. What
was fetched before an upgrade is copied when it is fetched again.

If the setting cannot be read, nothing is copied. Files without copies are only in the main storage:
have a [backup](#backups-and-restore).

**Recall copies.** Turning copying off does not remove what was copied before. **Recall existing
copies** does, for a repository or the whole organisation. SecureStor

1. waits for copies that are still being made,
2. deletes the copies on every node, also on nodes that are switched off, and in buckets the older
   versions too,
3. looks at each node again. If something is left or a node cannot be reached, it tries again, at
   least once an hour. A disk that is not mounted counts as not reached,
4. signs a receipt when every node is clean.

Until then copying cannot be turned on again. If a node will never be back, cancel the recall; then
there is no receipt. Taking the node out of the settings does not finish a recall.

Check the receipt without SecureStor:

```bash
securestor-cli promotion-keys -o securestor-keys.pem    # once, from your server
securestor-cli verify-recall copy-recall.json --key securestor-keys.pem
```

It is an in-toto statement in a DSSE envelope, signed with the key of the audit log. It lists each node,
how many files were removed and when nothing was found any more, and names no people. What it does not
say is part of it:

- Nodes that were removed from the settings, or got another address, before the recall were not checked.
- Backups, snapshots and copies that somebody else made of a node are not covered. Neither is what a
  disk or provider keeps internally after a deletion.
- A bucket may not tell whether it keeps older versions. The receipt then says so. Give the key the
  permissions `s3:ListBucketVersions`, `s3:DeleteObjectVersion` and `s3:GetBucketVersioning`. Versions
  under an object lock cannot be deleted, so the recall stays open until the lock ends.
- The folder `proxy/` on a node holds packages that were fetched for no particular repository, or by
  versions before copy policies. Only a recall for the whole organisation removes it, and only if no
  other tenant uses the same node. Otherwise the receipt says that it was left.

During a rolling upgrade, servers of the earlier version still copy everything. Recall copies after all
servers run the new version.

### Deleting stored files

Deleting an artifact, a repository or a tenant also deletes its stored files:
on every shard volume or in the object store, and the copies on replication
nodes. This includes nodes that are switched off. A file that another artifact
in the repository still uses stays; for a Docker image these are the layers other
images share. Deleting the tag of a multi-platform image does not delete the
images of its platforms, which are artifacts of their own. Retention rules and erasure requests work
the same way. Automatic retention rules also keep untagged OCI referrers while their
subject manifest exists in the same repository and image. Once the last subject
record is gone, those referrers return to normal retention evaluation.

Layers that no image uses, because a push was refused or given up, are removed seven days after they
were uploaded. The same holds for files of a Hugging Face upload without a commit.

The delete queues the files (table `content_deletions`), and a job on one
replica removes them within seconds. If storage or a node cannot be reached, the
job tries again after 1 minute, then less often, at least once an hour. Look for
`stored content not removed yet` in the log. An erasure request shows how many
files are still to be removed, and its certificate says `removal pending for
some objects` until then; the end is added to the request's audit trail.

SecureStor writes the file `.securestor-node` to each local node, to notice
when its disk is not mounted. If you replace such a disk with an empty one, save
the node again in the replication settings; otherwise removals keep waiting for
the old disk.

It does not remove:

- **Backups.** They keep deleted content until they expire (backup retention).
- **Files of artifacts and repositories deleted by earlier versions**, and
  their copies.
- **Copies on a node you removed from the settings** or gave another path.
- **Copies of packages fetched by earlier versions, or for no particular
  repository** (`proxy/` on a node). They may serve several tenants. A
  [recall](#copies-on-storage-nodes) removes them.
- **The previous image of a Docker tag** that was pushed again. Its manifest and
  layers go with the repository. The same holds for layers of a push that was
  never finished.

### Deleting a tenant

When a tenant's deletion grace period ends, an hourly job deletes its database
rows, its stored files and their copies on replication nodes, and its transfer
bundles. If a file cannot be removed, the tenant stays and the job tries again
(`tenant purge failed` in the log). A node that is gone for good must therefore
be deleted from the tenant's replication settings first. Files that earlier
versions left behind are removed too, for every tenant the audit log records as
purged, but not their copies: remove those repository folders on the nodes
yourself.

### Backups and Restore

Backups cover the database (`pg_dump`, custom format) and the blob store
(`STORAGE_PATH` plus any `ERASURE_SHARD_PATHS`). Each part is streamed
through AES-256-GCM in 64 KiB authenticated chunks, under a fresh data key
wrapped by the KMS (`ENCRYPTION_MODE`). Nothing is written in clear text, and
memory use does not grow with the backup's size. The database is dumped
before the blobs, so every blob the rows point at is in the archive.

One backup or check runs at a time across all replicas: they compete for a
Postgres advisory lock, and each run is recorded in `backup_runs`. Platform
administrators see the backups under **Encryption & Backups**, where they can
also start one or check one; both go on when the page is closed. The Platform
Overview warns when the last backup failed or backups are late.

Unfinished uploads and scans' working files are left out.

| Setting | Default | Meaning |
|---|---|---|
| `BACKUP_ENABLED` | `true`, except with `ENCRYPTION_MODE=mock` | Scheduled backups. The key of the mock KMS is public, so its backups would not be protected. |
| `BACKUP_INTERVAL_HOURS` | `24` | How often |
| `BACKUP_RETENTION_DAYS` | `30` | Older backups are deleted. The newest 3 are always kept. |
| `BACKUP_DIR` | `<STORAGE_PATH>/backups` | Put it on another volume, or sync it to object storage with versioning or object lock. With Helm: `backups.volume`. On temporary storage (`STORAGE_TEMPORARY=true`) the backups are lost with the server, and it warns at the start. |
| `BACKUP_DATABASE_URL` | `DATABASE_MIGRATION_URL`, then `DATABASE_URL` | The schema owner, or a `BYPASSRLS` role that may read every table. An owner without superuser rights (managed PostgreSQL) works too. |
| `BACKUP_KEK_ID` | `AWS_KMS_KEY_ID` with AWS KMS, else `backup-kek-v1` | KMS key that wraps backup data keys. With AWS KMS, a key ARN or alias. |
| `BACKUP_INCLUDE_BLOBS` | `true` | `false` when blobs live on storage with its own replication |

The local KMS master key file (`LOCAL_KMS_KEY_FILE`) is never put in a
backup. Keep it, or access to the AWS KMS key, separately: backups cannot be
decrypted without it.

```bash
# Make, list and check backups
./main backup create
./main backup list
./main backup verify --id <backup-id>   # decrypts everything, checks hashes, reads the dump's catalogue

# Restore: stop the application first. The backup is verified in full before
# anything is changed; the database is restored in one transaction.
./main backup restore --id <backup-id> --yes
./main backup restore --id <backup-id> --database-url postgres://owner@drill-db/securestor --no-blobs --yes
```

With the Compose bundle, run the command in a new API container while the API
is stopped:

```bash
docker compose stop api
docker compose run --rm api /app/main backup restore --id <backup-id> --yes
docker compose up -d
```

To recover on a new server, start it with the same master key and copy the
backup's folder into its `BACKUP_DIR`. The restore creates the database role
`securestor_app` if it is missing; the application's own login is made when
the server starts. The server's PostgreSQL may be older than the client tools
in the image, but not older than the one the backup came from.

Restore is not available over the API: it replaces the live database. Run a
restore drill into a separate database at least quarterly. The `verify`
command checks a backup can be read, but only a drill proves you can recover
from it.

### Outbound Connections to Tenant-Supplied Hosts

Tenant administrators enter SMTP servers and OIDC issuers. The server refuses
to connect to loopback, private, link-local (including the cloud metadata
service `169.254.169.254`) and other internal ranges. It checks the address
actually dialled, so a hostname that resolves to an internal address, or
changes after a check, is refused. SMTP uses ports 25, 465, 587 or 2525 only.

If your identity provider or mail relay is internal, allow it explicitly:

```bash
OUTBOUND_ALLOW_PRIVATE=idp.corp.example,10.20.0.0/16   # host names or CIDRs; "all" turns the guard off
```

Issuers mapped with `SSO_OIDC_INTERNAL_URL_MAP` are trusted already.

### Secrets Required in Production

| Setting | Requirement |
|---|---|
| `JWT_SECRET` | 32+ random characters. Sample values are refused in every environment except development, dev, local and test. |
| `SMTP_ENCRYPTION_KEY` | 32+ random characters (`openssl rand -base64 32`). Required in production; it encrypts tenant SMTP passwords. |
| `ENCRYPTION_MODE` | `local` or `aws`; `mock` is refused in production and logged as a warning elsewhere. |
| `AUDIT_CHAIN_SIGNING_KEY` | Base64 32-byte Ed25519 seed (`openssl rand -base64 32`) from your secret store, or `AUDIT_CHAIN_KEY_FILE` on a mounted secret outside `STORAGE_PATH`. Required in production: it signs the audit checkpoints, and a key on the storage volume sits next to the data it protects. Upgrading: inject the existing `<STORAGE_PATH>/keys/audit-chain-ed25519.key` (see [AUDIT_LOG_INTEGRITY.md](AUDIT_LOG_INTEGRITY.md)). |
| `REDIS_URL` | Unset or empty in production, the server runs without Redis: several API replicas then do not share rate limits or real-time events. When set, it must be a `redis://` or `rediss://` URL with a password. Without TLS (`redis://`) it logs a warning instead of refusing startup, so Redis inside the Compose and Helm networks keeps working. With Sentinel (`REDIS_SENTINEL_URL`), `REDIS_URL` is required, as the Redis password comes from it, and `rediss://` needs TLS on the Sentinels as well as on Redis, with certificates valid for the host in `REDIS_URL`; an unset `REDIS_SENTINEL_PASSWORD` logs a warning. |

### Scanning Limits

Every artifact is checked for decompression bombs (ratio above 100x, over
10,000 files or 10 GB unpacked) by content before scanning, however it
arrived. `SCAN_CONCURRENCY` (default: half the CPUs, at least 2) caps the
scans running at once; the rest wait.

## Monitoring & Auditing

### Health and readiness probes

`/api/v1/health/live` and `/api/v1/health/ready` back the Kubernetes probes.
Readiness requires the database. It requires two healthy replication nodes
(one, if only one is named) only when `REPLICATION_BUCKETS` is set; without it, readiness does not depend
on node directories that nobody created. The health checker and the node
monitor run from server start to shutdown and stop with it.

### Audit Logging

The audit log is always on. It is kept in the database, linked in a hash chain, and
signed checkpoints make later changes detectable. Keep a copy of the public key outside
SecureStor. See [AUDIT_LOG_INTEGRITY.md](AUDIT_LOG_INTEGRITY.md).

The server log goes to standard output. `LOG_LEVEL` sets its level and `LOG_FORMAT` its
format. Collect it with your container platform.

### Metrics

`GET /metrics` serves Prometheus metrics: per-route request rate, errors and
latency (route templates only, so labels stay bounded), and
`securestor_security_events_total{event,reason}` for sign-in failures,
lockouts, rate limiting and MFA failures. Set `METRICS_TOKEN` and scrape with
`Authorization: Bearer <token>`; without it, only loopback and private-network
peers may scrape. Every response carries `X-Request-ID`; a 500 response shows
only that ID, and the detail is in the server log under it.

Suggested alerts: `rate(securestor_security_events_total{event="lockout"}[5m]) > 0.2`,
and a rise in `event="login_failed"` by an order of magnitude over the daily norm.

### Security Alerts

Sign-in lockout is built in (see [Rate Limiting](#rate-limiting)). Alert on the security
events, for example:

```yaml
# Prometheus alerting rules
groups:
- name: securestor-security
  rules:
  - alert: SignInLockouts
    expr: sum(rate(securestor_security_events_total{event="lockout"}[5m])) > 0.2
    for: 5m
    labels:
      severity: critical
    annotations:
      summary: "Many sign-in lockouts"

  - alert: HighFailedLoginRate
    expr: sum(rate(securestor_security_events_total{event="login_failed"}[5m])) > 10
    for: 5m
    labels:
      severity: warning
    annotations:
      summary: "High rate of failed sign-ins"
```

## Compliance

SecureStor has no switch that makes an installation compliant with GDPR, SOC 2 or HIPAA.
These features help with the technical part:

- Roles, multi-factor authentication and single sign-on
- A tamper-evident [audit log](AUDIT_LOG_INTEGRITY.md)
- Encryption of artifacts, and TLS for all connections
- Retention rules and erasure requests (see [Deleting stored files](#deleting-stored-files))
- Backups with checksums and a restore procedure (see [Backups and Restore](#backups-and-restore))
- The [Compliance Dashboard and evidence bundles](COMPLIANCE_DASHBOARD.md)

Policies, contracts, risk assessments and audits remain your responsibility.

## Incident Response

### Security Incident Playbook

1. **Detection**: Identify security incident
2. **Containment**: Isolate affected systems
3. **Eradication**: Remove threat
4. **Recovery**: Restore normal operations
5. **Lessons Learned**: Document and improve

### Emergency Response Commands

Set `API` to the address of your server and `ADMIN_TOKEN` to an administrator's token.

```bash
# Deactivate a user. This signs them out everywhere and stops their API keys.
curl -X PATCH "$API/api/v1/users/<user-id>" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"is_active": false}'

# Only sign a user out everywhere
curl -X POST "$API/api/v1/users/<user-id>/sessions/revoke" \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# List a user's API keys, then revoke one
curl "$API/api/v1/keys?user_id=<user-id>" -H "Authorization: Bearer $ADMIN_TOKEN"
curl -X DELETE "$API/api/v1/keys/<key_id>" -H "Authorization: Bearer $ADMIN_TOKEN"

# Suspend a tenant (platform administrators only); undo with .../reactivate.
# Also deactivate its users or revoke their API keys, as above.
curl -X POST "$API/api/v1/admin/tenants/<tenant-id>/suspend" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"reason": "Security incident"}'
```

Reset a password from the server; the new one is printed once and must be changed at
sign-in:

```bash
docker compose exec api ./main admin reset-password --username <username> --tenant <tenant-slug>
```

**Changing secrets:** replace the value in your secret store and restart every API
replica. A new `JWT_SECRET` signs everyone out. If `MFA_SECRET_KEY` is not set, it is
derived from `JWT_SECRET`, so users with two-step verification can no longer sign in unless you
[keep their setup](#replace-a-published-secret). Do not
replace the encryption master key or `SMTP_ENCRYPTION_KEY` this way: data encrypted with
the old key could no longer be read.

### Replace a published secret

The first commit of the public repository contained a `.env` file and certificates with their
private keys by mistake, see the advisory
[GHSA-96pv-88cr-rmrp](https://github.com/securestor/securestor/security/advisories/GHSA-96pv-88cr-rmrp).
Everyone can read them. SecureStor recognises them and does not start with this `JWT_SECRET`, or
with one of these certificates for scan workers, audit forwarding or the database.

**`JWT_SECRET`**

1. If `MFA_SECRET_KEY` is not set and people use two-step verification, keep their setup working.
   Otherwise their codes and recovery codes stop working, and they can no longer sign in. Set
   `MFA_SECRET_KEY` to the output of this command, with your **old** `JWT_SECRET`:

   ```bash
   printf 'securestor/mfa/root-from-jwt/v1|%s' "$OLD_JWT_SECRET" | openssl dgst -sha256 -binary | openssl base64
   ```

2. Set `JWT_SECRET` to a new value from `openssl rand -hex 48`.
3. Restart every API replica. Everyone has to sign in again.
4. Anyone could have signed in as any user before. Check the audit log and the lists of users and
   API keys for entries you do not know.

The key from step 1 comes from a published value, so the server warns about it at every start. Someone
with a copy of your database could read the authenticator secrets. To replace it, let users turn off
two-step verification, set `MFA_SECRET_KEY` to a value from `openssl rand -base64 32`, restart, and
let them set it up again.

**Certificates.** Create a new certificate authority and new certificates, and replace the old ones
everywhere. Look at your reverse proxy too: SecureStor cannot see which certificate it uses.

**Other keys.** If the server warns that a key for stored data was published, do not just replace it:
data encrypted with it could no longer be read. SMTP passwords can be entered again after a new
`SMTP_ENCRYPTION_KEY`. For other keys, make a backup and ask for help first.

### Contacts

Write down who decides, who has access to the servers and how to reach them, and keep
the list outside SecureStor. Report a vulnerability in SecureStor itself as described in
the [security policy](../SECURITY.md).

---

**Security is an ongoing process. Regularly review and update your security measures.**

### Post-quantum signatures

SecureStor can check an ML-DSA-65 (FIPS 204) signature next to the classical one in
two places. Both are off until you add a key. Once a key is set, **both** signatures
must verify, so removing one cannot downgrade the result.

- **Build provenance:** a classical signature checked by cosign, plus an ML-DSA-65
  co-signature in the DSSE envelope. Make the key with `securestor-cli pq-keygen`, add
  the public key to the repository's trust policy, and co-sign with
  `securestor-cli attest --pq-key`. See
  [CI/CD integration](CI_CD_INTEGRATION.md#post-quantum-co-signatures-ml-dsa-65).
- **Signed transfer bundles** (Enterprise): Ed25519 plus ML-DSA-65. An importing site
  that pairs the exporter's Ed25519 key with its ML-DSA-65 key requires both; see the
  [Compose bundle](../deploy/compose/README.md). Bundle contents are not encrypted:
  protect the media in transit.

Signatures on the artifact files themselves are classical only: cosign checks them, and
it does not support ML-DSA in a stable release. See
[Artifact signing and verification](SIGNING_INTEGRITY.md).
