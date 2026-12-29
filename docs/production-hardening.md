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

With `ENVIRONMENT=production` the API refuses to start if `JWT_SECRET` is shorter than 32 characters or still a sample placeholder, or if `ENCRYPTION_MODE=mock`. Other environments are not restricted.
## Authentication & Authorization

### Multi-Factor Authentication (MFA)

Password sign-in supports a second step with an authenticator app
(TOTP, RFC 6238), plus ten single-use recovery codes. Users set it up under
**Two-step verification**; tenant administrators choose who must use it.

| Setting | Default | Meaning |
|---|---|---|
| `MFA_MINIMUM_POLICY` | `admins` when `ENVIRONMENT=production`, else `off` | Platform floor: `off`, `admins` or `all`. Tenants can be stricter, never laxer. |
| `MFA_SECRET_KEY` | derived from `JWT_SECRET` (logged as a warning) | At least 32 bytes. Encrypts authenticator secrets (AES-256-GCM) and signs the sign-in challenge. Set it, and keep it apart from `JWT_SECRET`. |
| `MFA_ISSUER` | `SecureStor` | Name shown in authenticator apps. |

- A required user who has not set it up is taken through setup at sign-in.
- Wrong codes count toward the sign-in lockout. Codes cannot be replayed.
- Turning it off or using a recovery code sends a security notification.
- Users with MFA cannot use their password for registry clients (Docker, npm, pip, Maven, Helm). They use API keys instead.
- Single sign-on users get MFA from their identity provider.

### OAuth2/OIDC Integration

Configure Keycloak or external identity provider:

```bash
# Keycloak configuration
KEYCLOAK_ENABLED=true
KEYCLOAK_URL=https://keycloak.yourcompany.com
KEYCLOAK_REALM=securestor
KEYCLOAK_CLIENT_ID=securestor-api
KEYCLOAK_CLIENT_SECRET=your-client-secret

# OIDC configuration
OIDC_ENABLED=true
OIDC_ISSUER=https://accounts.google.com
OIDC_CLIENT_ID=your-client-id
OIDC_CLIENT_SECRET=your-client-secret
OIDC_REDIRECT_URL=https://registry.yourcompany.com/auth/callback
```

### API Key Security

Best practices for API keys:

```bash
# API key configuration
API_KEY_ENABLED=true
API_KEY_EXPIRATION=90d
API_KEY_MAX_PER_USER=5
API_KEY_ROTATION_REQUIRED=true
API_KEY_ROTATION_DAYS=90

# Scope-based access control
API_KEY_SCOPES=read:artifacts,write:artifacts,delete:artifacts,scan:artifacts
```

### Role-Based Access Control (RBAC)

Configure granular permissions:

```yaml
# Example RBAC configuration
roles:
  admin:
    permissions:
      - "*:*"
  
  developer:
    permissions:
      - "read:artifacts"
      - "write:artifacts"
      - "read:repositories"
  
  auditor:
    permissions:
      - "read:artifacts"
      - "read:scans"
      - "read:audit-logs"
  
  scanner:
    permissions:
      - "read:artifacts"
      - "write:scans"
```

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
| `RATE_LIMIT_REGISTRY_PER_MINUTE` | `12000` per IP | `/v2`, `/npm`, `/pypi`, `/maven`, `/nuget`, `/go`, `/cargo`, `/apt`, `/rpm`, `/helm` |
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

**Database encryption:**

```sql
-- PostgreSQL transparent data encryption (TDE)
-- Requires PostgreSQL with encryption support

-- Enable encryption for tablespace
CREATE TABLESPACE encrypted_space
  LOCATION '/var/lib/postgresql/encrypted'
  WITH (encryption = true);

-- Use encrypted tablespace
ALTER TABLE artifacts SET TABLESPACE encrypted_space;
```

**Application-level encryption:**

```bash
# Environment configuration
ENCRYPTION_ENABLED=true
ENCRYPTION_ALGORITHM=AES-256-GCM
ENCRYPTION_KEY=<32-byte-hex-key>
```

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

**Using HashiCorp Vault:**

```bash
# Enable Vault integration
VAULT_ENABLED=true
VAULT_ADDR=https://vault.yourcompany.com:8200
VAULT_TOKEN=<vault-token>
VAULT_MOUNT_PATH=secret/securestor

# Retrieve secrets from Vault
vault kv get secret/securestor/database
vault kv get secret/securestor/jwt
vault kv get secret/securestor/encryption
```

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
| `BLOB_BACKEND` | `s3`, `gcs` or `azure`; empty for local erasure-coded disks |
| `BLOB_BUCKET`, `BLOB_PREFIX` | Bucket (Azure: container) and an optional key prefix |
| `BLOB_S3_REGION`, `BLOB_S3_ENDPOINT`, `BLOB_S3_FORCE_PATH_STYLE` | Region; endpoint and path-style addressing for MinIO, Ceph RGW or R2 |
| `BLOB_S3_SSE`, `BLOB_S3_KMS_KEY_ID` | Server-side encryption: `AES256` or `aws:kms` with a key |
| `BLOB_AZURE_ACCOUNT_URL` | `https://<account>.blob.core.windows.net` (Workload Identity or managed identity) |
| `BLOB_PART_SIZE_MB` | Upload part size, default 16 (minimum 5) |

Credentials come from the platform: IRSA or EKS Pod Identity, GKE Workload Identity, or Azure Workload Identity. Give the role read, write, delete and list on the bucket only. On the bucket:
- Turn on versioning, and replication to a second region for disaster recovery. Backups then cover the database only.
- Add a lifecycle rule that deletes noncurrent versions after your retention period.
- Add a rule that deletes objects under `uploads/` after one day, which clears pushes that clients abandoned.
- Block public access.

To move an existing installation, copy the blobs, then start the API with the `BLOB_*` settings:

```bash
/app/blobcopy -storage /app/storage -dry-run
/app/blobcopy -storage /app/storage
```

`blobcopy` checks every copy's SHA-256 and skips blobs already copied. Run it once while the API is still serving, then again after writes are stopped.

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

### Deleting stored files

Deleting an artifact, a repository or a tenant also deletes its stored files:
on every shard volume or in the object store, and the copies on replication
nodes. This includes nodes that are switched off. A file that another artifact
in the repository still uses stays; for a Docker image these are the layers other
images share. Deleting the tag of a multi-platform image does not delete the
images of its platforms, which are artifacts of their own. Retention rules and erasure requests work
the same way.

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
- **Copies of proxied packages** (`proxy/` on a node). They come from public
  registries and may serve several tenants.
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
| `BACKUP_DIR` | `<STORAGE_PATH>/backups` | Put it on another volume, or sync it to object storage with versioning or object lock. |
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
| `SMTP_ENCRYPTION_KEY` | 32+ random characters (`openssl rand -base64 32`). Required when `ENVIRONMENT=production`; it encrypts tenant SMTP passwords. |
| `ENCRYPTION_MODE` | `local` or `aws`; `mock` is refused in production and logged as a warning elsewhere. |
| `AUDIT_CHAIN_SIGNING_KEY` | Base64 32-byte Ed25519 seed (`openssl rand -base64 32`) from your secret store, or `AUDIT_CHAIN_KEY_FILE` on a mounted secret outside `STORAGE_PATH`. Required when `ENVIRONMENT=production`: it signs the audit checkpoints, and a key on the storage volume sits next to the data it protects. Upgrading: inject the existing `<STORAGE_PATH>/keys/audit-chain-ed25519.key` (see [AUDIT_LOG_INTEGRITY.md](AUDIT_LOG_INTEGRITY.md)). |

### Scanning Limits

Every artifact is checked for decompression bombs (ratio above 100x, over
10,000 files or 10 GB unpacked) by content before scanning, however it
arrived. `SCAN_CONCURRENCY` (default: half the CPUs, at least 2) caps the
scans running at once; the rest wait.

## Monitoring & Auditing

### Health and readiness probes

`/api/v1/health/live` and `/api/v1/health/ready` back the Kubernetes probes.
Readiness requires the database. It requires two healthy replication nodes
only when `REPLICATION_BUCKETS` is set; without it, readiness does not depend
on node directories that nobody created. The health checker and the node
monitor run from server start to shutdown and stop with it.

### Audit Logging

Enable comprehensive audit logging:

```bash
# Application audit logging
AUDIT_ENABLED=true
AUDIT_LOG_PATH=/var/log/securestor/audit.log
AUDIT_LOG_LEVEL=info
AUDIT_LOG_FORMAT=json

# Log all API requests
AUDIT_LOG_REQUESTS=true
AUDIT_LOG_RESPONSES=false  # Don't log sensitive data

# Log authentication events
AUDIT_LOG_AUTH=true
AUDIT_LOG_FAILED_AUTH=true
```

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

### Security Monitoring

**Fail2Ban for brute force protection:**

```bash
# Install fail2ban
sudo apt-get install fail2ban

# Create SecureStor filter
cat > /etc/fail2ban/filter.d/securestor.conf <<'EOF'
[Definition]
failregex = ^.*"msg":"Failed login attempt".*"ip":"<HOST>".*$
ignoreregex =
EOF

# Configure jail
cat > /etc/fail2ban/jail.d/securestor.conf <<'EOF'
[securestor]
enabled = true
port = 80,443
filter = securestor
logpath = /var/log/securestor/audit.log
maxretry = 5
bantime = 3600
findtime = 600
EOF

# Restart fail2ban
sudo systemctl restart fail2ban
```

### Security Alerts

Configure alerts for security events:

```yaml
# Prometheus alerting rules
groups:
- name: security
  rules:
  - alert: HighFailedLoginRate
    expr: rate(securestor_failed_logins_total[5m]) > 10
    for: 5m
    labels:
      severity: critical
    annotations:
      summary: "High rate of failed logins detected"
      
  - alert: UnauthorizedAccessAttempt
    expr: securestor_unauthorized_access_total > 0
    for: 1m
    labels:
      severity: warning
    annotations:
      summary: "Unauthorized access attempt detected"
      
  - alert: CriticalVulnerabilityDetected
    expr: securestor_critical_vulnerabilities_total > 0
    for: 1m
    labels:
      severity: critical
    annotations:
      summary: "Critical vulnerability detected in artifact"
```

## Compliance

### GDPR Compliance

Implement data protection requirements:

```bash
# Enable data retention policies
DATA_RETENTION_ENABLED=true
DATA_RETENTION_DAYS=365

# Enable right to deletion
GDPR_ENABLED=true
GDPR_DATA_EXPORT_ENABLED=true
GDPR_DATA_DELETION_ENABLED=true

# Enable consent management
CONSENT_REQUIRED=true
CONSENT_TYPES=analytics,marketing
```

### SOC 2 Compliance

Implement SOC 2 controls:

- **Access Control**: RBAC with MFA
- **Audit Logging**: Comprehensive audit trails
- **Encryption**: At rest and in transit
- **Change Management**: Version control and approvals
- **Incident Response**: Documented procedures
- **Business Continuity**: Backup and disaster recovery

### HIPAA Compliance

Additional requirements for healthcare:

```bash
# Enable additional logging
HIPAA_ENABLED=true
HIPAA_AUDIT_LOG_RETENTION_YEARS=6

# Enable encryption
ENCRYPTION_REQUIRED=true
ENCRYPTION_ALGORITHM=AES-256-GCM

# Access controls
HIPAA_MFA_REQUIRED=true
HIPAA_PASSWORD_POLICY=strict
```

## Incident Response

### Security Incident Playbook

1. **Detection**: Identify security incident
2. **Containment**: Isolate affected systems
3. **Eradication**: Remove threat
4. **Recovery**: Restore normal operations
5. **Lessons Learned**: Document and improve

### Emergency Response Commands

```bash
# Immediately disable user account
curl -X POST http://localhost:8080/api/v1/admin/users/{userId}/disable \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Revoke all API keys for user
curl -X DELETE http://localhost:8080/api/v1/admin/users/{userId}/api-keys \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Enable maintenance mode
curl -X POST http://localhost:8080/api/v1/admin/maintenance \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"enabled": true, "message": "Security maintenance"}'

# Rotate secrets
./scripts/rotate-secrets.sh

# Force password reset for all users
curl -X POST http://localhost:8080/api/v1/admin/force-password-reset \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

### Incident Response Contacts

```yaml
# contacts.yaml
security_team:
  email: security@securestor.io
  phone: +1-555-SECURITY
  on_call: security-oncall@securestor.io

incident_response:
  email: incident@securestor.io
  slack: #incident-response
  pagerduty: https://securestor.pagerduty.com
```

---

**Security is an ongoing process. Regularly review and update your security measures.**

### Post-quantum hybrid artifact signatures

Repositories can accept `hybrid-pq` signatures: an ECDSA P-256 signature and an
ML-DSA-65 (FIPS 204) signature over the same message. Verification succeeds only
if **both** verify, so removing one half cannot downgrade a signature.

- Enable per repository with `pq_signature_enabled` (default off), then upload with
  `signature_type: "hybrid-pq"` (algorithm `ECDSA-P256-SHA256+ML-DSA-65`).
- `signature_data` is JSON `{"ecdsa_signature": <ASN.1 DER, base64>, "ml_dsa_signature": <base64>}`;
  `public_key` is JSON `{"ecdsa_public_key": <PKIX DER, base64>, "ml_dsa_public_key": <raw, base64>}`.
- The signed message is the artifact checksum. ECDSA signs
  `SHA-256("securestor-hybrid-v1" || 0x00 || message)`; ML-DSA signs the message with
  context `securestor-hybrid-v1`.
- A signer is reported as trusted when the key fingerprint (SHA-256 over both public keys,
  see `HybridPublicKey.Fingerprint`) matches a trusted key's fingerprint.
- Scope: verification only. SecureStor does not sign artifacts, and stock Cosign cannot yet
  produce ML-DSA signatures, so clients need their own tooling. The existing Cosign
  key-based verification path remains a simplified check; it is unchanged.
- Build provenance can require the same kind of hybrid: a classical signature checked by
  cosign plus an ML-DSA-65 co-signature in the DSSE envelope. `securestor-cli pq-keygen`
  and `attest --pq-key` produce it; see [CI/CD integration](CI_CD_INTEGRATION.md#post-quantum-co-signatures-ml-dsa-65).
- Air-gapped bundles can be signed with Ed25519 and ML-DSA-65 (context
  `securestor-bundle-v1`). An importing site that pairs the exporter's Ed25519 key
  with its ML-DSA-65 key requires both signatures; see `deploy/compose/README.md`.
  Bundle contents are still not encrypted: protect the media in transit.
