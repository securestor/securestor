# Deploying SecureStor for a new customer: on-premises and cloud

Choosing a deployment model, and the steps for Kubernetes on-premises and in
the cloud. For a single Docker server, follow
[CUSTOMER_DOCKER_DEPLOYMENT.md](CUSTOMER_DOCKER_DEPLOYMENT.md).

## 1. Choose the deployment model

| | Single server (Docker) | Kubernetes on-premises | Kubernetes in the cloud |
|---|---|---|---|
| Package | Compose bundle (`deploy/compose`) | Helm chart (`charts/securestor`) | Helm chart |
| Good for | Evaluations, small teams, branch or offline sites | Enterprises with their own cluster | Customers on AWS (best fit), Azure or GCP |
| High availability | No | Yes: 2+ API replicas, HA database | Yes, with managed database and storage |
| Database | Bundled PostgreSQL 16 with TLS | Customer's HA PostgreSQL (e.g. CloudNativePG) | Managed: RDS, Azure Database, Cloud SQL |
| Artifact storage | Docker volume (local disks) | Shared `ReadWriteMany` volume (CephFS, NFS) | EFS, Azure Files, Filestore |
| Effort | Hours | Days | Days |

**For every model:**

- **A key service for encryption.** Production refuses the mock one. Choose a
  local master key kept in a Kubernetes Secret or a file (works everywhere,
  also offline), or AWS KMS, which needs network access and credentials for an
  AWS KMS key.
- **A DNS name and a trusted TLS certificate.** Docker, npm and pip refuse
  untrusted certificates.
- **The first administrator** must be named explicitly (username and e-mail).
  Production refuses to create it from defaults.
- **Release images:** `securestor-api` and `securestor-frontend` for the same
  version, signed with cosign. Mirror them into the customer's registry, or
  ship them as a `docker save` archive for offline sites. Without a contract,
  use the [public images](IMAGES.md).

## 2. Before installing (all models)

1. **Agree the host name**, e.g. `artifacts.acme.com`, and how tenants are
   addressed: one organisation at the host itself, or one per subdomain
   (`team.artifacts.acme.com`, which needs wildcard DNS and a wildcard
   certificate).
2. **Prepare the encryption key.** For a local master key, see
   [§ 3](#steps). For AWS KMS, create the key and its access as described in
   [CUSTOMER_DOCKER_DEPLOYMENT.md § 3](CUSTOMER_DOCKER_DEPLOYMENT.md#3-set-up-aws-kms).
   On EKS, use IAM Roles for Service Accounts instead of an access key
   ([§ 4](#4-cloud)).
3. **Mirror and verify the images:**

   ```bash
   cosign verify --key cosign.pub <vendor-registry>/securestor-api:<version>
   cosign verify --key cosign.pub <vendor-registry>/securestor-frontend:<version>
   # copy into the customer's registry, e.g. with crane or skopeo
   crane copy <vendor-registry>/securestor-api:<version> registry.acme.com/securestor/securestor-api:<version>
   crane copy <vendor-registry>/securestor-frontend:<version> registry.acme.com/securestor/securestor-frontend:<version>
   ```

4. **Collect from the customer:** identity provider details (OIDC or SAML),
   SMTP server, outbound proxy (if any), backup target, and the monitoring
   system that should scrape health checks and alert on logs.
5. **Plan capacity:** disk for artifacts × (data + parity) / data shards,
   which is × 1.5 for the usual layouts (6+3, 8+4, 16+8), plus database
   growth. Scanning is memory-hungry: start from the chart's 4 GiB limit per
   API replica and adjust after observing real scans.

## 3. Kubernetes on-premises

### Cluster requirements

- Kubernetes 1.27+ and Helm 3.
- An ingress controller. The chart's annotations assume ingress-nginx, with
  no body-size limit and unbuffered uploads.
- cert-manager, or a TLS secret from the customer's CA.
- A `ReadWriteMany` storage class for artifacts (CephFS, NFS, Longhorn RWX),
  needed for more than one API replica. Optionally, separate volumes for
  erasure-coded shards (`storage.shardVolumes`).
- PostgreSQL 15+ with TLS. Recommended: the CloudNativePG operator with 3
  instances. Set `max_locks_per_transaction` to at least 256 (on standbys too,
  and there first): restoring a backup in SecureStor locks every table and index at once, and
  with the default of 64 it can end with `out of shared memory`. The change needs
  a database restart and a few megabytes of memory.
- Nodes with Linux 5.13 or later and Landlock, for the [scan workers](SCAN_WORKERS.md), which are on by
  default in production: two pods with 3 to 8 GiB of memory and a 30 GiB volume each. Without
  Landlock they do not start. `scanWorkers.enabled=false` runs the scanners in the API
  pods instead, next to its keys and database.
- Redis 7. Recommended: Redis with Sentinel (`redis.sentinelAddrs`).

### Steps

**1. Namespace and secrets**

```bash
kubectl create namespace securestor

# CA that signed the PostgreSQL server certificate
kubectl -n securestor create secret generic securestor-postgres-ca --from-file=ca.crt=./postgres-ca.crt

kubectl -n securestor create secret generic securestor-secrets \
  --from-literal=database-url='postgres://securestor:<password>@pg-rw.db.svc:5432/securestor?sslmode=verify-full&sslrootcert=/etc/ssl/postgres/ca.crt' \
  --from-literal=redis-url='redis://:<password>@redis.db.svc:6379/0' \
  --from-literal=database-migration-url='postgres://securestor_owner:<password>@pg-rw.db.svc:5432/securestor?sslmode=verify-full&sslrootcert=/etc/ssl/postgres/ca.crt' \
  --from-literal=jwt-secret="$(openssl rand -hex 48)" \
  --from-literal=audit-chain-signing-key="$(openssl rand -base64 32)" \
  --from-literal=aws-kms-key-id='alias/securestor-acme' \
  --from-literal=smtp-encryption-key="$(openssl rand -base64 32)" \
  --from-literal=scan-worker-token="$(openssl rand -hex 32)" \
  --from-literal=admin-password='<initial admin password>'
```

`helm install` names the keys that are missing. `smtp-encryption-key` encrypts the
tenants' SMTP passwords. If you already have the Secret `securestor-smtp` from an earlier
version of this guide, keep it and its entry in `api.extraEnv`.

`database-migration-url` is the owner of the database and is used for schema
changes. `database-url` is a separate user without owner rights, so that
PostgreSQL enforces the separation of tenants; see
[Tenant Isolation](production-hardening.md#tenant-isolation-row-level-security).

`admin-password` is optional. Without it, a one-time password is printed in
the API log at first start and must be changed at first sign-in.

With a **local master key**, leave out `aws-kms-key-id` and create this secret
instead. Back it up separately from the data: without it, encrypted artifacts
cannot be read.

```bash
kubectl -n securestor create secret generic securestor-kms \
  --from-literal=master.key="$(openssl rand -hex 32)"
```

With **AWS KMS**, the access key goes in its own secret, used through
`api.extraEnv` in the values file:

```bash
kubectl -n securestor create secret generic securestor-aws \
  --from-literal=access-key-id='<AWS access key ID>' \
  --from-literal=secret-access-key='<AWS secret access key>'
```

**2. Values file** (`values-acme.yaml`)

```yaml
environment: production
publicUrl: https://artifacts.acme.com

image:
  api: { repository: registry.acme.com/securestor/securestor-api, tag: "<version>" }
  frontend: { repository: registry.acme.com/securestor/securestor-frontend, tag: "<version>" }

bootstrap:
  adminUsername: jane.admin
  adminEmail: jane@acme.com
  tenantName: ACME Corp
  tenantSlug: acme

database:
  caSecret: securestor-postgres-ca

secrets:
  existingSecret: securestor-secrets

encryption:
  mode: aws                          # or: mode: local
  awsRegion: eu-central-1            #     localKeySecret: securestor-kms

storage:
  erasureDataShards: 8
  erasureParityShards: 4
  persistence:
    size: 2Ti
    storageClass: cephfs
    accessMode: ReadWriteMany

api:
  replicas: 3
  extraEnv:
    # Only with AWS KMS and a static access key:
    - name: AWS_ACCESS_KEY_ID
      valueFrom: { secretKeyRef: { name: securestor-aws, key: access-key-id } }
    - name: AWS_SECRET_ACCESS_KEY
      valueFrom: { secretKeyRef: { name: securestor-aws, key: secret-access-key } }

ingress:
  className: nginx
  host: artifacts.acme.com
  tls: { enabled: true, secretName: securestor-tls }
```

**3. Install and check**

```bash
helm install securestor ./charts/securestor -n securestor -f values-acme.yaml
kubectl -n securestor rollout status deploy/securestor-api
curl -fsS https://artifacts.acme.com/api/v1/health/ready && echo
```

Then complete the hand-over in
[CUSTOMER_DOCKER_DEPLOYMENT.md § 9–10](CUSTOMER_DOCKER_DEPLOYMENT.md#9-first-sign-in-and-hand-over):
first sign-in, SSO, repositories, API keys, audit public key, clients.

### Backups on Kubernetes

The Docker `backup.sh` does not apply. Back up:

- **PostgreSQL:** the operator's continuous backups (CloudNativePG: base
  backups plus WAL archiving to object storage).
- **SecureStor's own encrypted backups** cover the database and files on volumes, and are on the
  storage volume unless you set `backups.volume.enabled=true`. With `storage.objectStore`, pods
  keep only temporary files: the chart then asks you to choose that volume, or
  `backups.enabled=false` if the two points above and below cover everything. Object stores are
  not in these backups: turn on versioning in the bucket.
- **Artifact volumes:** CSI volume snapshots or Velero, scheduled shortly
  after the database backup.
- **Secrets:** `securestor-secrets`, `securestor-kms` (with a
  local master key), the PostgreSQL CA and the TLS secret, stored in the
  customer's secret manager.
- **The AWS KMS key** is not part of any backup; keep rotation on and
  deletion protected.

## 4. Cloud

### AWS (recommended)

| Need | AWS service |
|---|---|
| Kubernetes | EKS |
| Database | RDS for PostgreSQL 16, Multi-AZ. Download the RDS CA bundle into the `caSecret` and use `sslmode=verify-full`. Set `max_locks_per_transaction` to 256 in the parameter group |
| Redis | ElastiCache for Redis, with TLS and an AUTH token: `rediss://:<token>@<endpoint>:6379/0`. Production refuses a Redis URL without a password |
| Artifact storage | EFS through the EFS CSI driver (`ReadWriteMany`) |
| Keys | AWS KMS, in the same region |
| Ingress | ingress-nginx behind a Network Load Balancer, with ACM or cert-manager certificates |
| Images | ECR (mirror the release images there) |

Give the API access to KMS **without static keys**, through IAM Roles for
Service Accounts:

```yaml
serviceAccount:
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::<account>:role/securestor-kms
```

The role trusts the cluster's OIDC provider for the `securestor`
service account and has only `kms:Encrypt`, `kms:Decrypt` and
`kms:GenerateDataKey` on the key. Leave the AWS access-key variables out.

Back up with RDS automated backups (point-in-time recovery) and AWS Backup for
EFS.

### Azure and Google Cloud

The same Helm installation works, with:

| Need | Azure | Google Cloud |
|---|---|---|
| Kubernetes | AKS | GKE |
| Database | Azure Database for PostgreSQL Flexible Server, server parameter `max_locks_per_transaction` = 256 | Cloud SQL for PostgreSQL, database flag `max_locks_per_transaction` = 256 |
| Redis, with a password in `redis-url` | Azure Cache for Redis with access keys | Memorystore for Redis with AUTH enabled |
| Artifact storage (`ReadWriteMany`) | Azure Files (NFS) | Filestore |

**Key service:** Azure Key Vault and Google Cloud KMS are not supported yet. Use
a local master key, or an AWS KMS key reached over the internet with an access
key stored as a Kubernetes secret. Discuss this with the customer before
committing.

### Single server in the cloud

For small customers, one VM with the Docker bundle is the simplest option (EC2,
Azure VM or Compute Engine; 8 vCPU / 16 GB). Follow
[CUSTOMER_DOCKER_DEPLOYMENT.md](CUSTOMER_DOCKER_DEPLOYMENT.md). On EC2, attach
an instance role for KMS instead of an access key, and back up the data volume
with snapshots in addition to `backup.sh`.

## 5. Acceptance checklist (every model)

- [ ] `https://<host>` loads with a trusted certificate; `/api/v1/health/ready` returns 200.
- [ ] First admin signed in and changed the password; SSO login works.
- [ ] A Docker image, an npm package and a Python package can each be pushed and pulled with the customer's own tools.
- [ ] A test artifact with a known critical vulnerability is blocked on download.
- [ ] `GET /api/v1/audit/integrity` reports `intact: true`; public key recorded.
- [ ] A backup was taken, and a restore rehearsed on separate infrastructure.
- [ ] Monitoring scrapes `/api/v1/health/live` and `/ready`, and alerts on `🚨 [AUDIT]` log lines.

## 6. Known limitations

- The key service is a local master key or AWS KMS. Others are not supported yet.
- The Helm chart does not deploy OPA. Policy evaluation through OPA is off
  unless you deploy it and set `OPA_ENABLED=true` and `OPA_URL` in
  `api.extraEnv`. `k8s/` has a reference manifest.
- ClamAV signatures are not updated automatically.
- The API image is large (about 1.5 GB with Java) because it contains all
  scanners. Mirror it into a registry close to the cluster.
