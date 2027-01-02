# SecureStor Helm chart

Deploys the SecureStor API (with the native Docker, npm and PyPI registries) and
web UI behind one ingress.

```bash
helm install securestor ./charts/securestor \
  --namespace securestor --create-namespace \
  --set publicUrl=https://artifacts.example.com \
  --set ingress.host=artifacts.example.com \
  --set secrets.existingSecret=securestor-secrets \
  --set bootstrap.adminUsername=jane.admin \
  --set bootstrap.adminEmail=jane@example.com
```

The Secret needs these keys. `helm install` names those that are missing.

| Key | |
|---|---|
| `database-url` | The application's own database user |
| `database-migration-url` | The owner of the database. Production refuses to serve requests as the owner |
| `redis-url` | With a password |
| `jwt-secret` | `openssl rand -hex 48` |
| `audit-chain-signing-key` | `openssl rand -base64 32` |
| `smtp-encryption-key` | `openssl rand -base64 32`, unless `SMTP_ENCRYPTION_KEY` is in `api.extraEnv` |
| `scan-worker-token` | `openssl rand -hex 32`, for the scan workers |
| `aws-kms-key-id` | With `encryption.mode: aws`, unless set in values |

Optionally add `admin-password` for the
first admin; without it a one-time password is printed in the api log at first
start (`kubectl logs deploy/securestor-api`) and must be changed at sign-in. Unless `environment` is `development`, `dev`, `local` or `test`, the API
refuses to start without a 32+ character JWT secret, a real KMS and Postgres TLS
(`sslmode=verify-full&sslrootcert=/etc/ssl/postgres/ca.crt`, CA from
`database.caSecret`).

## Quick evaluation

```bash
helm install securestor ./charts/securestor \
  --set environment=development --set encryption.mode=mock \
  --set postgresql.enabled=true --set postgresql.password=change-me \
  --set redis.enabled=true \
  --set api.replicas=1 --set storage.persistence.accessMode=ReadWriteOnce \
  --set ingress.host=securestor.local --set publicUrl=http://securestor.local \
  --set ingress.tls.enabled=false
```

The bundled PostgreSQL and Redis are single instances for evaluation only.

## Notes

- Erasure coding: `storage.erasureDataShards` / `erasureParityShards` (e.g. 8+4,
  16+8) and `storage.shardVolumes.count` to spread shards over separate volumes.
  With `count: 0` every shard is on the main volume, which repairs corrupt
  shards but does not survive losing that volume. The API logs at startup how
  many volume failures the layout survives.

- Scanners run in pods of their own, sandboxed and without the API's keys, database and
  storage (`docs/SCAN_WORKERS.md`), except in a development environment. The nodes need Linux 5.13 or
  later with Landlock. `scanWorkers.enabled=false` runs them in the API pods.
- With `storage.objectStore`, pods keep only temporary files. Set `backups.volume.enabled=true` to
  keep SecureStor's backups and its copy of the audit checkpoints on a volume, or
  `backups.enabled=false` if you back up in another way. The chart refuses to guess.
- Grype's vulnerability database is kept on its own volume
  (`scanners.grypeDB.persistence`, 5Gi), so a new pod does not download it
  again. With `enabled: auto` it is a volume unless artifacts are in an object
  store and there is more than one replica (then each pod has an `emptyDir`);
  replicas sharing the volume need `ReadWriteMany` and take turns updating it.
- dep-scan's database (`scanners.depscanDB`, 15Gi) works the same way. Set
  `scope: off` for clusters without internet access.
- Artifact shards live on one volume. More than one API replica needs a
  `ReadWriteMany` storage class (NFS, EFS, CephFS); the chart refuses otherwise.
- The ingress sends `/api`, `/v2` (Docker), `/npm`, `/pypi`, `/maven`, `/nuget`, `/go`, `/cargo`, `/apt`, `/rpm`, `/conan`, `/hf`, `/terraform`, `/.well-known/terraform.json`,
  `/helm` and `/csaf` (public security advisories) to the API and everything else to the UI, with no body-size limit so large
  layers can be pushed.
- Register `<publicUrl>/api/v1/auth/sso/callback` (OIDC) and
  `<publicUrl>/api/v1/auth/sso/saml/acs` (SAML) with your identity provider.
- `k8s/` keeps the raw manifests for the full HA reference deployment
  (Postgres primary/standby, Redis Sentinel, OPA, Keycloak).
