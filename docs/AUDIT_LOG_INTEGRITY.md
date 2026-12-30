# Tamper-evident audit log

SecureStor's audit trail (`audit_logs`) is append-only and tamper-evident.

## What is recorded

- **Every state-changing API request** (`POST`, `PUT`, `PATCH`, `DELETE` under
  `/api/v1`, `/api/auth` for signed-in users, and `/helm`), whether it was
  allowed or refused. Each record holds the user, tenant and roles, the route
  and the IDs in the path, the client address, the user agent, the request ID
  and the HTTP status. Refusals (401/403) are marked `denied`. Request bodies
  are never recorded, because they can hold passwords, keys or personal data.
- **Native registry activity**: Docker, npm, PyPI, NuGet, Go, Cargo, APT, RPM, Conan, Hugging Face and Terraform pushes and deletes (NuGet unlist and relist, Cargo yank and unyank too), and
  refused pushes (`registry.push`, `registry.delete`, `registry.unlist`,
  `registry.relist`, `registry.denied`),
  with format, repository, name, version and digest.
- Sign-ins (successful and failed), sign-outs, password resets, downloads,
  SBOM uploads, compliance and retention actions, and GDPR erasures.

A record names the user by ID; the name shown next to it comes from the account.

A record that cannot be written is logged as `[AUDIT-FAILURE]`, so a gap is
visible in the application log instead of silent.

## How it is protected

- **Append-only.** The database refuses `UPDATE` and `DELETE` on audit
  records, whoever sends them. The application's database role
  (`securestor_app`) also has no `UPDATE`, `DELETE` or `TRUNCATE` privilege on
  the table. The only deletion allowed is of a whole tenant, which removes its
  audit trail with it.
- **Hash-chained.** Every record carries a sequence number and
  `entry_hash = SHA-256(previous entry_hash ‖ canonical record)`, computed by
  a database trigger, so every writer is covered. Each tenant has its own
  chain, which starts from a genesis hash bound to the tenant. Changing,
  removing, inserting or reordering a record breaks the chain at that point.
- **Signed checkpoints.** Someone with full database access could switch the
  triggers off, edit a record and recompute every hash after it. To catch
  that, SecureStor signs each tenant's chain head (sequence number and hash)
  every hour with an Ed25519 key that the application holds and the database
  never sees. A rewritten chain no longer matches the checkpoints signed
  before the rewrite. Forging new checkpoints needs the private key.

## Erased people

Entries cannot be edited, so an erasure (GDPR Art. 17) anonymises the account
they point to instead. Entries written by older releases also hold the user's
name, and so do failed sign-ins with a name that matches no account. Once that
person's data is erased, SecureStor leaves the name out wherever it shows or
exports these entries. The stored entry, and so its hash, stays as it was;
someone who reads the database directly can still see the name in it.

## Checking an erasure certificate

A downloaded certificate holds the readable `body` and `signed_payload`, the
exact text that was signed (base64). The signature is Ed25519, made with the
key at `GET /api/v1/audit/integrity/public-key`:

```bash
jq -r .signed_payload certificate.json | base64 -d > payload.json
jq -r .signature certificate.json | base64 -d > payload.sig
# the 32-byte public key as a PEM file
(printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; jq -r .public_key key.json | base64 -d) \
  | openssl pkey -pubin -inform DER -out key.pem
openssl pkeyutl -verify -pubin -inkey key.pem -rawin -in payload.json -sigfile payload.sig
```

Read `payload.json` for what was certified: it is the part that is signed.

## Checking the log

```bash
# Verify your tenant's audit log (tenant admin; super admins may add ?tenant_id=<uuid>)
curl -H "Authorization: Bearer $TOKEN" https://securestor.example.com/api/v1/audit/integrity
```

```json
{
  "tenant_id": "…",
  "intact": true,
  "entries_checked": 18234,
  "head_seq": 18234,
  "head_hash": "9f2c…",
  "checkpoints_checked": 412,
  "last_checkpoint_seq": 18190,
  "last_checkpoint_at": "2026-12-16T10:00:00Z",
  "entries_after_last_checkpoint": 44,
  "verified_at": "2026-12-16T10:41:07Z"
}
```

When `intact` is `false`, `broken_at_seq` gives the first record that fails
and `problems` says what is wrong:

| Problem | Meaning |
|---|---|
| `entry content changed` | The record was edited after it was written. |
| `entry missing (sequence gap)` | A record was deleted. |
| `chain link broken` | A record was edited and its own hash recomputed. |
| `latest entries missing (chain head does not match)` | The newest records were deleted. |
| `checkpoint … chain rewritten` | The chain was recomputed after an edit. Everything up to that checkpoint was signed with different content. |
| `checkpoint … missing` | Records up to a signed checkpoint were deleted. |
| `signed by unknown key` / `signature does not verify` | A checkpoint was forged or altered, or was signed by a key that is not trusted (see rotation below). |

Other endpoints (admin only):

- `POST /api/v1/audit/integrity/checkpoint` signs the current head now, for
  example just before an export or an audit. It returns **409** instead of
  signing when the chain does not verify.
- `GET /api/v1/audit/integrity/public-key` returns the verification key, its
  ID and the exact message format that is signed.

The scheduled checkpoint job logs `🚨 [AUDIT] audit log integrity: …` and
skips a tenant whose chain does not verify. It never signs over tampering.
Alert on that log line.

## The signing key

Inject the key from your secret store. With `ENVIRONMENT=production` the API
refuses to start unless `AUDIT_CHAIN_SIGNING_KEY` is set, or
`AUDIT_CHAIN_KEY_FILE` points outside `STORAGE_PATH` (a mounted secret): a key
on the storage volume sits next to the data it protects. The Helm chart keeps
it in the release Secret (`audit-chain-signing-key`, generated on install), and
the Docker Compose bundle in `.env` (generated by `init.sh`). Elsewhere, for
development, the key is created on first start at
`$STORAGE_PATH/keys/audit-chain-ed25519.key` (mode 0600), and the log shows its
ID. Keep it out of reach of database administrators:

| Setting | Use |
|---|---|
| `AUDIT_CHAIN_SIGNING_KEY` | Base64 Ed25519 seed (32 bytes), injected from your secret store. Takes precedence over the file. Generate one with `openssl rand -base64 32`. |
| `AUDIT_CHAIN_KEY_FILE` | Another path for the key file, for example a mounted secret. |
| `AUDIT_CHAIN_TRUSTED_KEYS` | Comma-separated base64 public keys of earlier signing keys, so their checkpoints still verify after a rotation. |
| `AUDIT_CHAIN_CHECKPOINT_INTERVAL` | How often heads are signed (default `1h`, at least `1m`). |

Record the public key (`GET /api/v1/audit/integrity/public-key`) somewhere
outside SecureStor, such as your compliance records. A checkpoint can then be
checked without trusting the server. Each checkpoint signs this exact text:

```
securestor-audit-checkpoint-v1
tenant:<tenant uuid>
seq:<sequence number>
hash:<entry_hash, lowercase hex>
time:<created_at, RFC 3339 with nanoseconds, UTC>
```

The same key signs [promotion proofs](CI_CD_INTEGRATION.md#signed-proof-of-a-promotion).
After a rotation, give those who check proofs the new key file; it holds the
earlier keys too.

**Rotating the key:** set the new key, and put the old public key in
`AUDIT_CHAIN_TRUSTED_KEYS`. **Upgrading from a release that kept the key on
the storage volume:** copy `$STORAGE_PATH/keys/audit-chain-ed25519.key` into
your secret store and inject it as `AUDIT_CHAIN_SIGNING_KEY` (Helm:
`secrets.auditChainSigningKey`); the file already holds the base64 seed. If you
start with a new key instead, add the old public key to
`AUDIT_CHAIN_TRUSTED_KEYS` so earlier checkpoints still verify. **If the key is lost**, old checkpoints can no
longer be checked against it: they report `signed by unknown key` until the
public key is added to `AUDIT_CHAIN_TRUSTED_KEYS`. The public key is enough
for that, which is why you should keep a copy.

## What this does and does not protect against

| Threat | Covered |
|---|---|
| Application bug or compromised app account editing or deleting audit records | Yes: refused by the database. |
| Database user editing records with the triggers switched off | Detected: the chain breaks. |
| Database superuser rewriting records **and** recomputing the chain | Detected for every record up to the last checkpoint. Records written after the last checkpoint (at most one interval) are not protected against this until the next checkpoint; the SIEM copy still has them. |
| Database superuser deleting the newest records and their checkpoints | Detected by the anchor file, if it is on storage the attacker cannot write. |
| Compromised application (RCE) using its own database connection | Cannot edit or delete audit records: the runtime role lacks the privileges and cannot disable triggers. |
| Attacker with the database **and** the signing key | Not detected. Keep the key outside the database host, and keep the public key and a recent checkpoint outside SecureStor. |
| Deleting a whole tenant together with its log | Allowed by design: tenant deletion is itself an audited platform action. |
| Restoring an older database backup | Not detected by the chain, which is consistent. A newer checkpoint kept outside SecureStor shows the loss. |

## Detecting deleted newest entries (anchor)

Someone with full database access could delete the newest records together
with the checkpoints that cover them; the shortened chain still verifies on
its own. To catch this, every checkpoint is also appended to a file outside
the database:

```
AUDIT_CHAIN_ANCHOR_FILE=/var/lib/securestor/audit/checkpoints.jsonl   # default: <STORAGE_PATH>/audit/checkpoints.jsonl; "off" disables
```

Put it on storage the database host cannot write: a separate volume, an NFS
export without delete, or an object-lock bucket mount. Outside development the
API logs a warning at start while the anchor is on the storage volume (the
default) or turned off. Verification compares
the database with the anchor and reports *"the log ends at entry N but entry M
was checkpointed"*. The checkpoint job also runs this comparison for every
tenant on each run, logs `🚨 [AUDIT]` and sends an `audit.integrity_failed`
alert (Slack, webhook or email, see `ALERT_*`) when it fails.

## Forwarding to a SIEM

Copy every audit record and checkpoint, as it is written, to a syslog
collector (Splunk, Elastic, QRadar, Sentinel, rsyslog):

```
AUDIT_FORWARD_SYSLOG=tls://siem.example.com:6514    # or tcp://…:514, udp://…:514
AUDIT_FORWARD_CA_FILE=/run/securestor/siem-ca.pem    # optional CA for tls://
AUDIT_FORWARD_APPNAME=securestor
```

Messages are RFC 5424 (facility security/authorization, severity notice) with
the record as JSON. Delivery is asynchronous through a bounded queue of 10,000
events: an unreachable collector is retried with backoff and never slows down
requests. If the queue fills, events are dropped and counted in the log
(`[AUDIT-FORWARD]`); the database copy is unaffected.

## Least-privilege database role

The protections above assume the application cannot switch triggers off. So
the API serves requests as a separate login role, a member of
`securestor_app`: no superuser, no `BYPASSRLS`, no schema changes, and no
`UPDATE`, `DELETE` or `TRUNCATE` on the audit tables. Migrations run as the
schema owner:

```
DATABASE_MIGRATION_URL=postgres://securestor:…@db/securestor    # owner, migrations only
DATABASE_URL=postgres://securestor_runtime:…@db/securestor      # created and kept in step at start-up
```

The Compose bundle and the Helm chart set this up. With
`ENVIRONMENT=production`, the API refuses to start if it would serve requests
as a superuser, a `BYPASSRLS` role or the schema owner, unless
`DATABASE_ALLOW_PRIVILEGED_ROLE=true`.

## Notes

- Records written before this feature existed are chained once, oldest first,
  by the migration. Their integrity before that point cannot be proven.
- Deleting a user no longer clears `user_id` on their audit records (that was
  an update). The records keep the ID of the user who acted.
- The older, never connected `internal/audit` code (`audit_events`,
  `BatchSigner`, WORM sealing) has been removed.
