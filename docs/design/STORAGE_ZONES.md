# Storage zones: confidential files at home, the rest in the cloud

Status: all stages are built (January 2027). See [Stage 1](#stage-1-as-built), [Stage 2](#stage-2-as-built), [Stage 1b](#stage-1b-as-built) and [Stage 3 as built](#stage-3-as-built).

## The question

Some teams must keep their files on their own disks. Others want cloud storage.
Many companies have both kinds in one installation. Today one installation has
one store: its own disks, or one bucket. How can it have both, and how can a
company be sure, and show an auditor, that confidential files stayed at home?

The short answers:

- **A repository belongs to a storage zone.** A zone is a place for files: the
  server's own disks, a network drive, or one bucket.
- **A zone can be confined.** SecureStor then refuses every operation of its own
  that would put the zone's files somewhere else.
- **Everything written to a cloud zone is encrypted first**, in one place in the
  code, with a key the cloud store does not have.
- **Replication copies from zone to zone**, under the same rules, and SecureStor can
  read from a copy when a zone fails.
- **SecureStor records where each file is**, and signs a report about it that can
  be checked offline.

## What it promises, and what it does not

| Promise | Limit |
|---|---|
| SecureStor stores a confined repository's files only in its zone, and in the confined zones approved for its copies | People who may download a file can still take it elsewhere |
| A cloud zone holds only encrypted files, without their names | The provider sees sizes, times and access patterns |
| The report lists every file and where it is, as SecureStor recorded it | It cannot show that nobody copied a disk, a snapshot or a volume backup |
| File contents are covered | Names, versions, SBOMs and findings are in the database, wherever that runs |

Say "SecureStor keeps confidential files on your own disks and gives you signed
evidence". Do not say "cannot leak", "first" or "sovereign". A short comparison
found zones, regions or stores per repository in Sonatype Nexus, Cloudsmith and
Google Artifact Registry; the choice alone is not special. The combination of
enforcement, encryption and evidence is the feature.

## What the code does today

This is the state before stage 0. Stage 0 has fixed the replication settings and the
unfinished uploads.

| Finding | Where | Consequence |
|---|---|---|
| One store for everything | `BlobStorage.objects`, `internal/storage/blob_storage.go` | Needs a store per repository |
| **Replication ignores the repository.** Each stored file goes to all active nodes of the tenant, and a node can be an S3 bucket | `triggerReplication`, `ReplicateStream` | A confidential file can be copied to a cloud without anyone deciding it |
| Two replication settings have no effect: the tenant's switch (`enable_replication_default`) and the repository's (`enable_replication`). Both are saved, and the copying code reads neither. The web app never asks for the second and always saves "off" | `internal/replicate/replication.go`, `frontend/src/services/api/repositoryAPI.js` | Turning replication off does not stop the copies |
| A copy that fails is not tried again, and a restart loses those in progress. Only the log says so | `replicateArtifact`, `internal/storage/blob_storage.go` | Nobody knows how many files have a copy |
| Nothing reads the copies when the store fails | No caller of `ReadFile` in `internal/replicate/replication.go` | Copies help only somebody who restores them by hand |
| The proxy sends cached packages to the nodes unencrypted | `replicate`, `internal/handlers/remote_proxy_handler.go` | Packages from a private upstream are readable on the node |
| The code for chunked uploads stores its parts unencrypted. No route leads to it, so it cannot be used today | `internal/api/chunked_upload_handler.go` | Encrypt the parts before the route is added, or remove the code |
| Unfinished Docker and Conan uploads are staged unencrypted in the bucket | `ObjectUploads`, `internal/registry/uploads.go` | With a bucket, plain content reaches the cloud |
| The shared proxy cache is not encrypted by SecureStor | [PROXY_SHARED_CACHE.md](../PROXY_SHARED_CACHE.md) | Packages from a private upstream are readable in the bucket |
| Some storage names contain the package name and version | Helm and chunked uploads | Object names reveal them |
| Backups hold files only when there is no object store | `BackupConfig`, `internal/api/server.go` | Wrong once both exist |
| Files are encrypted above the storage layer, by each caller | `internal/artifactdata`, `internal/registry/sealed.go` | The storage layer cannot tell whether a file is encrypted |

Server-side encryption of the bucket still applies to the unencrypted cases. The
provider holds or can use that key, so it is not enough for the promise above.

What helps: files are already stored by tenant and repository, few places call the
storage layer, sealing in segments (`internal/encrypt/stream.go`) allows reading
ranges, and signed statements exist (`internal/promotion/proof`).

## Zones

| Field | Meaning |
|---|---|
| Name | "Confidential", "General" |
| Kind | `disk`, `folder` (a network drive, for example) or `object_store` |
| Confined | Files may not leave the zone, except as copies to approved confined zones |
| Copies to | The zones that get a copy of each file; empty for none |
| Connection | For a bucket: the settings, with keys encrypted by the installation's KMS |
| Zone key | For a bucket: encrypts its files; itself wrapped by the installation's master key |

- Every installation starts with one zone, **Default**: whatever it uses now, disks
  or the bucket in `BLOB_*`. An upgrade changes nothing until somebody adds a zone.
- There is **one disk zone**, the disks the server already has. Several servers
  need a shared disk for it, as they do today. An installation whose Default is a
  bucket can add the disk zone. More places on disk are `folder` zones, see
  [The customer's own storage](#the-customers-own-storage).
- A platform administrator creates zones and says which tenants may use them. Each
  tenant has a default zone.
- A tenant administrator picks one of the allowed zones when creating a
  repository.
- A cloud zone cannot be created with `ENCRYPTION_ENABLED=false` or
  `ENCRYPTION_MODE=mock`.
- A disk zone may also be confined; that is the usual case. A confined bucket zone
  means "this bucket and nowhere else".

With `ENCRYPTION_MODE=local` the master key is a file on the server. With `aws` it
is in AWS KMS, so a company that does not want AWS to be able to use the key needs
`local`. The zone's page and the report say which one applies.

## The customer's own storage

Customers can use storage that is not Amazon, Google or Azure:

| Storage | How |
|---|---|
| Anything with the S3 protocol: MinIO, Ceph, a European cloud, a storage system with an S3 option | An `object_store` zone with its own address |
| A network drive (NFS) or another disk | A `folder` zone |
| SFTP, WebDAV, an in-house system | An S3 gateway in front of it, which the customer runs |

There is no plugin system. A plugin would handle files and keys, and we would have
to support and secure it. A new kind of store is a change to the core: the six
functions of `ObjectStore`, the connection check and the form fields.

### S3-compatible storage

The server accepts an endpoint already. What changes:

- **The list says it.** "S3-compatible storage" is an entry of its own next to
  "Amazon S3". Under it are presets, such as MinIO, Ceph, STACKIT, OVHcloud and
  Scaleway. A preset only fills in fields and explains them; "Other" has them all
  empty. The values are taken from each provider's documentation when built.
- **Tested or not.** The page marks presets we have tested, with the date. Others
  can be used, and the connection check decides.
- **Private certificates.** The form takes the certificate of the company's own
  authority (PEM). It applies to this zone only, in addition to the system's list.
  There is no switch to skip the check of the certificate.
- **A stricter check.** Today it writes, reads, lists and deletes one small object.
  It also has to upload an object in several parts, read a range from the middle
  and list more than one page, where compatible stores differ most.
- An `http://` address stays possible for a private network. The page warns: the
  files are encrypted, but the traffic can be observed and changed.

### Folders

The page must never open any path somebody types: a folder zone could then read
and overwrite the server's own files. So there are two steps:

1. The server's administrator mounts the drive and approves it in the server
   settings: `STORAGE_ZONE_DIRS=nas=/mnt/nas,archive=/mnt/archive`.
2. The page offers the approved names, without letting anyone enter a path.

An approved folder may not be, contain or be inside `STORAGE_PATH`, the shard
folders, `BACKUP_DIR` or another approved folder. This is checked at the start,
with symbolic links resolved.

**A drive that is not mounted looks like an empty folder.** Files would then go to
the server's own disk without a sign. So the zone writes a marker with its ID into
the folder when it is created. Every server checks it before writing and before
reporting a file as missing. Without the marker the zone is unreachable; nothing is
written.

- With several servers, each one must see the same marker. Platform Admin names a
  server that does not.
- The files have the format of the disk zone, with all parts in the one folder.
  This repairs a damaged file but does not survive the loss of the drive, and the
  page says so.
- A folder zone may be confined. SecureStor cannot see where a drive really is; the
  report repeats what the administrator stated.
- The backup includes folder zones, like the disk zone. They can be left out one by
  one, for a drive that has its own backup; the report says which.

## Knowing where each file is

A new table has one row for each stored file:

```
blob_locations
  tenant_id, repository_id, storage_id   -- the key
  zone_id
  object_key     -- random in a cloud zone, so it reveals nothing
  state          -- writing | stored | deleting
  generation     -- changes with each write
  size, sha256   -- of the bytes as stored
  stored_at
```

- **Write:** add a `writing` row, store the bytes, then set `stored`. The row comes
  first, so a crash never leaves bytes that no row mentions.
- **Read:** the row says which zone to ask. No row means a file from before zones:
  it is in Default.
- **Overwrite:** the bytes get a new object key; the row changes only when they
  are complete. The old bytes are removed afterwards.
- **Delete:** set `deleting`, remove the bytes, then the row. The existing queue
  `content_deletions` tries again after a failure.
- A daily job removes `writing` rows and bytes that were abandoned.
- Old files get their rows from a background job. Until it has finished, the
  report says that it is incomplete.

The table is tenant data: it needs row-level security like the others.

This costs one indexed query for each read and write. A Docker pull makes several
such queries already; stage 1 measures the difference and we decide then whether a
cache is needed. A cache must never be the authority for where to write.

## Moving a repository

Because each file has its own row, a repository moves **without a pause**:

1. Set the repository's zone. New files go to the new zone at once.
2. A background job copies each old file, checks its SHA-256, and changes its row
   only if `generation` is still the same. If the file was overwritten or deleted
   meanwhile, the job drops its copy.
3. It removes the old copy. For a move into a confined zone, the move is finished
   only when the old files, and all copies in zones the new one does not copy to,
   are gone.

Reads work throughout. Any server can continue the job. Moving out of a confined
zone needs a platform administrator, a reason, and is written to the audit log.

Bucket versioning keeps deleted objects. The page says so before a move and
names the rule to add; SecureStor cannot remove noncurrent versions for you.

## Replication: copies between zones

A replication target is a zone. So it has the same connection form, presets,
certificates, check, encryption and place in the report as any other. Two examples:
"Confidential" copies to a second drive, "General" to a bucket at another provider.

- A platform administrator sets where a zone copies to. The tenant's switch and
  the repository's "never copy" can turn copies off, not send them elsewhere.
- **A confined zone copies only to confined zones**, each approved for it by a
  platform administrator. The audit log and the report name them.
- A target gets a copy only, not a copy of a copy. A zone can both hold
  repositories and be a target.

### Making copies

```
blob_copies
  tenant_id, repository_id, storage_id, zone_id   -- the key
  generation     -- of the file that was copied
  object_key
  state          -- waiting | copying | stored | removing
  attempts, next_attempt_at, last_error, stored_at
```

- The `waiting` rows are written in the transaction that sets a file to `stored`. A
  crash therefore loses no copy. An upload does not wait for its copies.
- Any server takes waiting rows, copies, and checks the SHA-256. After a failure it
  tries again, at growing intervals up to an hour, for as long as the target exists.
- An overwritten file is copied again; its old copy goes when the new one is there.
- Adding a target queues the files that exist already, behind new ones.
- A number of simultaneous copies limits the load.
- Deleting a file deletes its copies, through the same table. Erasing a person's or
  tenant's data is complete only when the copies are gone, as today.
- The proxy's cached packages use the same way, under the repository they were
  fetched for, or are not copied when its repository says so.

Platform Admin shows for each target "1,240 of 1,240 files copied", the age of the
oldest waiting copy and the last error. A copy that waits longer than an hour
raises an alert. The present rule "at least two copies or it failed" goes: one
target is a valid choice. A target that is down does not affect readiness.

### Reading from a copy

If a file's zone cannot be reached, or the file is missing or damaged there, the
router reads a complete copy of the **same generation**, and verifies its checksum.
A failure in the middle of a download continues from the copy at the same position.
Platform Admin and the metrics show that copies are in use.

- **Uploads do not go to a copy.** They fail until the zone is back. Accepting them
  elsewhere would leave two places that disagree.
- **Switching for good** is a decision: a platform administrator makes a target the
  main zone of the repositories. SecureStor first lists the files that have no copy
  there yet. Nothing switches by itself.
- After a zone returns, damaged or missing files are restored from the copy, when
  the administrator starts it.

**Copies are not a backup.** A deletion or an overwrite reaches them. And without
the database and the master key, copies in a cloud zone cannot be read. The page
says both.

### The nodes that exist today

Nodes in the replication settings keep working, for Default only, and never for a
confined zone. They get the retries and the count, and no reading from a copy.
"Convert to a zone" creates the zone, copies every file in the new format, and then
removes the old copies. A node that is a folder has to be approved by the server's
administrator first. New nodes can no longer be added; a later release removes the
old kind.

## Enforcement

One type, the **zone router**, replaces direct use of the store. Only it can open
a zone's store. Every caller names a tenant and repository, and gets the right
zone or an error: **an unknown or unreachable zone never falls back to another.**

| Way out | Rule for a confined zone | Stage |
|---|---|---|
| Replication | Today's nodes serve Default only (stage 1). Copies go only to confined zones approved for it (1b) | 1, 1b |
| Unfinished uploads (chunked, Docker) | Staged in the repository's zone, through the router | 1 |
| Shared proxy cache | Not used for repositories in a confined zone; the server's own disk is | 1 |
| Command line tools `blobcopy`, `replicate-s3` | Skip confined repositories and list what they skipped | 1 |
| Move to another zone | Platform administrator, reason, audit log | 1 |
| Backups | Files of the disk zone are always included, those of folder zones unless left out. The administrator confirms where `BACKUP_DIR` is; the report repeats it as "stated by the administrator" | 2 |
| Transfer bundles (Enterprise) | Export refused. An exception needs a reason, is for one bundle, and is in the report. The core offers a check, `MayLeave`, that the module calls | 2 |
| Scan workers | A worker receives the file. The administrator marks a worker as inside the zone; other workers get no jobs from it | 2 |
| Same file uploaded to another zone | Its SHA-256 is compared with confined files of the same tenant. Warn by default, block if set. The uploader is not told which repository has it | 2 |
| Scanners that look up package names online | Contents stay, names leave. Listed on the zone's page, with a switch to turn them off | 2 |

Promotion copies no files, so it needs no rule. Virtual repositories copy none
either; access rights decide who can read through them.

A test fails when code outside `internal/storage` opens an object store directly,
so that a later feature cannot add a way out unnoticed.

If a cloud zone cannot be reached, only its repositories fail, with a clear
message. The server stays ready and Platform Admin shows the zone as unreachable.

## Encryption in cloud zones

The router encrypts everything it writes to a cloud zone, including files a caller
has encrypted already. Encrypting twice costs some processor time, but the promise
then depends on one place instead of on every caller. Stage 1 measures it.

- Each file has its own key, wrapped by the zone's key, wrapped by the master key.
- Format: the segmented AES-256-GCM of `internal/encrypt/stream.go`. The tenant,
  repository and storage ID are authenticated with it, so a swapped object does
  not open.
- Object keys are random. The encrypted header holds the identity, so the table
  can be rebuilt from the bucket while the zone key exists.
- The zone key is in the database, wrapped. **Without the database backup and the
  master key a cloud zone cannot be read.** The page says so when creating one.
- A bucket set with `BLOB_*` keeps its present format as Default, and is shown as
  "encrypted by the application, not by the zone". Move its repositories to a new
  zone to change that.

## The report

"Where are our files?" for a tenant or a repository, as a page, JSON and PDF:

- each zone: kind, bucket or disk, confined or not, who holds the master key;
- each file: name, version, SHA-256 of the content, zone, since when;
- each copy: zone, since when, and files whose copy is still waiting;
- each move, exception and change of a zone's rules, with time and reason;
- places that are stated and not checked, such as the backup folder and where a
  network drive is;
- when the last **check** ran: it lists what each zone's store really holds and
  compares this with the table. Differences are in the report.

It is an in-toto statement in a DSSE envelope, signed with the installation's
Ed25519 key like promotion proofs, and it names the latest audit log checkpoint.
`securestor-cli verify-storage-report FILE --key KEY` checks it without a server.
A report made while files are still being recorded or moved is marked incomplete.

People's names are left out, as in promotion proofs; the audit log has them.

## Screens

- **Create repository:** "Where are the files kept?", with the allowed zones and
  one line on each: "On your own servers. Files never leave this zone."
- **Repository list and page:** a badge with the zone's name.
- **Repository type** "Local" becomes **"Hosted"** in all languages. It means a
  repository you upload to, and next to a storage choice the old word misleads.
- **Platform Admin → Storage:** the zones, with files, size, state and tenants;
  add, test and change one; progress of moves; where each zone copies to, how far the
  copies are, and "Convert to a zone" for today's nodes.
- **"Sovereign Cloud":** remove this screen. It calls `/api/v1/sovereign/…`, which
  the server does not have.

## API

| Request | Who |
|---|---|
| `GET/POST /api/v1/platform/storage/zones`, `PATCH/DELETE …/{id}` | Platform administrator |
| `POST /api/v1/platform/storage/zones/check` | Platform administrator; tests a connection, saves nothing |
| `GET /api/v1/platform/storage/zones/{id}/copies` | Platform administrator: progress and errors |
| `POST /api/v1/platform/storage/zones/{id}/make-main` | Platform administrator: use a target as the main zone |
| `GET /api/v1/storage/zones` | Tenant: the zones it may use, without connection details |
| `zone_id` in create repository | Tenant administrator; omitted means the tenant's default |
| `POST /api/v1/repositories/{id}/zone` | Tenant administrator; platform administrator if leaving a confined zone |
| `GET /api/v1/storage/report?repository_id=` | Tenant administrator, auditor |

A zone with files or copies cannot be deleted. A confined zone can be opened only by a
platform administrator with a reason, and that is in the report.

## What happens to "connect cloud storage"

Pull request 180, which is merged, moves a whole installation to one bucket, once, and pauses
uploads for the switch. With zones that is "move every repository", without a
pause and in both directions. So:

- **Reuse:** the connection check, encrypted storage of keys, the marker that stops
  two installations sharing a bucket, the checked copy, the form.
- **Leave out:** the write gate, the register of servers and the switch.
- **Migrate it.** Its connection becomes the first cloud zone, in the same upgrade that
  adds zones. An installation that has switched keeps all its files where they are.

## Stages

| Stage | What | Size | Done when |
|---|---|---|---|
| 0 | Replication honours the tenant's switch and a new choice per repository, "tenant's setting" or "never copy", for the proxy's copies too; unfinished uploads are encrypted; the word "Hosted"; remove "Sovereign Cloud" | S | With the switch off, or "never copy" chosen, new files reach no node and existing copies are removed when the administrator confirms it; an unfinished upload in a bucket is unreadable |
| 1 | Zones, router, locations, encryption, moves, screens; S3-compatible presets, private certificates and the stricter check | L | The tests below pass |
| 1b | Copies between zones, with retries and progress; then reading from a copy and switching to it, and converting nodes | M | The tests for copies below pass |
| 2 | The other ways out; folder zones | M | Each row of the table has a test that tries it and is refused; a drive unmounted during uploads leaves no file on the server's disk |
| 3 | Report, check, command line verification | M | Changing one byte of a report, or one object in a bucket, is found |

Stage 0 is useful on its own. It also has "recall copies": the copies are removed, every
target is looked at again, and a signed receipt says so. Stage 1b must keep this for
targets that are zones. Stage 1 is released only
as a whole; until 1b, only Default has copies, on today's nodes. "Confined" is not advertised before stage 2 is finished.

Tests for stage 1, on the S3 emulator, with two servers:

- Upload every package format to a confined repository, and to one in a cloud zone.
  The bucket holds nothing of the first, and no readable content or name of the
  second.
- Move a repository both ways during constant uploads, overwrites, deletions and
  downloads; stop a server in the middle. No failed request, and every checksum is
  the same.
- Make the bucket unreachable: confined repositories keep working.
- Connect a store whose certificate comes from a private authority: refused without
  that certificate, works with it.
- Upgrade an installation with files, on disks and on a bucket: everything is read
  as before.
- Delete a repository and a tenant with files in both zones: nothing is left.

Tests for copies, in stage 1b:

- Make a target unreachable, stop a server during copying, then bring both back: every
  file has its copy without anybody doing anything, and no copy of a deleted file is
  left.
- Copy a confined zone to one that is not confined: refused in the page and the API.
- Move repositories while their files are being copied.

Tests for reading from a copy, in stage 1b: take the main zone away during downloads;
they finish with the right checksum, uploads are refused with a clear message, and a
copy of an older generation is never served.

**Going back:** an older version does not know zones. The down migration refuses
while any file is outside Default, and says to move the repositories back first.

## Stage 1 as built

- **Nothing is written to the new tables until a second zone exists.** An installation without zones works as before.
- **Cost of the rows**, for a file of 10 kB on a developer's machine: an upload takes 29 ms instead of 24, a download 2.6 ms instead of 2.4. No cache is needed.
- **A move checks twice that the file is unchanged:** before it claims a place for its copy, and when it changes the row. With the second check only, an old version could replace a newer one stored under the same name.
- **Copies are read back** before the old file is deleted.
- **"Connect cloud storage" was never released.** Its connection becomes a zone on upgrade; the write gate and the switch are gone.
- **Tested against** the S3 emulator versitygw only. No product is called "tested" yet: MinIO or Ceph comes first.

## Stage 2 as built

- **Reading from a copy and converting nodes moved to 1b.** Both need copies between zones.
- **The marker of a folder zone is a folder**, `securestor-zone-<ID>`, not a file. It is created with the zone and never again. All other folders are created one by one below it, so without the drive there is nothing to write into, even if the drive goes away in the middle of an upload. A result counts only if the folder is the same one before and after the operation.
- **Files in a folder zone have random names**, and replaced ones are kept for an hour, as in a bucket: servers cannot lock a file for each other on every network drive.
- **A scan job carries the rules of its zone.** A server gives a confined file only to workers with a token from `SCAN_WORKER_ZONE_TOKEN`, and only if they say that they know the rules. If the zone cannot be looked up, the scan does not run.
- **The check for the same file** is in the one place that records artifacts. It compares whole files: not image layers, and not files inside a package.
- **`MayLeave`** refuses repositories that do not exist, too, and makes no exception that the audit log cannot record. The Enterprise module for transfer bundles has to call it.
- **Backups fail** if the drive of a zone in them is missing. A restore checks all folders before it replaces anything.
- **Not covered**, and said on the screen: downloads, the database and its copies, temporary copies during scans, the proxy cache on the servers' disks.
- **Tested with** folders that are renamed during uploads, not with a real NFS or SMB drive.

## Stage 1b as built

- **Two states instead of four**, `waiting` and `stored`. A server that copies holds a lease, and `blob_pending` names bytes that are being written or removed, as for files. A row keeps the old copy until the new one is there.
- **A copy counts only with the generation of the file.** A move gives the file a new generation but not new bytes, so its copies are taken over instead of being made again.
- **The settings are read after the claim for a copy is written down.** So a recall that looks at claims and copies misses none.
- **Each target has workers of its own,** so one that hangs does not hold up the others.
- **Switching to a copy** is a move that takes over the copies in the new zone, after reading them once. It works while the old zone is down. Files without a copy wait for that zone.
- **Copies go only to zones that the organization may use.** Otherwise the files of all organizations in Default would go to a zone that was meant for one.
- **New nodes can still be added,** unlike proposed above. Since then, new installations start without nodes, and warnings on the Replication page cover the usual mistakes. The page for zones offers to replace each node.
- **Nodes get retries** for uploaded files, not for packages fetched from public registries.
- **Converting a node** covers all organizations with a node in the same place, as a folder can have only one zone.
- **Backups leave copies out.** Each folder is looked up in the database, not recognized by its name, because a file and its copy can change places. A folder that became a copy during the backup is kept.
- **After a restore every copy is read again** before it counts. Good ones stay, the others are made again.
- **Tested against** the S3 emulator, with a connection that is cut, not with a real provider's outage.

## Stage 3 as built

- **The check has a third part.** It reads the files, then the copies, then lists the zone. A file counts as unknown only if no row names it, it is still there, and then still no row names it, because files come and go during the listing. A zone that does not answer before or after the listing is not taken for an empty one.
- **Not taken for unknown:** files from before zones that are not recorded yet, and files of products, which are never recorded. In a bucket, objects outside `files/` are not SecureStor's business.
- **Whose an unknown object in a bucket is,** nobody can tell: its name is random. Each report says how many there are in the zone.
- **`zone_since` is new.** The time of the upload stays the same in a move, so it did not say since when a file is in its zone. For files moved before this version the report leaves it out.
- **The report is one state of the database:** all its queries run in one read-only transaction.
- **Changes of a zone's rules** are in the audit log of the platform administrator's organization. The report takes the time, the change and the reason, and neither names nor other zones.
- **Not one byte of the signed file can change,** also not where the signature does not reach, such as the layout of the envelope. A file that was reformatted is refused.
- **The PDF is not signed.** It has the signed report as an attachment, so that both are of the same moment.
- **The audit log is signed for each report,** so the report names its state at that moment. If the log does not verify, the report is marked incomplete.
- **Checks do not run by themselves,** because reading everything costs money at a provider.

## Decisions needed

| Question | Recommendation |
|---|---|
| Which edition? | Zones, enforcement and encryption are free, like the other protections. The signed report is Enterprise, next to the evidence export |
| Should the same file in another zone be blocked? | Warn by default. Common files, such as licence texts or shared base layers, would otherwise block normal work |
| What about the old replication setting of a repository? | Do not start to honour it: it says "off" for every repository made in the web app, so all copies would stop silently. Add the new choice, with "tenant's setting" for existing repositories. Tenants that have turned the switch off get what they asked for; name this in the release notes |
| Which S3-compatible products do we call tested? | Start with MinIO or Ceph, which need no account, then STACKIT, OVHcloud and Scaleway. Name only what a test has covered |
| Which edition are copies? | Enterprise, like the replication settings today. Honouring "off" and "never copy" is free. When a plan ends, existing targets go on and stay readable; new ones need a plan |
| Zone per tenant instead of per repository? | Per repository, with a default for each tenant |

## Risks

- **Stores that are only nearly compatible.** The stricter check finds most of it, and
  checksums are verified on reading. Support has to ask for the product and version.
- **Reading a wrong place.** A row that is wrong hides a file. The check compares
  rows and stores, and the checksum is verified on reading as today.
- **Moves and copies at the same time.** Both change files in the background. Both
  check `generation`, and the tests run them together.
- **More depends on the database.** It already holds the keys of encrypted files.
  The restore test in the hardening guide must cover a cloud zone.
- **A new way out in later code.** The test above finds a direct use of a store, but
  not a feature that reads a file and sends it. Reviews have to ask for `MayLeave`.
- **Too much trust in the word "confined".** The limits at the top belong on the
  screen and in the report, not only here.
