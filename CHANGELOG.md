# Changelog

Notable changes in each release. Versions follow [Semantic Versioning](https://semver.org);
before 1.0.0, a minor version (0.2.0) may change behaviour. The notes say so.

## Unreleased

## 0.3.0

SecureStor now does much more for the EU Cyber Resilience Act: a guided risk assessment, technical files that
are kept unchanged, published security advisories, messages to customers and the information for users. It hosts
Go, Rust, Debian, RPM, Conan, Terraform and Hugging Face packages, scans images from Docker Hub before they are
pulled, and can keep each repository in its own storage zone. **Before you upgrade,** make a backup and read
this list. The database is updated at the first start.

**The server or the upgrade can stop until you have changed these:**

- **`ENVIRONMENT`:** every name except `development`, `dev`, `local` and `test` now has the rules of
  production. With insecure settings the server refuses to start and lists them.
- **Redis in production** needs a password in `REDIS_URL`.
- **Secrets that were published by mistake** are refused. Do not just replace `JWT_SECRET`; follow
  [Replace a published secret](docs/production-hardening.md#replace-a-published-secret).
- **Helm:** with `storage.objectStore`, choose where backups go: `backups.volume.enabled=true` or
  `backups.enabled=false`. In production, scanners now run in separate scan workers: add the key
  `scan-worker-token` to your Secret, and check that the nodes have Linux 5.13 or later with Landlock. Or set
  `scanWorkers.enabled=false`.
- **Separate scan workers** must be updated together with the server.
- **"Enforce SSO" now works.** If it is on, check that your users can sign in through the provider.

**More downloads can be refused:**

- **Images from Docker Hub** with more critical vulnerabilities than `DOWNLOAD_GATE_MAX_CRITICAL` allows
  (default 0), also those in the cache.
- **Artifacts with a newly known vulnerability,** without waiting for the next scan, and those where only
  OSV-Scanner found a critical or high one: its findings now have their real severity.
- **New versions from ConanCenter, Hugging Face and the Terraform registries,** if you have set
  `DOWNLOAD_GATE_MIN_AGE_DAYS`.
- **Artifacts whose malware scan failed.** Look for the label "Malware scan failed" after the upgrade, and
  scan them again.

**Also check:**

- **Files of product releases can no longer be deleted** for at least ten years, also those of existing
  releases.
- **Copies on storage nodes:** the replication switch now works, so where it is off, new files are no longer
  copied. New organisations start without storage nodes, unless you set `REPLICATION_BUCKETS`. Check after the
  upgrade that your nodes are active or inactive as you want.
- **If you run your own reverse proxy,** send these paths to the API as well: `/apt/`, `/rpm/`, `/go/`,
  `/cargo/`, `/conan/`, `/terraform/`, `/.well-known/terraform.json`, `/hf/`, `/csaf/` and `/api/notices/`.
- **If a firewall limits what the server can reach,** allow `production.cloudfront.docker.com` for images from
  Docker Hub. Without internet access, set `KEV_EU_FEED_URL` to a copy of the EU list, or to `off`.

### All changes

- **A deleted file is gone at once.** While its bytes were still being removed, for example by another
  server, a file could still be read for a moment.
- **Every environment name except development ones has the rules of production.** `ENVIRONMENT=prod`,
  `staging` or `ha` turned most security checks off, such as those for the key service and for verified
  database connections. Now only `development`, `dev`, `local` and `test` do. **Check before the upgrade** if you use
  another name than `production`: the server refuses to start with insecure settings and lists them
  all. The `ha` profile of `docker-compose.yml` is for evaluation: for an existing one, set
  `HA_ENVIRONMENT=development` in `.env.compose`, and run `./scripts/init-secrets.sh` once. New ones get a real master key instead
  of the public one.
- **Helm: backups are no longer lost with the pod.** With `storage.objectStore`, SecureStor's backups and
  its copy of the audit checkpoints were on temporary storage, while the backups were listed as succeeded.
  **Before the upgrade**, set `backups.volume.enabled=true` to keep them on a volume, or
  `backups.enabled=false` if you back up in another way; without either, the chart refuses.
- **Helm: scanners run in separate, sandboxed scan workers in production.** They were in the API pods,
  where a file that exploits a scanner could reach the keys and the database. **Before the upgrade**, add
  the key `scan-worker-token` to your Secret (`openssl rand -hex 32`) and check that the nodes have Linux 5.13 or
  later with Landlock. If you use storage zones with "Files may not leave this zone", set
  `scanWorkers.insideZones=true` if the workers may have these files; otherwise their scans fail. `scanWorkers.enabled=false` keeps the
  scanners in the API pods. New installations of the Compose bundle use workers too if the server has Landlock. Existing ones are not changed: run
  `./init.sh`, which says how to turn them on. See [Scan workers](docs/SCAN_WORKERS.md).
- **Helm: an installation as in the guide starts.** The chart now supplies `SMTP_ENCRYPTION_KEY`, from the
  key `smtp-encryption-key` of your Secret or generated, and names the keys that a Secret lacks.
  A `SMTP_ENCRYPTION_KEY` in `api.extraEnv` is used as before.
- **Remote repositories for Go modules and Rust crates.** SecureStor can now cache proxy.golang.org and
  crates.io. Modules are checked against Go's checksum database, which is served too, and crates against the
  index. The download policy, the list of known malware and the minimum age apply. In a virtual repository,
  the names of hosted modules and crates are never looked up outside. See
  [Remote repositories](docs/NATIVE_REGISTRIES.md#remote-repositories).
- **Where are our files?** With the Enterprise plan, **Compliance → Where Our Files Are** shows which storage
  zone holds the files of an organization or a repository, with moves, exceptions and the results of the latest
  checks. Download it as a signed report that names every file, or as a PDF. An auditor checks the signed
  report without SecureStor, with `securestor-cli verify-storage-report`. See
  [Storage zones](docs/production-hardening.md#storage-zones).
- **The check of a storage zone finds unknown files.** After reading every file it lists what the zone holds,
  and names files that the database does not mention as well as those that are damaged or missing. It removes
  nothing.
- **What you have to tell the users of a product.** A new tab of a product has fields for the information
  that the Cyber Resilience Act asks for in Annex II, and says which points are still missing. A release
  offers it as a page to print, as an HTML file for your website and as JSON. See
  [User information](docs/CRA_PRODUCTS_AND_TECHNICAL_FILE.md#user-information).
- **The minimum age covers ConanCenter, Hugging Face and the Terraform registries.** With
  `DOWNLOAD_GATE_MIN_AGE_DAYS`, clients of these now get the newest version, revision or commit that is old
  enough, as for npm, PyPI, NuGet and Maven. **If you have set it, newer versions that were served until now
  are refused.** Exceptions such as `terraform:hashicorp/*` let packages through. See
  [Malicious and brand-new packages](docs/MALICIOUS_PACKAGES.md).
- **A message before support for a product version ends.** Administrators and security administrators are
  told 90, 30 and 7 days before, and on the day itself. After the upgrade, versions whose support ends
  within 90 days, or ended in the last 7, get one message each. See
  [Releases](docs/CRA_PRODUCTS_AND_TECHNICAL_FILE.md#releases).
- **The Replication page shows only what works.** Quorum size, sync frequency, health check interval,
  failover timeout and the priority of a node could be changed, but had no effect, so they are gone from the
  page. The API still accepts them. The column "Files", which always showed 0, is gone too, and "Last Sync" is
  now called "Last check", which is what it was.
- **Editing a storage node no longer switches it on or off by accident.** The dialog took "Node is Active"
  from the node's health: saving an unhealthy node switched it off, and saving a healthy one that was switched
  off could switch it on. **Check after the upgrade** that your nodes are active or inactive as you want.
- **Your own Terraform and OpenTofu providers.** A `terraform` repository now holds providers as well as
  modules. Publish the `.zip` files of a release with `curl` or in the web interface, and use them with
  `source = "<host>/<repository>/<type>"`. SecureStor signs the checksums with a key of the repository,
  which the clients check. Every file is scanned as a program, and the download policy applies. See
  [Your own providers](docs/NATIVE_REGISTRIES.md#your-own-providers).
- **No copies on the same disk by default.** SecureStor used to copy every file to three folders next to
  the originals. That took three times the space of each file, and losing the disk lost the copies too.
  New organisations now start without storage nodes. Name folders on another disk in
  `REPLICATION_BUCKETS`, or, with the Enterprise plan, add buckets or folders under
  **Administration → Replication**. Organisations that have the three nodes keep them, and nothing is
  deleted: the page warns about nodes on the same disk and can stop copying and remove the copies.
  **Check before the upgrade:** to keep the three folders for new organisations as well, set
  `REPLICATION_BUCKETS=/app/storage/node1:/app/storage/node2:/app/storage/node3`.
  See [Copies on storage nodes](docs/production-hardening.md#copies-on-storage-nodes).
- **Kubernetes with an object store no longer copies to temporary storage.** The copies filled the pod's
  temporary volume and were deleted with the pod. After that, deleted files could stay at "removal
  pending". The Helm chart now sets `STORAGE_TEMPORARY=true`, which stops these copies and lets waiting
  removals finish.
- **The backup status is no longer wrong for a moment.** A backup that had just started could
  appear as failed with "The server stopped before this finished", and one that had just finished could
  appear without the time of the last success. A new backup or check was sometimes refused with "already
  running" right after the previous one ended.
- **Findings of OSV-Scanner have their real severity.** Every one was rated medium, also critical ones.
  They now have the severity that the advisory states, or the one of its CVSS score. **Check before the
  upgrade:** with the download gate on, an artifact can be blocked after its next scan if OSV-Scanner was
  the only one to find a critical or high vulnerability in it. Separate scan workers must be updated too.
- **Most vulnerabilities show their CVSS score.** The scores of Grype and OSV-Scanner were lost, and
  Trivy's were used only if they came from NVD. Scores that are still missing, also in older scans, come
  from SecureStor's [vulnerability database](docs/VULNERABILITY_DATABASE.md). CVSS 3 comes first, then 4, then 2.
- **Layers of unfinished pushes no longer fill the storage.** If a Docker push was refused or given up after
  layers were uploaded, these stayed in storage for good. They are now removed after seven days, unless an
  image uses them by then. This also covers Hugging Face uploads without a commit. Layers
  that earlier versions left behind stay.
- **New vulnerabilities are found without a new scan.** When there is newer vulnerability data, usually
  once a day, SecureStor matches the stored SBOM of each artifact, or the components in its package
  manifest, against it and adds what is new to the findings. Before, this waited for the weekly
  re-scan. Many artifacts are checked in one run, and only those with news one by one.
  The artifact's page shows how current the data is.
  See [New vulnerabilities between scans](docs/POST_RELEASE_MONITORING.md#new-vulnerabilities-between-scans).
  **Check before the upgrade:** with the download gate on, an artifact can now be blocked as soon as a
  new critical vulnerability in it is known. Separate scan workers must be updated too.
  `SBOM_RECHECK_ENABLED=false` turns it off.
- **Alerts and notifications name what is new.** A re-scan sent the same Slack, webhook and email alert
  every time, and stayed silent in the app when a new vulnerability replaced a fixed one. Now
  people are told about each new critical or high finding, and not again about known ones. Webhooks have
  the new field `new`.
- **Production checks the address of Redis.** With `ENVIRONMENT=production`, the server refuses to start if
  `REDIS_URL` has no password, and logs a warning if it does not use TLS. **Check before the upgrade:** a
  managed Redis without a password, such as ElastiCache without an AUTH token, needs one now. Without
  `REDIS_URL`, a production server runs without Redis and no longer looks for one on `localhost`.
  Spaces and line breaks around the address are ignored, and a wrong address no longer appears in the
  log, where it showed the password.
- **Public packages are copied to storage nodes on a disk.** SecureStor did not create the folders that
  most packages from npm, PyPI, Maven, Docker and other public registries need, so these copies failed
  with `no such file or directory` in the log. Downloads and nodes in buckets were not affected. Version
  lists and other indexes are no longer copied to any node, because they are soon out of date.
- **Public models, C and C++ libraries, and Terraform modules through SecureStor.** Remote repositories
  can now read from the Hugging Face Hub (models and datasets), ConanCenter, and the public Terraform
  and OpenTofu registries, including their providers. Files are cached, checked against the
  registry's checksums, and scanned before they are served; the download policy decides. Virtual
  repositories can put your own packages in front of the public ones. The "Set me up" tab shows how to
  configure the clients. **Many Terraform providers have critical vulnerabilities** in the Go libraries
  they are built with, and the default policy blocks those. See
  [Remote repositories](docs/NATIVE_REGISTRIES.md#remote-repositories).
- **Images from Docker Hub are scanned before they are pulled.** Remote and virtual Docker repositories
  served public images without a scan. With the download gate on, the first pull of an image now waits
  until it is downloaded and scanned, and the download policy decides about the result. AI models and
  Helm charts from Docker Hub are scanned as such. See
  [Images from Docker Hub](docs/NATIVE_REGISTRIES.md#images-from-docker-hub). **Check before the
  upgrade:** images with more critical vulnerabilities than `DOWNLOAD_GATE_MAX_CRITICAL` allows (default
  0) can no longer be pulled, also those that are already in the cache.
- **Pulls from Docker Hub work again.** Docker Hub now serves layers from `production.cloudfront.docker.com`,
  which the proxy refused, so remote Docker repositories could not deliver images that were not in the
  cache. If a firewall limits what the server can reach, allow this host. Signed download links no
  longer appear in the server's log.
- **A fix released on the same day counts as a fix.** If the affected release and the one with the fix had
  the same release date, the second was shown as "not affected" instead of "fixed", also in security
  advisories. The release that was created first now counts as the earlier one.
- **Notifications about blocked downloads with a long path arrive.** For files from remote repositories
  they were lost when the path had more than about 100 characters.
- **Every package type is scanned in remote repositories.** `.aar`, `.ear`, `.egg`, `.tar.bz2` and
  `.tar.xz` files were served without a scan.
- **The number of database connections can be set** with `DB_MAX_OPEN_CONNS` and `DB_MAX_IDLE_CONNS`.
  The Docker Compose deployment now uses 50 instead of 25, which keeps the web interface faster while
  many files are uploaded. Everywhere else the default stays 25. **With several API replicas**, check
  that PostgreSQL accepts enough connections: see
  [Database connections](docs/production-hardening.md#database-connections).
- **Decide whether files are copied, and take copies back with a signed receipt.** The switch on the
  Replication page works, in every edition, and a repository can be set to "Never copy" (tab
  **Copies**). This also covers Helm charts and packages fetched from remote registries. "Recall
  existing copies" removes the copies that were already made, older versions in buckets included, looks
  at every storage node again, and signs a receipt that an auditor can check offline with
  `securestor-cli verify-recall`. See [Copies on storage nodes](docs/production-hardening.md#copies-on-storage-nodes).
  **Check before the upgrade:** the switch was saved but had no effect. Where it is off, new files are
  no longer copied after the upgrade. `GET /api/v1/settings/replication/config` shows it as
  `enable_replication_default`. The old setting of a single repository (`enable_replication`) still has
  no effect.
- **Copies of fetched packages belong to their repository.** They go to the repository's folder on a
  storage node instead of the common folder `proxy/`, and are deleted with the repository. The packages
  already in `proxy/` stay there until all copies are recalled.
- **Security: unfinished uploads in a bucket are encrypted.** With an object store and encryption on, the
  parts of a Docker or Conan upload were stored unencrypted until the upload was finished. Uploads that are
  under way during the upgrade can be finished. Parts of abandoned uploads from before stay as they
  are: set a lifecycle rule for `uploads/` in the bucket.
- **"Hosted" instead of "Local"** is the name for repositories that hold what you publish. They can be
  on a disk or in a bucket. The API still calls the type `local`.
- **The page "Sovereign Cloud" is gone.** It was a preview without any function behind it.
- **OCI referrers API.** Hosted and virtual Docker repositories list referrers with the artifactType
  filter, and pushes report OCI-Subject, after each server finishes its startup backfill. Remote
  repositories return 404 for the API, so clients use the fallback tag.
- **Storage zones: some repositories on your own disks, others in a cloud.** Platform administrators add
  zones in **Platform Admin → Storage**: Amazon S3, S3-compatible storage such as MinIO, Ceph, STACKIT,
  OVHcloud or Scaleway, Google Cloud Storage or Azure. A repository gets its zone when it is created and
  can be moved later, in both directions, while it is in use. Files are encrypted before they are sent
  to a cloud zone. Files may be forbidden to leave a zone: then they are not copied to storage nodes, and
  only a platform administrator can move the repository out, with a reason. Available in every edition.
  Nothing changes until you add a zone. See [Storage zones](docs/production-hardening.md#storage-zones),
  also for what is **not** in SecureStor's backups.
- **A network drive can be a storage zone.** The server's administrator approves the folder with
  `STORAGE_ZONE_DIRS`. While the drive is not mounted, its files are unavailable, but nothing is written to
  the wrong disk and nothing looks deleted.
- **Copies in another storage zone, with the Enterprise plan.** A zone can copy its files to others, such as a
  second drive or a bucket at another provider. Failed copies are tried again, and the page shows how
  many files are copied. If the zone fails, downloads are served from a copy, also those that are running, and a platform
  administrator can make the copies the main place. Uploads are never put elsewhere without that
  decision. A check reads every file of a zone and restores damaged ones from a copy. Zones that
  files may not leave copy only to zones with the same rule.
  See [Storage zones](docs/production-hardening.md#storage-zones).
- **Storage nodes can be replaced by storage zones**, in **Platform Admin → Storage**. Copies to a node that could not
  be reached are now tried again; before, they were missing for good.
- **"Files may not leave this zone" now also covers scans, backups and the same file elsewhere.** Scan workers
  get such files only with `SCAN_WORKER_ZONE_TOKEN`; **if you use scan workers, set it up, or scans of
  these repositories fail.** A copy of a file that is uploaded to another zone is reported or refused. Scanners can be
  kept from looking up package names online, for any zone. The screen lists what the rule does not cover.
- **Storage that does not answer is reported as `503`** with `Retry-After`, not as `500`, so clients know
  that they can try again. This covers all package formats.
- **Downloads during a replacement work with several servers on one disk.** When another server replaced a
  file just while it was opened, the download could fail with `insufficient shards`.
- **The server starts while the object store does not answer.** It stopped at startup, because it could not
  read the shared proxy cache. Now it starts without that cache and enables it once the store answers.
  With `PROXY_SHARED_CACHE=on`, and when the store refuses the credentials or the bucket is missing, it
  still stops.
- **The first uploads of a new tenant can arrive together.** With encryption on, only one of them worked
  and the others failed with `500`. When the key service cannot be reached, the server's log now says so.
- **Helm charts can be downloaded when encryption is on.** `helm install` and `helm pull` failed with
  `500`. Charts that are already uploaded work after the upgrade; you do not need to upload them again.
- **A Helm repository can be named `charts`.** Uploads worked, but `helm repo add` failed with `400`.
- **Servers can start while others take uploads.** Each start locked all tables for a moment. That could
  end in a database deadlock: the new server stopped with `failed to run migrations`, or uploads
  failed with `500`. A start now changes only tables that need it, and tries again when the database is busy.
- **Security: "Enforce SSO" works.** The setting was saved but had no effect: passwords kept
  working. It turns them off for the tenant now, on the web, in the registries and for resets.
  API keys and platform administrators' passwords keep working. **If you had it on, check before
  the upgrade that your users can sign in through the provider**, because password accounts are not
  linked to it. The upgrade turns the setting off where no administrator has signed in with single
  sign-on. `main admin allow-passwords` turns it off when the identity provider is down. See
  [Enforce single sign-on](docs/OIDC_INTEGRATION.md#enforce-single-sign-on).
- **The session timeout of an SSO provider applies.** It was ignored, and sessions lasted up to
  24 hours. The default is 8 hours, so users of single sign-on may have to sign in more often.
- **The connection tests for SAML and LDAP tell the truth.** They could report success although nothing had
  been tested.
- **Security: the server no longer starts with secrets that were published by mistake**
  ([GHSA-96pv-88cr-rmrp](https://github.com/securestor/securestor/security/advisories/GHSA-96pv-88cr-rmrp)).
  This applies to the `JWT_SECRET` and the certificates in the first commit of the public repository, in
  every environment. If your server refuses to start after the upgrade, **do not just replace
  `JWT_SECRET`**: users with two-step verification could be locked out. Follow
  [Replace a published secret](docs/production-hardening.md#replace-a-published-secret). More sample
  values from the documentation are refused outside development, too.
- **Security advisories can be stored and have versions.** An advisory goes from draft to review to
  published. A published version never changes; the next one keeps the ID and the first date.
  Publication can be delayed with a reason. Each product has an Advisories tab with an editor, a
  preview and the history. It is in the paid plan with compliance reports. See [Stored advisories](docs/CRA_PRODUCTS_AND_TECHNICAL_FILE.md#stored-advisories).
- **Security advisories say how severe a vulnerability is and which files it is about.** They have the
  CVSS score with its vector, and the package URL, file name and SHA-256 of each release's artifacts.
  You can enter your own CVSS vector instead. For the scores, the vulnerability database is downloaded once in full after the upgrade (about
  320 MB).
- **Security advisories can be published on a public address.** Each tenant can have a page that everyone
  can read, with signed CSAF files, a feed and checksums for programs (a CSAF trusted provider). It is off
  until an administrator switches it on, and shows only what is published from then on. It is in the paid
  plan with compliance reports. See [Publish advisories on a public
  address](docs/CRA_PRODUCTS_AND_TECHNICAL_FILE.md#publish-advisories-on-a-public-address).
- **Messages to customers about a vulnerability or an incident.** SecureStor writes a first text from a CRA
  report or an advisory. You send it yourself and note when, how and to whom, or why customers have to
  wait. The note goes into the report and the technical file. Closing a report without one, or
  publishing an advisory about an exploited vulnerability that has no fix, shows a warning. It is in the
  paid plan with compliance reports. See [Tell your customers](docs/CRA_PRODUCTS_AND_TECHNICAL_FILE.md#tell-your-customers).
- **Send messages to customers by email.** Each product can have contacts. A person chooses who gets the
  message and presses Send; it goes out through the tenant's own mail server only, and SecureStor shows the
  result for each address and notes that customers were informed. Customers can unsubscribe. It is in the
  paid plan with compliance reports. See [Send it from
  SecureStor](docs/CRA_PRODUCTS_AND_TECHNICAL_FILE.md#send-it-from-securestor).
- **A guided cybersecurity risk assessment for each product**, as the CRA asks for (Art. 13). A form asks
  the questions in four steps and says what is open. An approved version never changes and goes into the
  technical file. It is in the paid plan with compliance reports. See
  [Risk assessment](docs/CRA_PRODUCTS_AND_TECHNICAL_FILE.md#risk-assessment). In the technical file,
  `vulnerabilities/accepted-risks.json` is now called `vulnerabilities/waivers.json`.
- **A technical file also contains the CRA reports that name its release.** Before, it had only those
  about one of its artifacts. A frozen version with such a report can be downloaded by administrators only.
- **Package URLs in OpenVEX documents changed** for scoped npm packages (`pkg:npm/%40scope/name`),
  Python packages (`my-lib` instead of `My_Lib`) and container images (`pkg:oci/name@sha256:…?tag=1.0`).
  Other tools did not recognise the old ones. The artifacts of a release also have a `filename` in the API.
- **Warnings about exploited vulnerabilities name your products.** The message, the email and the
  webhook say which product releases contain the artifact, or that no released product is recorded.
  Several artifacts of one product now come in one message. The webhook has the new fields `products`
  and `artifacts`. See [Which products are affected](docs/POST_RELEASE_MONITORING.md#which-products-are-affected).
- **Security: suspending a tenant now also stops its package clients.** Docker, npm, PyPI, Maven,
  NuGet, Go, Cargo, APT and RPM clients of a suspended tenant could still download and publish. They
  are refused with `403` now, and a tenant scheduled for deletion can only download. The web API and
  Helm already did this.
- **Security: a failed malware scan no longer counts as clean.** When ClamAV failed or ran out of time,
  the artifact could be downloaded as if nothing had been found. Such downloads are refused now, as
  they are when the whole scan fails (`DOWNLOAD_GATE_BLOCK_FAILED=false` allows both). The artifact
  shows "Malware scan failed" and is no longer "Compliant". **After the upgrade, check for artifacts
  with this label** and scan them again. The usual cause is that ClamAV had no signatures yet.
- Malware that was found stays blocked when a later scan leaves out malware or fails. Scanning a
  cached remote package by hand now looks for malware too; it could lift the quarantine of one before.
- `DOWNLOAD_GATE_REQUIRE_MALWARE_SCAN=true` refuses everything that ClamAV has not checked, also when
  ClamAV is not installed. Off by default. This adds a column to the database, which happens by
  itself at the next start.
- **Debian and Ubuntu packages.** The new repository type `apt` serves `.deb` packages to `apt`, with an
  index that SecureStor signs. Publish with `curl`. Caching Debian or Ubuntu mirrors is not supported yet.
  See [Debian packages](docs/NATIVE_REGISTRIES.md#debian-packages).
- **Red Hat and Fedora packages.** The new repository type `rpm` serves `.rpm` packages to `dnf` and `yum`,
  with an index that SecureStor signs. Publish with `curl`. Caching a mirror is not supported yet. See [RPM
  packages](docs/NATIVE_REGISTRIES.md#rpm-packages).
- **AI models in Docker repositories are scanned as models.** Models pushed with Docker Model Runner,
  KitOps, ModelPack tools or ORAS were scanned as container images, which found nothing in them.
  Now they get the checks for unsafe pickle files, damaged weights and licenses, and the UI marks
  them. **Scan models that you already have again.** If your own scan workflows are limited to
  the type `docker`, they no longer apply to these models. See
  [AI models in a Docker repository](docs/NATIVE_REGISTRIES.md#ai-models-in-a-docker-repository).
- **Model files compressed with zstd are examined.** They passed as unknown files before.
- **Terraform and OpenTofu modules.** The new repository type `terraform` is a private module registry with
  version ranges, for `terraform init` and `tofu init`. Every module is checked for insecure settings,
  secrets and programs it runs, and the download policy applies. See [Terraform and OpenTofu
  modules](docs/NATIVE_REGISTRIES.md#terraform-and-opentofu-modules).
- **Hugging Face models and datasets.** `hf upload`, `hf download` and `huggingface_hub` now work with
  repositories of the types `model` and `dataset`, with branches, tags and history. Every commit is scanned,
  and the download policy applies. See [Hugging Face models and
  datasets](docs/NATIVE_REGISTRIES.md#hugging-face-models-and-datasets).
- **Fixed: with encryption on, downloading a package in the web interface or API gave the encrypted
  file**, if a client such as npm or Docker had published it. Package clients were not affected.
- **C and C++ packages.** The new repository type `conan` is a private remote for Conan 2, with recipe and
  package revisions. Scans find known vulnerabilities of common libraries also when databases know them by
  another name (`libcurl` is `curl`). See [Conan packages](docs/NATIVE_REGISTRIES.md#conan-packages).
- Scans look into `.deb` and `.rpm` files and `.tar.zst` archives. npm packages in a `.deb` or `.rpm` file
  are found without a lock file, too.
- **Rust crates.** The new repository type `cargo` is a private registry for `cargo publish`, `cargo build`,
  `cargo yank` and `cargo search`. See [Rust crates](docs/NATIVE_REGISTRIES.md#rust-crates).
- **Go modules.** The new repository type `go` stores private modules and serves them to the go command
  (`GOPROXY`). Modules are uploaded as a zip that git makes.
  See [Go modules](docs/NATIVE_REGISTRIES.md#go-modules).
- **Released files are protected from deletion.** Artifacts of a product release can no longer be
  deleted or replaced for ten years after the release, or until support ends if that is later, as
  the EU Cyber Resilience Act asks. **This applies to existing releases too.** Retention rules keep
  them, also rules that do not protect product releases. An administrator can lift the protection of
  a release with a reason. See
  [Released files stay available](docs/CRA_PRODUCTS_AND_TECHNICAL_FILE.md#released-files-stay-available).
- Retention rules keep untagged OCI referrers while their subject manifest exists in the same
  repository and image. After the last subject record is deleted, a later retention evaluation
  applies the usual rules to those referrers.
- At startup, the registry records missing subjects of OCI referrers listed by older fallback tags,
  after checking their stored manifests. Unreadable manifests are logged and left unchanged.
- **Fixed: files pushed before v0.1.0 are now marked as encrypted or not.** The startup job that records this did not run on a real server until now; the referrer backfill in this release uses the same corrected path.
- Warnings about exploited vulnerabilities also use the EU list, published by ENISA. **Servers
  without internet access** need a copy of it (`KEV_EU_FEED_URL`), or set it to `off`. See
  [The two lists](docs/POST_RELEASE_MONITORING.md#the-two-lists).
- CRA reports: the text for the EU's reporting platform is prepared in the order of its form, with
  copy buttons, length limits and what is still missing. A recorded step can be corrected. See
  [The text for the EU's platform](docs/POST_RELEASE_MONITORING.md#the-text-for-the-eus-platform).
- **Reminders for CRA reports.** Administrators get a message in the app and by email before a deadline
  passes, and once when it is overdue. It is in the paid plan with CRA reports. See
  [Reminders](docs/POST_RELEASE_MONITORING.md#reminders).
- **The technical file of a release is kept.** The first version is frozen on its own after the
  release, signed, and never changes. You can add your own documents, such as the risk assessment,
  and freeze a new version. **Existing releases are frozen too.** See
  [Frozen versions](docs/CRA_PRODUCTS_AND_TECHNICAL_FILE.md#frozen-versions).
- Products record the EU countries where they are sold.
- Artifacts of released, supported products are scanned again before all others. The log warns when
  there are more artifacts than can be scanned again in time. See
  [Released products come first](docs/POST_RELEASE_MONITORING.md#released-products-come-first).
- Deleting an artifact shows why it was refused, for example because of a legal hold.
- Questions such as "Delete this?" appear in the app itself instead of a browser window, and name
  what is deleted. The message afterwards names it too and is grey with a bin. Red is only for errors.
- Windows such as "Edit role", "New API key" and "Change password" now work alike: Escape closes them,
  the keyboard stays inside, screen readers announce them, and the buttons stay visible. A click
  beside a form no longer closes it, so nothing typed is lost.
- **Security: secret artifact properties need write access to the repository.** Someone with the
  developer role but only read access to a repository could read its secret values through the API
  (`mask_sensitive=false`). They are masked now, and every reveal is in the audit log
  (`property_reveal`).
- Artifact properties: the window shows secret values on request, lists more than 100 properties,
  never shows those of another artifact, asks before typed text is lost, and follows the dark theme
  and the chosen language. When two people edit the same property, the second is told instead of
  overwriting the first (`version` in the API). Reserved keys such as `scanner.` are reserved in any
  case, and so are `scan.status`, `scan.date`, `scan.vulnerabilities`, `sbom.id`,
  `security.signature.verified` and `security.risk.score`. Statistics leave out repositories the
  caller cannot see.
- **A failed scan no longer hides an exploited vulnerability.** Warnings about exploited
  vulnerabilities were marked as resolved when the next scan failed, when one of its vulnerability
  engines failed, or when the file was replaced and not scanned yet. Only a full scan resolves them
  now. **Warnings that were closed by mistake open again** at the next check. See
  [Post-release monitoring](docs/POST_RELEASE_MONITORING.md).
- The status of a scan updates on its own on the Security Scan page, in the scan's details and on the
  artifact's page. Before, a scan could stay on "initiated" until you reloaded the page. The
  artifact's page also says why a scan failed.
- **`mvn deploy` works.** Maven, Gradle and other clients can publish releases and snapshots to
  local Maven repositories, and to virtual ones with a deploy repository. Published versions are
  immutable, and checksums are compared on arrival. See
  [Maven](docs/NATIVE_REGISTRIES.md#maven).
- The quick start uses the ready-made images, so nothing has to be built. To build from source as
  before, run `docker compose --env-file .env.compose up -d`.
- **Platform administrators can test cloud storage.** The Storage page shows where artifacts are stored and
  tests an S3, Google Cloud Storage or Azure Blob Storage bucket before you use it. It says which
  permission is missing.
- **A missing bucket is reported.** The Infrastructure page called S3 and Google Cloud Storage healthy when
  the bucket did not exist. The check lists objects now, so the server's identity needs the list
  permission, which the documentation already asked for.
- Replication nodes are no longer offered for Google Cloud Storage and Azure: the server never copied to
  them. The dashboard no longer counts "cloud storage" repositories, which was always 0.

## 0.2.0

SecureStor is now under the Apache License 2.0, refuses packages that are known malware, and has
ready-made container images. **Before you upgrade,** make a backup, and read the notes in bold about
API keys, retention rules and time zones. The database is updated at the first start.

- Ready-made images for Intel/AMD and ARM on `ghcr.io/securestor`, with signed provenance and the
  source code of the copyleft programs in them. See [Container images](docs/IMAGES.md).
- For contributors: `scripts/light.sh` runs the server from source with only PostgreSQL and Redis
  in containers, and a guide explains how to [add a scanner](docs/ADDING_A_SCANNER.md).
- **The license changes from AGPL-3.0 to Apache-2.0.** You may use, change and pass on the core
  also as part of closed products, as long as you keep the license and the notices. Versions
  released before stay under the AGPL-3.0.
- Contributors no longer sign an agreement. They sign off their commits instead
  (`git commit -s`), see [CONTRIBUTING.md](CONTRIBUTING.md).
- Scan workers: when the system kills the process of a scan, for example because memory runs out,
  the scanner programs it had started end with it. They could keep running and use memory.
- Fixes two-step verification: turning it on stopped with "Something went wrong on our side".
  This adds a column to the database, which happens by itself at the next start.
- API keys with the scope `admin:all` ("Full administrative access") can now do what an
  administrator can; they were refused. Only administrators can create such keys from now on.
  **Check your existing keys with this scope:** after the upgrade they have administrator rights
  if their owner is an administrator. Revoke those that should not.
- Artifacts can be deleted on the repository screen too, not only under Artifacts.
- **Fixes retention rules that broke multi-platform container images.** A rule in delete mode could
  keep a tag and delete the images of its platforms, which are stored on their own; the tag could
  then no longer be pulled. They now stay as long as a tag refers to them, and no longer count as
  versions. After the tag is deleted, a later daily run removes them. If such a rule has run on a
  repository with multi-platform images, pull those tags to check them and push broken ones again.
- The form for retention rules is easier to use. It offers the artifact types and names you have
  (firmware, for example, could not be chosen), says why a rule matches nothing, and when the first
  version will be old enough.
- **Known malicious packages are refused.** Remote repositories no longer serve npm, PyPI, NuGet and
  Maven versions that are known as malware, and leave them out of version lists. Stored artifacts
  that contain one cannot be downloaded either. This is on by default when the download gate blocks;
  `DOWNLOAD_GATE_BLOCK_MALICIOUS=false` turns it off.
- Brand-new public versions can be held back for some days, which stops most hijacked releases:
  `DOWNLOAD_GATE_MIN_AGE_DAYS=3`. Clients get the newest version that is old enough. A version that
  fixes a known vulnerability does not wait. Off by default. See
  [Malicious and brand-new packages](docs/MALICIOUS_PACKAGES.md).
- **Fixes times when PostgreSQL or the server is not in UTC.** Sign-in with OpenID Connect failed
  with "failed to store session state" when the database's time zone was ahead of the server's, and
  invitations, API keys and temporary roles could expire hours early or late. The server now always
  uses UTC with the database. The bundled Compose files already set both to UTC; nothing changes there.
  **If your own database or server runs in another time zone:** stored times are not rewritten,
  because it is not recorded which clock wrote them. Times from before the upgrade can be off by the
  difference to UTC, so check expiry dates that matter, such as those of API keys. Daily figures now
  start at midnight UTC.

## 0.1.2

Upgrade if you push container images. There are no database changes: build the images again and
restart.

- Fixes pushes of container images that now and then ended with error 500 when images with the
  same layers were deleted at the same moment ("deadlock detected" in the log).
- Removes the Python tool Safety from the server image. SecureStor never ran it, and its free
  database is for non-commercial use only. Python packages are still checked with Grype,
  OSV-Scanner, dep-scan and Bandit.

## 0.1.1

Fixes for the first start. There are no database changes: build the images again and restart.

- Fixes the quick start: `docker compose` stopped because the file `.env` was missing, and the
  server could not read its passwords when `init-secrets.sh` was run as root. With 0.1.0, run
  `touch .env && chmod 700 secrets && chmod 644 secrets/*.txt` after `init-secrets.sh`.
- Fixes the scanners on ARM computers, such as Macs with an M chip: the image contained their
  Intel versions. Build the image again to get the right ones.
- Every change is now checked with CodeQL, and GitHub tries the quick start from the README.

## 0.1.0

The first release of SecureStor, an artifact repository that scans, signs and documents what
you ship. **It is a beta: evaluate it before you rely on it.**

### What is in it

- **Repositories** for Docker/OCI, npm, PyPI, NuGet, Maven, Helm, generic files, AI models and
  datasets, and firmware: local, remote (a cache of a public registry) and virtual
- **Scans** for vulnerabilities, malware, secrets and licenses, also of archives inside a
  package, optionally in a separate sandboxed container
- **A download gate** that refuses artifacts with more critical or high findings than you allow
- **SBOMs, signatures, provenance and VEX**, and a policy check for CI/CD pipelines
- **Promotion** of builds through lifecycle stages, with approvals, signed proofs, rollback and
  a warning when a released build no longer meets its requirements
- **Access control** with tenants, roles, API keys, two-step verification and OIDC sign-in
- **Records**: tamper-evident audit log, legal holds, retention and GDPR erasure
- **Tools**: `securestor-cli` for pipelines, and `securestor-migrate` (beta) to copy
  repositories from Artifactory or Nexus

### Security

- Fixes an SQL injection in list requests
  ([GHSA-96pv-88cr-rmrp](https://github.com/securestor/securestor/security/advisories/GHSA-96pv-88cr-rmrp), high).
- Access checks were tightened in several places. If you run an earlier checkout of this
  repository, update to this release.

### Good to know

- **There are no ready-made server images yet.** Build them from this tag: see
  [Build the images](https://github.com/securestor/securestor/blob/v0.1.0/deploy/compose/README.md#build-the-images).
  The files below are the command line tools.
- In production, the server needs an AWS KMS key. Other key services are not supported yet.
- Database changes of an upgrade cannot be undone. Make a backup first.
- The Helm chart has no default image address any more. Set `image.api.repository` and
  `image.frontend.repository`.
- Publishing with `mvn deploy` has not been tested with a real Maven client yet.
- The tools are not signed with an Apple or Microsoft certificate. The
  [tools guide](https://github.com/securestor/securestor/blob/v0.1.0/docs/TOOLS.md) shows how to check a download.
