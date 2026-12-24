# Design: updatable and extensible security scanners

Status: phases 0 and 1 are built, the rest is a proposal · Scope: scanning, tool catalog, deployment · Researched 2026-12-22

## 1. Summary

SecureStor's scanners are fixed in the API image. This design lets a platform
administrator **update a scanner** and **add a new one** without a new
SecureStor release, and makes both safe enough for regulated customers.

- **A scanner is a signed package (a "tool pack")** stored in a SecureStor
  repository. Updating and adding are the same operation: install a pack
  version, then activate it.
- **Scans run in a separate scanner worker**, not in the API. The worker has
  no database access, no master key and no internet access. Each tool also runs
  in its own sandbox.
- **The catalog is part of the API**, not another service.
- **New versions prove themselves first.** A candidate is run in the background
  on the customer's own artifacts, and the administrator sees which findings
  and which release gates would change *before* activating it.
- **A bad version can be recalled.** A signed revocation stops the tool, lists
  every scan that relied on it, and rescans those artifacts.
- **Every scan is explainable.** It records the exact tool, vulnerability data
  and manifest that produced it, as a signed attestation.

The last three are what set this apart from other registries (§ 3).

The review for this design also found two security problems in today's scanning.
Both are fixed; what remains open needs the worker (§ 2.1).

## 2. Where the code is today

Verified in the source on the date above.

| Area | Today | Consequence |
|---|---|---|
| Tool versions | Pinned with SHA-256 sums in the `Dockerfile` | Safe, but every update needs a new image |
| Adding a scanner | Go code, `registerAllScanners`, `scannerPrograms` and an image build | Customers cannot do it |
| Where tools run | Child processes of the API, as the same user | A compromised tool has the API's reach (§ 2.1) |
| Queue | `scan_jobs`: leases, `SKIP LOCKED`, priorities, per-tenant limits, retry when a worker dies | Reusable as it is |
| Workflows | Steps name scanners; missing required steps already fail the scan | New tools fit in as steps |
| Failed tools | Recorded as failures (`ScanErrorMetadataKey`), not as clean results | Keep this rule |
| Finding model | `scanner.Vulnerability`: CVE, severity, package, fix | No file location, rule, category or fingerprint, which SARIF tools need |
| Signing | DSSE/in-toto, cosign, hybrid Ed25519 + ML-DSA-65 for bundles | Reusable for packs |
| Registry | The Docker endpoint accepts OCI manifests with any config and layer types | Can already store packs |
| `plugin_manager.go`, `enhanced_orchestrator.go` | An in-process plugin framework that nothing used. Removed | In-process plugins do not isolate anything |

### 2.1 Findings from this review

1. **Scanner programs inherited the API's environment. Fixed.** It held
   `DATABASE_URL`, `JWT_SECRET`, the Redis password and the encryption settings.
   Programs are now started through `internal/toolenv`, which passes only a short
   list of variables, and the API process is protected from being read through
   `/proc`.

   **Still open until the worker exists:** scanners run as the same user as the
   API, so they can read its files, including the storage volume, mounted keys
   and other scans' temporary files, and `pg_dump`'s database password while a
   backup runs.
2. **TruffleHog tried the secrets it found at their providers. Fixed.** That is
   now off unless `SCAN_VERIFY_SECRETS=true`.
3. **OSV-Scanner and Maven SBOM generation use the internet during a scan.**
   Results depend on outside services, and air-gapped sites get less coverage.

## 3. How this compares

### 3.1 What others offer

| Product | Outside tools | Who runs the tool | Sources |
|---|---|---|---|
| **JFrog Xray / Advanced Security** | Custom secret patterns (RE2 expressions), custom issues through an API, SBOM import, signed evidence from partner tools (Enterprise+) | The customer, elsewhere. JFrog stores the result | [1] [2] [3] [4] |
| **Harbor** | Any scanner behind Harbor's adapter HTTP API. Container images only | The customer. The spec says Harbor "is not responsible for management or deployment of the adapter services" | [5] |
| **GitLab** | Any tool that writes GitLab's report format or SARIF | The customer's CI job | [6] [7] |
| **Sonatype Lifecycle** | Third-party analysis of CycloneDX and SPDX files | The customer, elsewhere | [8] |
| **SecureStor (this design)** | Any command-line tool, for every artifact type | **SecureStor**: distributes, verifies, sandboxes, previews, records and recalls it | — |

### 3.2 What can be claimed

**Bringing your own scanner is not unique.** Harbor has had it for images since
1.10, and JFrog and GitLab accept outside results. A claim of "the only registry
with custom scanners" would be wrong.

What was **not found** in the public documentation of these four products is
the managed life cycle:

| Capability | Why a buyer cares |
|---|---|
| **Upgrade preview** on the customer's own artifacts | No surprise release blocks, and no silently lost findings |
| **Recall with automatic rescan** | Answers "which releases did the bad scanner approve?" in minutes |
| **Signed proof of each scan's exact tool and data** | Audit and CRA technical-file evidence |
| **The same life cycle when air-gapped** | Regulated and defence sites are not left on old tools |
| **One contract for all artifact types**, including firmware and AI models | Not only container images |

Suggested wording: *"Run any scanner inside your registry, safely: signed,
sandboxed, previewed on your own artifacts, and recallable."* This rests on
reading public documentation, not on testing the products. Recheck it before it
goes into marketing material.

### 3.3 Why recall matters: the Trivy incident

On 19 March 2026 an attacker published a malicious Trivy **v0.69.4** through
Trivy's normal channels; it was available for about three hours. Malicious
Docker Hub images 0.69.5 and 0.69.6 followed on 22 March, for about ten hours.
The compromised GitHub Actions searched for cloud credentials, SSH keys, `.env`
files and database passwords. [9]

SecureStor uses Trivy, so this is a direct design input:

| Lesson | Design response |
|---|---|
| "Always latest" would have installed it | A new release waits before it is offered (§ 6.2) |
| The attacker triggered the project's own release pipeline, so a valid upstream signature may not have helped *(our inference)* | Upstream signatures are necessary, not sufficient: waiting period, tests, sandbox |
| Scanners are attractive because they run next to secrets | The worker has no secrets worth stealing (§ 5) |
| Afterwards, users had to work out whether they were affected | Revocation lists the affected scans (§ 7.3) |

## 4. Architecture

```mermaid
flowchart LR
    subgraph V["SecureStor release pipeline"]
        UP["Upstream releases"] --> T["Verify, wait, test"] --> S["Sign and publish"]
    end
    S -- "online sync, or air-gapped bundle" --> CAT

    subgraph API["SecureStor API: control plane"]
        CAT["Tool catalog and trust"]
        PACKS["Tool pack repository"]
        Q["Scan queue"]
        RES["Results, gates, evidence"]
    end
    ADM["Platform admin"] --> CAT
    CUST["Customer's own signed pack"] --> PACKS

    subgraph W["Scanner worker: no secrets, no internet"]
        SUP["Supervisor"]
        SB1["Sandbox: trivy"]
        SB2["Sandbox: acme/gitleaks"]
        SUP --> SB1
        SUP --> SB2
    end
    SUP -- "asks for a job" --> Q
    SUP -- "verified download" --> PACKS
    SUP -- "raw reports" --> RES
```

| Part | Where | Responsibility |
|---|---|---|
| **Catalog** | API, Postgres | Known tools and versions, trust keys, active set, previews, revocations |
| **Pack repository** | A SecureStor OCI repository owned by the platform, not a tenant | Stores packs by digest |
| **Data mirror** | API | Fetches vulnerability databases, verifies them, serves them to workers |
| **Scanner worker** | New container, `cmd/scan-worker`, same codebase | Downloads packs, runs tools, returns raw reports |
| **Result service** | API | Validates reports, applies policy, stores, signs |
| **Release pipeline** | SecureStor's CI | Builds the official packs |

### 4.1 Who does what in a scan

`ScanService.scanArtifact` does everything today. It splits like this:

| Stays in the API | Moves to the worker |
|---|---|
| Claiming the job and choosing the workflow | Running every step's tool |
| Decrypting the artifact, archive-bomb check | SBOM generation, ClamAV |
| Validating reports, severity, waivers, gates, notifications | Go-based scanners (AI model, dataset, firmware) |
| Storing and signing results | |

The Go-based scanners move too, because they also parse untrusted files.

### 4.2 Worker protocol

Workers call the API on a separate internal port that the proxy does not
publish. The API never connects to a worker, so workers can sit in another
network zone.

| Call | Purpose |
|---|---|
| `POST /worker/v1/heartbeat` | Reports health, platform and installed tool set; returns the wanted tool set and revocations |
| `POST /worker/v1/jobs/claim` | Long poll. Returns a plan and a token for this job only |
| `GET /worker/v1/jobs/:id/content` | The decrypted artifact |
| `GET /worker/v1/blobs/:digest` | Tool packs and vulnerability data |
| `POST /worker/v1/jobs/:id/renew` | Extends the lease |
| `POST /worker/v1/jobs/:id/results` | Reports, exit codes, resource use |

- Each worker has its own credential, issued at enrolment and revocable.
- A job token allows one job's content and one result, and expires with the lease.
- The worker never sends a tenant or artifact ID; the API takes them from the job.
- `scan_jobs` keeps its claim query. The API runs it on the worker's behalf.

## 5. Isolation

**Assume a tool is malicious.** It is third-party code reading files chosen by
strangers.

### 5.1 Layers

| Layer | Stops |
|---|---|
| **1. Separate worker** without database, key or storage access | Theft of SecureStor's secrets and other tenants' data |
| **2. No internet**: the worker's network reaches only the API's worker port | Sending data out |
| **3. A sandbox per tool run** | One tool reading another's files, the job token or a later scan |
| **4. Limits** on time, output size, processes and disk | Denial of service |
| **5. Reports treated as untrusted input** | Attacks on the API through a crafted report |

### 5.2 The sandbox

The supervisor starts each tool with:

- **Landlock** rules: read the pack, its data and the one input file; write only
  its scratch folder. Landlock also stops it inspecting processes outside its
  sandbox. It needs no extra privileges.
- **A seccomp filter** that refuses internet sockets, namespaces and mounts.
- `no_new_privs`, no capabilities, a read-only root file system, and an
  environment built from an allow-list.
- A scratch folder that is deleted after the run.

Why this and not the obvious alternative: tools like Bubblewrap need new
namespaces, which Docker's default seccomp profile refuses [10]. Landlock is
allowed by that profile [11], so it works on a plain Compose server without
extra privileges or access to the Docker socket.

| Level | Isolation | For |
|---|---|---|
| **Standard** | Landlock + seccomp in the worker | Compose and Kubernetes; official packs |
| **Strong** | The same, with the worker under gVisor (`RuntimeClass` on Kubernetes, `runtime: runsc` on Docker) | Recommended when customers add their own tools |
| **Strict** | One short-lived pod per scan under gVisor or a microVM | Shared SaaS, high-assurance sites |

gVisor supports Landlock's file rules but not its newer network rules [12]. That is
why the network block uses seccomp, plus the worker's network itself.

**If the kernel lacks Landlock**, the worker reports `isolation: degraded` and
runs official packs only. It refuses custom packs.

**Memory** needs care. A per-tool memory limit needs cgroup delegation, which a
plain container does not have. Standard level therefore relies on the container's
limit plus a watchdog in the supervisor. Strict level gives each scan its own.

### 5.3 What this does not solve

A malicious tool can still **lie about the file it is scanning** and report it
clean. The sandbox cannot detect that. What reduces the risk: overlapping tools
(Grype, Trivy and OSV-Scanner cover many of the same packages), the upgrade
preview, and recall.

### 5.4 Tools that need the network today

| Need | Answer |
|---|---|
| Grype, Trivy, OSV-Scanner, dep-scan, ClamAV databases | Mirrored by the API as data packs; tools run in offline mode |
| Maven dependency resolution (`cdxgen`) | Through SecureStor's own Maven proxy repository |
| TruffleHog secret verification | Off by default. If switched on, egress only to the listed hosts through a filtering proxy |
| A custom tool that must call out | The manifest lists the hosts, and an administrator approves them |

## 6. Tool packs

### 6.1 Format

A pack is an **OCI artifact**: `artifactType: application/vnd.securestor.tool.v1`,
the manifest as config, and one layer per platform (`linux/amd64`,
`linux/arm64`). Using OCI means the existing registry, digests, replication
and standard clients such as ORAS work unchanged.

```yaml
schema: securestor.tool/v1
name: acme/gitleaks              # the part before "/" is tied to a signing key
version: 8.24.0
summary: Finds secrets in files
license: MIT
category: secrets                # vulnerability | secrets | malware | code | license | config
upstream:
  url: https://github.com/gitleaks/gitleaks
  digest: sha256:…
runtime: static                  # static | worker-v1 (needs the worker's base image)
accepts:
  artifact_types: [generic, npm, pypi]
  input: extracted               # file | extracted | sbom
command: ["{pack}/gitleaks", "dir", "{input}", "--report-format", "sarif", "--report-path", "{output}"]
exit_codes: { clean: [0], findings: [1] }     # anything else is a failure
output: { format: sarif, version: "2.1.0" }   # sarif | cyclonedx
data: []                         # for example: [grype-db]
permissions: { network: [] }
limits: { timeout_seconds: 300, memory_mb: 512, output_mb: 20 }
self_test:
  - { input: tests/with-secret, expect: { min_findings: 1 } }
  - { input: tests/clean, expect: { max_findings: 0 } }
```

Design choices:

- **`command` is a list, never a shell string**, so file names cannot inject
  commands.
- **Exit codes are explicit.** Many scanners exit with 1 when they find
  something. Guessing here turns a crash into a clean result.
- **A self-test must include a case with findings.** A tool that always says
  "clean" must not pass.
- **`runtime`**: Go programs are normally static. Python tools bundle their
  dependencies and target a versioned worker base image. That image should use
  glibc rather than today's Alpine (musl), because most prebuilt third-party
  programs expect glibc.
- **Tools with their own output format** include a converter to SARIF in the
  pack. It runs in the same sandbox.

### 6.2 Official packs: from upstream release to catalog

1. **Detect** a new release (Renovate opens a pull request).
2. **Verify** the publisher's checksum and signature, and pin the digest.
3. **Wait**: 7 days by default. A person can shorten it for an urgent security fix.
4. **Test** on a fixed set of artifacts with known findings, for both platforms.
   Losing a known finding fails the build.
5. **Approve** by a second person, then sign and publish.

### 6.3 Trust

| Question | Mechanism |
|---|---|
| Who made this pack? | DSSE signature, Ed25519 + ML-DSA-65, using `internal/attestation` |
| Is the catalog current and complete? | **TUF** metadata, which protects against rollback, freeze and mix-and-match attacks and needs a threshold of keys [13] |
| May this key sign this name? | Keys are tied to a prefix. A customer's `acme` key cannot sign `securestor/trivy` |
| Is it exactly what was approved? | Activation records the digest, and workers compare it before every start |

- The TUF root keys stay offline, and changing them needs 2 of 3 holders.
- **Air-gapped sites** receive the same packs, data and TUF metadata in the
  existing signed bundles. Their metadata gets a longer lifetime. When it
  expires, scanning continues, the page shows the age, and installing new
  packs stops until the next bundle.
- Custom packs need a key that a **platform administrator** added. Tenant
  administrators cannot add keys or packs.

## 7. Life cycle

```mermaid
stateDiagram-v2
    [*] --> Available: catalog sync or upload
    Available --> Installed: signature and self-test pass
    Available --> Rejected: check fails
    Installed --> Preview: run beside the active version
    Preview --> Canary: admin approves
    Canary --> Active: no regressions
    Canary --> Installed: automatic rollback
    Active --> Retired: newer version active
    Retired --> Active: rollback
    Active --> Revoked: signed revocation
    Retired --> Revoked: signed revocation
```

### 7.1 Upgrade preview

The candidate runs in the background on a sample of the customer's recent
artifacts (default 200, spread over types and repositories). Its results are
stored separately and **never affect gates, notifications or reports**.

```text
Grype 0.122.1 → 0.123.0              sample: 200 artifacts, same vulnerability data

  Same findings          4,812
  New findings              37     6 critical
  No longer found            9     review needed
  Releases newly blocked     2     payments-api 4.2.0, gateway 1.9.3
  Scan time              +4 %
  Failures                   0
```

- **Both versions use the same data build.** Otherwise a new CVE would look like
  a change in the tool.
- "No longer found" needs a decision from the administrator, because it can be a
  fixed false positive or a real loss.
- Results stay on the customer's server.
- For a **new** tool there is nothing to compare, so the preview shows what it
  would report and block.

### 7.2 Activation

- **Tool set generations.** The active versions form a numbered set. Each scan
  uses one generation from start to finish, so a running scan never mixes
  versions, and rollback means activating the previous number.
- **Canary:** 10 % of scans first. A higher failure rate or time than the active
  version rolls it back automatically.
- **New tools start as advisory:** findings are shown but do not count towards
  gates. Making a tool **enforcing** is a separate step, so a noisy custom tool
  cannot block every release on its first day.
- **Automatic activation** is available per tool, off by default, for official
  packs only, and only when the preview shows no lost findings or new blocks.
- Two-person approval is optional, for customers who need separation of duties.
- The previous version stays installed. The versions shipped with the worker
  image remain as a fallback, so a new or offline server can scan at once.

### 7.3 Recall

A revocation is a signed entry in the catalog, or an administrator's action.

1. Workers stop using the version, at the latest at the next heartbeat (30 s),
   and stop runs in progress.
2. The previous good version becomes active. If there is none, the tool shows as
   missing, and workflows that require it fail their scans instead of passing them.
3. The API finds every scan that used the digest and marks it **"needs rescan"**.
4. Those artifacts are rescanned at low priority. Artifacts already released or
   in production come first.
5. The administrator gets a report: affected scans, changed verdicts, releases
   concerned.

Whether affected artifacts stay downloadable meanwhile is a policy setting:
`warn` by default, `block` for strict sites.

## 8. Vulnerability data

Data changes daily and tools change monthly, so they are separate packages with
separate rules.

| | Tool packs | Data packs |
|---|---|---|
| Update | An administrator activates it | Automatic |
| Check before use | Signature, self-test, preview | Upstream checksum or signature, opens correctly, not much smaller than the last one |
| When stale | Shown as "update available" | Tool shows as degraded after 48 h (configurable) |

- One download for the whole cluster, instead of one per replica.
- The build is recorded with each scan.
- A new build triggers the existing `on_new_vulnerability_data` rescans, which
  can then cover Trivy and OSV data as well as Grype's.
- **Check the licences** of the databases before SecureStor redistributes them.
  Mirroring at the customer's site avoids most of the question; air-gapped
  bundles do not.

## 9. Results and evidence

### 9.1 One finding format

SARIF (code, secrets, configuration) and CycloneDX (components and
vulnerabilities) are converted to one internal format, which adds these fields
to today's model:

| Field | Use |
|---|---|
| `category`, `rule_id`, `cwe` | Filtering, and policies per category |
| `location` | File and line inside the artifact |
| `purl` | Matching the same package across tools |
| `fingerprint` | Recognising a finding across scans, so waivers keep working after an update |
| `tool_run_id` | Which exact run reported it |

- **Severity:** SARIF's `security-severity` score when present, otherwise
  `error` → high, `warning` → medium, `note` → low. A tool can be given a
  maximum severity.
- **The same CVE from several tools** counts once, listing all tools that found it.
- **Reports are untrusted:** limits on size, depth and number of findings; text is
  escaped; links must be `https`. Too many findings makes the step a failure,
  never a silently shortened list.

### 9.2 Signed scan evidence

Each finished scan can produce an in-toto attestation, using the standard
vulnerability predicate (`https://in-toto.io/attestation/vulns`) [14] plus SecureStor's
own fields:

- the artifact digest
- each tool's name, version and pack digest
- each database's build time and digest
- workflow version, tool set generation, isolation level
- the result, and steps that failed or were skipped

It is signed with the existing DSSE code and can go into the CRA technical file.
It lets an auditor check *how* a release was approved, not only that it was.

## 10. Data model

New tables, added through `internal/database/schema`:

| Table | Scope | Holds |
|---|---|---|
| `tool_trust_keys` | Platform | Public keys, allowed name prefix, who added them |
| `tools` | Platform | Name, category, advisory or enforcing, automatic updates |
| `tool_versions` | Platform | Version, digest, manifest, state, self-test result |
| `tool_set_generations` | Platform | Immutable list of active versions, who activated it |
| `tool_previews` | Platform | Sample and comparison summary |
| `tool_revocations` | Platform | Digest, reason, signature |
| `data_versions` | Platform | Database, build time, digest |
| `scan_workers` | Platform | Credential hash, last heartbeat, generation, isolation level |
| `scan_tool_runs` | **Tenant** | Scan, tool digest, data digest, exit code, duration, outcome |

- `scan_tool_runs` has a `tenant_id`, so row-level security applies. An index on
  the tool digest makes recall fast.
- Platform tables have no `tenant_id`, so row-level security does not protect
  them. Their writes must be limited to platform administrators in the API.
- Preview details name artifacts, so tenant administrators see only their own.
- The old `security_tools` table is per tenant and described tools that were
  never run. Do not reuse it.

## 11. API and pages

| Method and path (`/api/v1/scanner-catalog`) | Who |
|---|---|
| `GET /tools`, `GET /tools/:name` | Any signed-in user |
| `POST /packs` (upload), `POST /tools/:name/versions/:v/install` | Platform admin |
| `POST …/preview`, `GET …/preview` | Platform admin |
| `POST …/activate`, `/rollback`, `/revoke` | Platform admin |
| `GET`, `POST`, `DELETE /trust-keys` | Platform admin |
| `GET /workers` | Platform admin |

- **CLI:** `securestor tool init | test | pack | sign | push`. `tool test` runs a
  pack in the same sandbox as the worker, so authors find problems before uploading.
- **Pages:** *Installed*, *Catalog* (updates and new tools), *Preview* and
  *Workers*, under the existing Scanners page.
- Every change is written to the audit log.
- **Removing a tool** is refused while a workflow uses it, and the page lists those
  workflows.

## 12. When something goes wrong

| Failure | What happens |
|---|---|
| No worker is running | Scans wait, the page warns. Nothing is reported clean |
| A worker dies during a scan | The lease expires and another worker takes the job (as today) |
| A tool crashes or runs out of time | The step fails. A required step fails the scan |
| The tool's report is invalid | The same as a crash |
| A pack's digest does not match | The worker refuses it and raises an alert |
| The catalog cannot be reached | Installed tools keep working, and the page shows the last sync |
| Data is out of date | The tool shows as degraded. Policy decides whether gates still pass |
| Workers have different tool sets | Each job names its generation, and only a worker that has it takes the job |

The rule behind all of these: **unknown is never clean.**

## 13. Threats

| Threat | Main defence | What remains |
|---|---|---|
| Upstream release compromised | Waiting period, tests, sandbox, recall | An attack that stays hidden longer than the wait |
| SecureStor's signing key stolen | Offline threshold root keys, second approver | Bad packs until the key is revoked |
| Malicious custom pack | Trust key, sandbox, advisory start, no network | False "clean" results from that tool |
| Artifact exploits a scanner | Sandbox, scratch folder deleted | Kernel bugs at Standard level; use Strong |
| Worker taken over | Job tokens, no secrets | The artifacts being scanned at that time |
| Rollback to a vulnerable tool | TUF metadata, generations | An administrator doing it on purpose (audited) |
| Crafted report attacks the API or pages | Limits, schema checks, escaping | Parser bugs |

## 14. Delivery

Each phase is useful by itself.

| Phase | Contents | Size | Done when |
|---|---|---|---|
| **0. Done** | Allow-listed environment for all scanner programs; TruffleHog verification off by default | S | A test tool that prints its environment shows no secrets |
| **1. Worker. Built** | `cmd/scan-worker`, protocol, sandbox, Compose and Helm ([guide](../SCAN_WORKERS.md)). Off by default: `SCAN_EXECUTION=worker` turns it on | L | Same findings as today on the test artifacts; a hostile test tool cannot reach the network, the job token or other files |
| **2. Updates** | Pack format, trust, data mirror, generations, rollback. Trivy, Grype, Syft and OSV-Scanner first | L | Trivy is updated and rolled back on an air-gapped server without a new image |
| **3. Safe change** | Preview, canary, recall, signed evidence | M | A revoked version triggers rescans and a report without manual work |
| **4. Custom tools** | SARIF and CycloneDX import, custom keys, CLI, catalog page | M | Someone outside the team adds Gitleaks using only the documentation |
| **5. Connections** | Results uploaded from CI; Harbor scanner adapters for images | M | A Harbor adapter scans an image in SecureStor |

Phase 2 solves updating, phase 4 solves adding tools, and phase 3 is the part
competitors lack. If time is short, cut phase 5 first.

**Python tools** (Bandit, dep-scan, Blint) come after the Go tools in phase 2.
They are harder to package, and can keep coming with the worker image until then.

### 14.1 What phase 1 does differently

- **One token for all workers**, with a second one accepted during a change.
  Credentials for each worker, which can be revoked, need the data model of §10
  and come with phase 2.
- **Jobs are handed out by the API replica that runs the scan**, from memory. The
  durable `scan_jobs` queue stays as it is, so a lost replica's scans still run
  again. Workers visit every replica.
- **The worker still needs the internet** for vulnerability data, OSV-Scanner and
  cdxgen. Phase 2 removes that.
- **The API image still contains the scanners**, so that the old mode keeps
  working. A slim API image can follow once workers are the default.

### 14.2 Prove these first

Short experiments that could change the design:

1. Do all current tools run correctly under Landlock and the seccomp filter?
   **Answered:** Trivy, Grype, Syft, OSV-Scanner, TruffleHog, Bandit, Blint and
   dep-scan do, and all but OSV-Scanner without network and with read-only databases.
   OSV-Scanner must be able to list the folders above its input. Not tried yet:
   ClamAV and `cdxgen`.
2. How much slower are scans with content passed through the API, for a 5 GB
   artifact in particular?
3. Which customer platforms have a kernel with Landlock enabled? Older enterprise
   distributions decide how common "degraded" is.
4. Do offline databases give OSV-Scanner and dep-scan the same findings as online?
   OSV-Scanner found the same 9 for one npm package; its npm database is 216 MB.
   dep-scan's application database is 5 GB on disk, the full one over 40 GB.

## 15. Alternatives not chosen

| Alternative | Why not |
|---|---|
| Rebuild the image for each update | Safest and cheapest. **Right if customers never add tools** and quarterly updates are enough. Phase 1 is still worth doing |
| Install with `pip` or Docker from the UI | Runs unverified code next to secrets, and is lost when the container is recreated. Already removed for this reason |
| One container per scan through the Docker socket | Access to the socket is equivalent to root on the host |
| A service per scanner (Harbor's model only) | The customer has to deploy and update each one. Offered as an extra in phase 5 |
| WebAssembly plugins | Excellent isolation, but the existing scanners do not run on it |
| Go plugins in the API | No isolation, and tied to the exact compiler version |
| The catalog as its own service | Another deployment and login for a list and a few admin actions |

## 16. Decisions needed

| # | Question | Recommendation |
|---|---|---|
| 1 | Do customers need to add their own scanners? | Ask three to five of them before phase 4. Phases 0–3 do not depend on it |
| 2 | Is Strong isolation (gVisor) required for custom packs? | Recommend it, and require it only for shared SaaS |
| 3 | Who runs the official catalog and holds the root keys? | A SecureStor instance you host; three key holders |
| 4 | Which edition includes it? | Official updates for everyone, as they are a security matter. Custom tools, preview and recall in Enterprise |
| 5 | How long is the waiting period? | 7 days, with an approved shortcut |

## Sources

Read on 2026-12-22.

1. JFrog, [Create Custom Secrets Scanner](https://docs.jfrog.com/security/docs/create-custom-secrets-scanner)
2. JFrog, [Create Issue Event](https://docs.jfrog.com/security/reference/create-issue-event)
3. JFrog, [SBOM Import](https://docs.jfrog.com/security/docs/sbom-import)
4. JFrog, [Create Evidence](https://docs.jfrog.com/governance/docs/create-evidence)
5. Harbor, [Pluggable scanner spec](https://github.com/goharbor/pluggable-scanner-spec) and [1.10 release](https://goharbor.io/blog/harbor-1.10-release/)
6. GitLab, [Security scanner integration](https://docs.gitlab.com/development/integrations/secure/)
7. GitLab, [SARIF reports](https://docs.gitlab.com/user/application_security/detect/sarif/)
8. Sonatype, [Third-Party Analysis REST API](https://help.sonatype.com/en/third-party-scan-rest-api.html)
9. Aqua Security, [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
10. Docker, [Seccomp security profiles](https://docs.docker.com/engine/security/seccomp/)
11. Moby, [Default seccomp profile](https://github.com/moby/profiles/blob/main/seccomp/default.json); Linux, [Landlock](https://docs.kernel.org/userspace-api/landlock.html)
12. gVisor, [Linux/amd64 compatibility](https://gvisor.dev/docs/user_guide/compatibility/linux/amd64/)
13. [The Update Framework specification](https://theupdateframework.io/specification)
14. in-toto, [Vulnerability predicate](https://github.com/in-toto/attestation/blob/main/spec/predicates/vuln.md)
