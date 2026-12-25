# Build promotion: from nightly build to release

Status: phases 1 and 2 **built** (December 2026). Of phase 3, the signed
proofs, the evidence download, continued checking, product releases and device
update stages are built. Phase 4 is proposed. Where the text below differs from
[the guide](../CI_CD_INTEGRATION.md), the guide describes what was built.
See the plan at the end; the user guide is in
[CI_CD_INTEGRATION.md](../CI_CD_INTEGRATION.md#lifecycles-and-promotion).

## The question

A nightly build is deployed to a development environment. How does that
exact build become a QA build, a release candidate, a release and finally a
firmware update on customers' devices? Who decides, on what evidence? And
should SecureStor show the CI pipeline's status?

The short answers:

- **Build once and promote the same bytes.** Never rebuild for a later stage.
- **A stage is a signed state of a build, not a copy in another repository.**
  Promotion changes the state and records why. It copies no bytes.
- **Yes, show the CI status, but as evidence about the build.** It is an
  input to the promotion gates. SecureStor should not become a CI dashboard.

## What SecureStor already has

| Piece | Where | Role in promotion |
|---|---|---|
| Policy check for pipelines: pass, warn, pending or fail, with a reason for each check | `GET /api/v1/policy/check`, `internal/pipelinegate` | The gate for each stage |
| Promotion gate of a scan workflow | `internal/scanworkflow` (`GatePromotion`) | A per-team security bar |
| Provenance attestations (in-toto, SLSA), with Sigstore signature verification | `artifact_attestations`, `internal/attestation` | Proof of which build produced the bytes |
| Signatures, SBOMs, vulnerability scans, KEV catalogue | many | Gate inputs |
| Virtual repositories | `virtual_repository_members` | Can become the per-stage view |
| Users, groups, per-repository grants | `internal/repoaccess` | Who may promote to which stage |
| Products, releases, technical file, VEX, CSAF | `products`, `product_releases` | The CRA end of the pipeline |
| OTA releases: channels, rollout percentage, rollback | `ota_releases` | The device end of the pipeline |
| Tamper-evident audit chain, retention, legal holds | `audit_chain_*`, `retention_*` | Record, clean-up of old nightlies |

What is missing:

- A **build**: the group of artifacts one CI run produced, with the run's
  status.
- A **lifecycle**: the stages and the rules for moving between them.
- A **promotion record**, and **approvals**.
- **Stage views** for consumers.
- **Evidence a deployment can check without calling SecureStor.**

One constraint shapes the design. Blobs are stored per tenant, repository
and artifact (`internal/storage`, `BlobKey{TenantID, RepositoryID,
ArtifactID}`), not by content hash. Promotion by copying into another
repository, as Artifactory, Nexus and Cloudsmith do, would store every
promoted firmware image again.

## How other tools do it

| Tool | Unit promoted | Mechanism | Gates | Evidence | Status, December 2026 |
|---|---|---|---|---|---|
| **JFrog Artifactory**: build promotion | A build (build-info from the CI plugin) | Copy or move to a target repository, `POST /api/build/promote/{name}/{number}` | Status label only. Xray policies are separate | Status and comment in the build history. What happens to evidence attached to the build is not confirmed | Current |
| **JFrog**: Release Lifecycle Management, Release Bundle v2 | Immutable release bundle | Copy to the stage's repositories; signed evidence per promotion | Xray, manual | Signed, locked evidence file | **Deprecated.** No fixes after 31 July 2026, end of life 31 January 2028. JFrog's replacement is AppTrust, a separate product that promotes application versions through stages; it is not compared here |
| **Sonatype Nexus Pro** | The components with a tag | `POST /service/rest/v1/staging/move/{repo}?tag=` | None built in | Tag only | Pro licence only |
| **Cloudsmith** | One package | `cloudsmith cp` or `mv`; tags are labels | Rescans on copy | Copy history | Current |
| **Harbor** | Image | Replication between projects; immutable tags | Scan-based pull blocking | None | Current; no idea of a stage |
| **GitLab Artifact Central** | Package | Your pipeline downloads and re-publishes into a repository per stage; protected tags and roles restrict it | Whatever the pipeline does | None | **Beta, no promote action**, "not for production" |
| **GitHub** | Workflow artifact or image | Environments with protection rules; `gh attestation verify` in a job | Reviewers, custom apps | Sigstore attestations | Private repositories need Enterprise Cloud |
| **Kargo** (Akuity) | "Freight": a set of versions | Writes to Git for Argo CD. A stage graph; a stage accepts only freight verified upstream | Verification (analysis, soak time), approvals | Verification history | Current; not an artifact store |

What the market shows:

1. **The incumbents copy bytes between repositories.** That is costly for
   multi-gigabyte firmware and model files. It can also cut the
   link to the evidence, which is attached to the original.
2. **Policy and promotion are separate products.** The gate (Xray, IQ
   Server) is not the thing that promotes.
3. **The leader is moving.** JFrog is ending Release Bundle v2 in favour of
   AppTrust. GitLab's registry has no promote action yet.
4. **The stage is lost after deployment.** Only Kargo models stages
   properly, and it stops at Kubernetes. No tool follows a build to devices
   in the field or to the CRA records of the release.

## The proposal: evidence-carrying promotion

Five ideas together make it distinct.

### 1. A stage is a state, not a location

An artifact never moves. A **build** goes through the stages of a
**lifecycle**. Its current stage is a row in the database, and each move is
an append-only promotion record.

Consumers do not need to know about stages. A **stage view** is a virtual
repository with a minimum stage, for example `firmware-qa` or
`firmware-release`. It serves only artifacts whose build has reached that
stage, through the native protocols SecureStor already speaks (OCI, npm,
PyPI, Maven, Helm, generic).

- Promotion is instant, whatever the size, and stores no extra bytes.
- Rollback is promoting the previous build again: the view moves back at
  once.
- The digest that was tested is, provably, the digest that is released.
- Copying stays available as a separate, explicit step: export to an
  air-gapped site or replicate to another region, both of which SecureStor
  already does.

### 2. Every promotion produces a signed, portable proof

Each promotion produces a **SLSA verification summary attestation** (VSA).
It is an in-toto statement signed by SecureStor that records:

- the subject digests;
- the stage reached;
- the policy and the version of it that was applied;
- the result of each check;
- how many people approved (not who: a proof can go to customers).

It also records the hash of the build's previous promotion, so the
promotions form a chain.

A deployment checks the VSA instead of calling SecureStor:

- a Kubernetes admission controller (Kyverno, Sigstore policy-controller);
- an OTA server;
- a device bootloader;
- a customer receiving an air-gapped bundle.

The rule they check is "this digest reached `release` in tenant X, signed
by SecureStor's key". The VSA is stored with the build's other attestations
and goes into air-gapped bundles. Nothing deletes it on promotion.

### 3. Promotion keeps being checked

A build that passed its gates in March may meet a newly exploited CVE in
June. Other tools do not look again after promotion. SecureStor reruns the
gates of the build's current stage when a new KEV entry or critical CVE
arrives, using the existing new-CVE trigger of scan workflows.

If a released build no longer passes, it becomes **at risk**. It is not
demoted silently, because that would break running deployments.
SecureStor then:

- notifies the stage's owners;
- if the stage is set to, blocks *new* pulls through the existing download
  gate;
- for a CRA product release, starts the clock and drafts the Article 14
  notification, which SecureStor already reports on.

### 4. The pipeline continues to the field and to the CRA record

The last stages are not "prod":

- **Release:** promotion creates or updates the `product_release` (version,
  support period). It freezes a technical-file snapshot: SBOM, VEX,
  scans, signatures and every promotion VSA.
- **OTA channels:** `beta`, then `stable`. They feed the existing OTA
  rollout (rollout percentage, pause, roll back). The rollout status comes
  back into the build's history.

No other artifact manager follows the same digest from a nightly build to a
CRA declaration and to devices in the field. It fits firmware and embedded
products in particular.

### 5. CI status is signed evidence, from trusted publishing

CI systems send their run status with their own **OIDC identity token**
(GitHub Actions, GitLab CI, Azure Pipelines, Jenkins with an OIDC plugin).
There is no long-lived API key, the model PyPI calls trusted publishing.

A trust policy per tenant maps an issuer and its claims (repository,
branch, workflow) to what the token may do. For example, "only `main` of
`epos/firmware` may create builds for lifecycle `firmware`".

Because the identity is verified, the status is evidence rather than a
claim. The verified identity is also checked against the builder in the
SLSA provenance. A build whose provenance came from another workflow is
flagged.

## Is a CI pipeline status worth having?

**Yes, within a narrow scope.**

Reasons to have it:

- **Promote only what passed.** A nightly whose tests failed must not reach
  QA. Today SecureStor sees the artifact but not whether its pipeline
  succeeded.
- **Traceability for CRA, IEC 62443-4-1 and SLSA.** Each released digest
  traces back to its commit, pipeline run, test result and builder.
  Auditors ask for exactly this.
- **Triage.** On the build page, "Nightly 2026-12-19: pipeline failed in
  `integration-tests`, 3 artifacts quarantined" saves a trip to the CI tool.
- **Feedback to developers.** The promotion decision appears on the commit
  or pull request as a GitHub check or GitLab commit status, where people
  look.

What to leave out:

- Logs, test-by-test browsing and re-running jobs. Link to the CI run
  instead.
- Status that is not signed. Without OIDC, anyone with an upload key could
  mark a build as passed. Such a status is stored, but shown as
  "unverified" and never satisfies a gate.
- Polling CI systems. CI sends events, and SecureStor sends events back.

Test results that matter to a gate, such as coverage or a hardware-in-the-loop
pass, are uploaded as in-toto `test-result` attestations. The gate can then
require them like any other evidence.

## Architecture

```mermaid
flowchart LR
  subgraph CI["CI (GitHub, GitLab, Jenkins)"]
    B[Nightly pipeline] -->|OIDC token| S1[builds: start]
    B -->|push artifacts and provenance| R[(Repositories)]
    B -->|OIDC token| S2[builds: finish with status]
  end
  S1 & S2 --> BS[Build service]
  R --> SC[Scans, SBOM, signatures]
  BS --> PE[Promotion engine]
  SC --> PE
  PE -->|gates: pipelinegate, workflow gate, soak time, approvals| PE
  PE --> PR[(promotions, append-only)]
  PE --> VSA[Signed VSA attestation]
  PE --> SV[Stage views: virtual repositories]
  PE --> OB[Event outbox]
  OB --> W1[Webhooks to Argo CD, Kargo, Flux]
  OB --> W2[GitHub check, GitLab commit status]
  OB --> W3[Notifications]
  PE -->|release stage| CRA[Product release and technical file]
  PE -->|channel stages| OTA[OTA rollout]
  KEV[New KEV or CVE] -->|re-check current stage| PE
  SV --> D[Deployments and devices: verify VSA]
```

### Example lifecycle for firmware

```mermaid
flowchart LR
  N[nightly] -->|auto: pipeline passed, scans done, no critical CVEs| D[dev]
  D -->|auto: 24 h soak, smoke tests attested| Q[qa]
  Q -->|1 approver from QA group, HIL test attested| RC[rc]
  RC -->|2 approvers, not the uploader, signature and SBOM required| REL[release]
  REL --> BETA[ota-beta]
  BETA -->|7 days, rollout health| STABLE[ota-stable]
```

Stages form a graph, as in Kargo. One stage can need several upstream
stages (`all` or `any`), for example `rc` after both `qa-eu` and `qa-us`.
Skipping a stage needs an explicit **override**. That takes a permission of
its own and a justification, and is marked in the VSA and the audit trail.

### Data model (new tables, all with row-level security by tenant)

| Table | Key columns |
|---|---|
| `lifecycles` | id, name, product_id (optional), version |
| `lifecycle_stages` | lifecycle_id, name, position, upstream stages (array) with `all`/`any`, gate JSON (pipelinegate requirements, scan workflow, minimum soak time, approvals needed, approver group, separation of duties, auto-promote), retention of builds that stop here, `blocks_downloads_when_at_risk` |
| `ci_trust_policies` | issuer, audience, claim rules (repository, ref, workflow), lifecycles allowed |
| `builds` | id, lifecycle_id, name, number, version, commit, branch, CI run URL, CI identity (issuer, subject), `ci_status` (running, passed, failed, cancelled), `ci_verified`, started_at, finished_at, current stage, `at_risk` |
| `build_artifacts` | build_id, artifact_id, role (primary, debug symbols, SBOM) |
| `promotions` | id, build_id, from stage, to stage, `decision` (promoted, pending_approval, rejected, overridden, rolled_back), checks JSON, policy version, actor, reason, vsa_attestation_id, prev_hash, hash, created_at. **Append-only**: no update or delete grants |
| `promotion_approvals` | promotion_id, approver, decision, comment, at; unique per approver |
| `virtual_repository_members` (extended) | plus `lifecycle_id`, `min_stage` for stage views |

### API (all under `/api/v1`, all audited)

| Call | Purpose |
|---|---|
| `POST /builds` | CI starts a build (OIDC or API key). Idempotent on (lifecycle, name, number) |
| `PATCH /builds/{id}` | CI finishes it: status, URL, test summary |
| `POST /builds/{id}/artifacts` | Link uploaded artifacts. Also automatic when an upload carries `build=` |
| `GET /builds/{id}/promotion-check?to=qa` | Dry run: the decision and every check, as the policy check does today |
| `POST /builds/{id}/promote` `{to, reason, override?}` | 200 promoted, 202 waiting for approvals or scans, 409 a gate failed (with checks) |
| `POST /promotions/{id}/approvals` | Approve or reject |
| `POST /builds/{id}/rollback` `{stage}` | Promote the previous build in that stage again |
| `GET /lifecycles/{id}/board` | Columns per stage, current build, history (UI) |
| `GET /builds/{id}/evidence` | The build, its promotions, every attestation and VSA, as a ZIP |
| `GET /promotions/{id}/proof`, `GET /promotions/keys` | One VSA, and the keys that verify it |

The CLI gets `securestor build start|finish|promote|wait`, so a pipeline
step is one line.

### Behaviour that matters

- **Waiting, not failing.** If a scan is still running, the promotion is
  stored as `pending` and the engine finishes it when the scan completes. CI
  can `wait` with a timeout, as the policy check already allows.
- **Concurrency.** A promotion is one database transaction, locked per
  (build, lifecycle). Two promotions of different builds to the same stage
  are ordered; the latest becomes current. Repeating a request with the
  same idempotency key returns the first result.
- **Scale.** A promotion writes a few rows and signs one small document, so
  its cost does not grow with artifact size. Webhooks and checks go through
  an outbox, so a slow GitHub never slows a promotion. Re-checks after a new
  CVE run as queued jobs per affected build, using the existing scan job
  queue.
- **Nightly volume.** Retention per stage keeps, for example, the last 14
  nightlies that never left `nightly`. A promoted build is kept for as long
  as its furthest stage says. A build under a legal hold, or in a product
  release still within its support period, is never deleted.
- **Separation of duties.** An approver cannot be the build's uploader or
  its CI identity's owner. `release` needs two distinct approvers from the
  stage's group. Groups come from SCIM or SSO, as built this month.
- **Permissions.** Promotion rights are given per stage, to users or groups,
  capped by role, the same way repository grants work. Developers can
  promote to `dev`; only the release group to `release`.

### One trade-off to decide

Some formats put the version inside the package: npm, Maven, PyPI, Debian.
A package built as `1.4.0-nightly.20261219` cannot become `1.4.0` without a
rebuild. There are two honest options:

1. **Build every candidate with its release version** (`1.4.0+build.512`,
   or `1.4.0` from a release branch) and let the stage, not the version
   string, say whether it is nightly. This is recommended: it is the
   build-once model.
2. **Rebuild for release and prove it is the same.** A reproducible build is
   accepted only if its contents digest equals the tested build's. The VSA
   records both digests.

Firmware images, OCI images and generic files have no such problem: an
image can carry a stage tag in the stage view.

## Plan

| Phase | Scope | Value on its own |
|---|---|---|
| 1 (built) | Builds, CI status, OIDC trusted publishing for GitHub, GitLab, Bitbucket, Azure DevOps, Jenkins, CircleCI and Buildkite, build page. Status back to GitHub/GitLab not yet | Traceability; no more long-lived CI keys |
| 2 (built) | Lifecycles, promotion with the existing gates, approvals, stage views, rollback, board UI | Real promotion |
| 3 (partly built) | VSA per promotion, evidence download and continued checking (at risk), release and OTA stages: built. A frozen technical file, CRA draft, blocking new pulls of a build at risk: not yet | The differentiators |
| 4 | Webhooks for Argo CD, Kargo and Flux; admission-controller examples; Terraform provider | Fits existing CD |

Phase 1 is useful even if the rest waits. Phases 2 and 3 should ship
together for customers who want the evidence for their CRA technical file. (The
CRA itself does not ask for promotion records.)

## Sources

- JFrog: [Build promotion API](https://docs.jfrog.com/artifactory/reference/promotebuild), [Build-info integration](https://docs.jfrog.com/artifactory/docs/build-integration), [Release Bundle v2 promotion](https://docs.jfrog.com/governance/docs/promote-a-release-bundle-v2-version), [RLM deprecation and end of life](https://docs.jfrog.com/releases/docs/release-lifecycle-management-deprecation-end-of-life)
- Sonatype: [Nexus staging](https://help.sonatype.com/repomanager3/nexus-repository-administration/staging), [Staging concepts](https://help.sonatype.com/repomanager3/planning-your-implementation/staging-concepts)
- Cloudsmith: [Package promotion workflows](https://cloudsmith.com/blog/how-to-manage-your-package-promotion-workflows-with-cloudsmith)
- Harbor: [Tag immutability](https://goharbor.io/docs/working-with-projects/working-with-images/create-tag-immutability-rules/), [Replication rules](https://goharbor.io/docs/edge/administration/configuring-replication/create-replication-rules/)
- GitLab: [Artifact Central: promote artifacts between stages](https://docs.gitlab.com/artifact-central/workflows/promote_artifacts/)
- GitHub: [Artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations), [gh attestation verify](https://cli.github.com/manual/gh_attestation_verify)
- Kargo: [Continuous promotion with Kargo](https://akuity.io/guides/continuous-promotion-with-kargo), [Kargo on EKS](https://builder.aws.com/content/3DEuaC0VOnDij2o7iiguh5WgG2o/kargo-on-eks-a-deep-dive-into-gitops-continuous-promotion)
- SLSA: [Verification summary attestation](https://slsa.dev/spec/v1.1/verification_summary)
