# CI/CD integration: the security gate

SecureStor can sit in a build pipeline as a release gate. The pipeline uploads the artifact together with its SBOM, build provenance and signature. It then asks SecureStor whether the artifact meets the security policy, and stops the release if it does not. This is the "security by design" and "supply chain transparency" part of the EU Cyber Resilience Act: every released version has a scan, an SBOM and a record of how it was built.

## The policy check API

```
GET /api/v1/policy/check?artifact_id=<id>[&require=signature,sbom,provenance,ci]
GET /api/v1/policy/check?repository=<name>&name=<name>&version=<version>[&require=…]
```

The answer:

```json
{
  "decision": "fail",
  "allowed": false,
  "checks": [
    {"name": "scan",            "status": "pass",  "detail": "Scan completed"},
    {"name": "vulnerabilities", "status": "fail",  "detail": "2 critical findings exceed the policy (max 0)"},
    {"name": "signature",       "status": "pass",  "detail": "Signature verified"},
    {"name": "sbom",            "status": "pass",  "detail": "SBOM attached"},
    {"name": "provenance",      "status": "skip",  "detail": "Not required"}
  ],
  "artifact": {"id": "…", "name": "app", "version": "1.4.0", "type": "generic", "checksum": "sha256:…"},
  "counts":   {"critical": 2, "high": 1, "medium": 0, "low": 4},
  "waived":   {"critical": 0, "high": 1, "medium": 0, "low": 0},
  "trust":    {"require_signature": true, "signature_status": "verified", "require_sbom": false, "has_sbom": true}
}
```

| decision | Meaning | CLI exit code |
|---|---|---|
| `pass` | Every check passes | 0 |
| `warn` | Allowed, with something to look at (for example the scan failed and the policy does not block failed scans) | 0 |
| `pending` | The scan is still running or has not started | 2 |
| `fail` | A check fails: findings over the policy, a missing or invalid required signature, a missing SBOM or provenance | 1 |

The checks:

- **scan** and **vulnerabilities**: the same rules as the download gate (`SCAN_GATE_*` settings). Waived findings do not count.
- **signature**: the repository's trust policy (`require_signature`), or `require=signature` in the request. Container images are signed in the registry, not as files, so for them this check is `skip`. If the pipeline asks for a signature it is `warn`: verify image signatures with `cosign verify` in the pipeline instead.
- **sbom**: the repository's trust policy (`require_sbom`, which needs an uploaded or extracted SBOM) or `require=sbom` (where an SBOM that SecureStor generated also counts).
- **provenance**: `require=provenance` needs at least one in-toto attestation whose subject digest matches the artifact. When the repository's trust policy names a provenance signer, only attestations whose signature verified count; otherwise attestations count but the check is `warn`, because nobody checked who signed them (see below).

- **ci**: `require=ci` (alias `build`) needs a CI-verified build that produced the artifact and passed (see [Builds and CI sign-in](#builds-and-ci-sign-in)). A build that is still running is `pending`; a failed, cancelled or unverified build fails the check.

The `require` parameter only adds requirements. It cannot relax the repository's policy.

## Trust policy for every format

The repository trust policy (`PUT /api/v1/embedded/repositories/:id/policy`) now applies to all repository types, not only embedded repositories:

- `require_sbom` works for every type. A download is refused until an SBOM is uploaded (`PUT /api/v1/embedded/artifacts/:id/sbom`) or extracted from the artifact.
- `require_signature` works for every type that is signed as a file: generic, Maven, npm, PyPI, Helm and the embedded types. Upload a cosign bundle with `PUT /api/v1/embedded/artifacts/:id/signature`. Docker repositories reject `require_signature`: sign images in the registry and verify them with cosign.

The same policy is enforced on REST downloads and on the native registry endpoints (Docker, npm, PyPI, NuGet, Go, Cargo, APT, RPM, Conan, Hugging Face, Terraform and Helm).

## Provenance attestations

```
POST /api/v1/artifacts/:id/attestations      raw JSON body, up to 1 MB
GET  /api/v1/artifacts/:id/attestations      list (?document=true includes the documents)
GET  /api/v1/attestations/:id                one attestation with its document
POST /api/v1/attestations/:id/verify         check the signature again against the current trust policy
```

The body is one of:

- a **Sigstore bundle** with a DSSE envelope (`cosign attest-blob --bundle`, GitHub's `actions/attest-build-provenance`),
- a **DSSE envelope** (`payloadType: application/vnd.in-toto+json`), for example a line of the SLSA GitHub generator's `.intoto.jsonl`,
- a bare **in-toto Statement** (unsigned).

One of its subjects must have a `sha256` digest equal to the artifact's checksum; otherwise the upload is refused. SecureStor reads the builder, source and build type from SLSA provenance v0.2 and v1. Uploading the same document twice records it once.

### Signature verification

Say in the repository's trust policy who may sign its provenance. Security administrators can do this on the repository page under **Trust policy**, or through the API with a public key or with a keyless signer identity and OIDC issuer:

```bash
curl -X PUT -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  "$SECURESTOR_URL/api/v1/embedded/repositories/$REPO_ID/policy" -d '{
    "provenance_identity": "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main",
    "provenance_oidc_issuer": "https://token.actions.githubusercontent.com"
  }'
```

(or `"provenance_public_key": "-----BEGIN PUBLIC KEY-----…"`). The PUT replaces the whole policy, so send the other fields you have set too. `ignore_tlog` also applies to provenance: set it only on air-gapped sites that cannot reach the Rekor transparency log.

SecureStor verifies with `cosign verify-blob-attestation --bundle` against the artifact's digest. It checks the signature, the signer, the predicate type and that a subject has the digest. Each attestation gets a `verification_status`:

| Status | Meaning | Counts for `require=provenance` |
|---|---|---|
| `verified` | Signed by the signer the trust policy names (and, with a post-quantum key, co-signed by it too) | yes |
| `failed` | Signed, but by someone else, tampered, for another digest, or missing a required ML-DSA-65 co-signature. An upload that fails is refused with **422** and not stored; a stored one can become `failed` when the policy changes. | no |
| `unverified` | Signed, but the trust policy names no provenance signer | only without a trust policy, as `warn` |
| `unsigned` | A bare statement | only without a trust policy, as `warn` |
| `error` | Verification could not run (cosign missing or too old, timeout) | no |

When the trust policy changes, SecureStor verifies the repository's stored attestations again in the background; `POST /attestations/:id/verify` does it for one.

#### What to upload

| Signed with | Upload | Notes |
|---|---|---|
| a key (`cosign attest-blob --key`) | the bundle, or the bare DSSE envelope | SecureStor wraps a bare envelope in a Sigstore bundle, because cosign v3 reads only bundles. A bare envelope has no transparency-log proof, so it verifies only with `ignore_tlog`. |
| keyless, GitHub `actions/attest-build-provenance` | `gh attestation download <file> --repo <org/repo>` output (JSON Lines of bundles) | the CLI uploads each line |
| keyless, `cosign attest-blob --bundle` | the `.sigstore.json` bundle | |
| keyless, slsa-github-generator `.intoto.jsonl` | not verifiable | The envelope holds the short-lived certificate but no transparency-log proof, and the certificate has expired by the time it is checked. It is refused with a message saying so; produce a bundle instead. |

An envelope may carry several signatures: SecureStor accepts it when any classical one verifies.

#### Server requirements

The server needs **cosign v3.0.4 or later**: v3 reads Sigstore bundles by default and deprecates the bare-envelope flags (`--signature`, `--certificate`) for removal in v4, and 3.0.4 fixes CVE-2026-22703 in bundle verification. The container image ships v3.1.6. The server logs the cosign version at startup, and `GET /api/v1/attestation-verifier` reports it:

```json
{"available": true, "version": "v3.1.6", "min_version": "3.0.4", "supported": true, "post_quantum": "ML-DSA-65"}
```

The Trust policy screen shows a warning when cosign is missing or too old.

### Post-quantum co-signatures (ML-DSA-65)

Provenance signatures from Sigstore are ECDSA P-256 today, which a large quantum computer could forge. Sigstore's ML-DSA support is still experimental: Fulcio, Rekor and cosign cannot yet issue or verify ML-DSA signatures in a stable release. Until they can, a repository can require a **hybrid** signature: the usual classical signature, checked by cosign, plus an ML-DSA-65 (FIPS 204) co-signature, checked by SecureStor. Provenance counts as verified only when both verify, so stripping either one cannot downgrade the result, and a flaw in either scheme alone does not let a forgery through.

1. Make a key pair, and keep the private key in your CI secrets:

   ```bash
   securestor-cli pq-keygen --output-prefix ci-provenance   # writes ci-provenance.key (0600) and ci-provenance.pub
   ```

2. Put `ci-provenance.pub` in the trust policy as the post-quantum co-signature key (`provenance_pq_public_key`), next to the classical signer. A post-quantum key on its own is refused.

3. Co-sign when uploading:

   ```bash
   securestor-cli attest --artifact-id "$ID" --pq-key ci-provenance.key provenance.sigstore.json
   ```

The co-signature is an extra entry in the DSSE envelope's `signatures`, with `keyid` `mldsa65:<SHA-256 of the public key>`, over the same pre-authentication encoding (PAE) as the classical signature, with an empty ML-DSA context. The CLI adds it to the document it uploads and leaves your file unchanged. Keep the original bundle for other tools, because a Sigstore bundle holds exactly one signature. SecureStor passes cosign only the classical signature.

The public key may be the PEM that `pq-keygen` writes (`ML-DSA-65 PUBLIC KEY`, raw key bytes), a PKIX `PUBLIC KEY` with the ML-DSA-65 OID (RFC 9881), or base64 of the raw key. The technical file records for each attestation whether it was co-signed (`provenance-verification.json`).

Uploading an attestation needs the contribute permission on the repository.

## The CLI

Download it, or build it from this repository: see [Command line tools](TOOLS.md).

Configure it with environment variables:

| Variable | Meaning |
|---|---|
| `SECURESTOR_URL` | Server URL, e.g. `https://securestor.example.com` |
| `SECURESTOR_API_KEY` | An API key (sent as `Authorization: Bearer …`). Leave it unset to sign in with the CI job's identity token |
| `SECURESTOR_TENANT` | Tenant slug or ID. Required for CI sign-in |
| `SECURESTOR_ID_TOKEN` | The CI job's OIDC identity token, on CI systems other than GitHub Actions |
| `SECURESTOR_AUDIENCE` | Audience to request on GitHub Actions (default `securestor`) |
| `SECURESTOR_ARTIFACT_ID` | Default for `--artifact-id` |

Commands:

```bash
# Upload; prints the artifact ID
ID=$(securestor-cli upload dist/app.tar.gz --repository releases --name app --version 1.4.0)

# Attach evidence
securestor-cli sbom   --artifact-id "$ID" sbom.cdx.json
securestor-cli attest --artifact-id "$ID" app.intoto.jsonl
securestor-cli sign   --artifact-id "$ID" --bundle app.tar.gz.bundle

# Gate the release: wait up to 15 minutes for the scan
securestor-cli check --artifact-id "$ID" --require sbom,provenance --wait 15m
```

`sign` stores the signature and starts a verification scan, because the upload's scan may already have run (`--no-verify` skips it). `check --json` prints the full API answer.

## GitHub Actions

```yaml
jobs:
  release:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - run: make dist                     # builds dist/app.tar.gz
      - run: syft dist/app.tar.gz -o cyclonedx-json=sbom.cdx.json
      - uses: securestor/securestor/.github/actions/securestor-gate@main
        id: gate
        with:
          server-url: ${{ vars.SECURESTOR_URL }}
          api-key: ${{ secrets.SECURESTOR_API_KEY }}
          file: dist/app.tar.gz
          repository: releases
          name: app
          version: ${{ github.ref_name }}
          sbom: sbom.cdx.json
          require: sbom
          wait: 15m
      - run: echo "Stored as ${{ steps.gate.outputs.artifact-id }} (${{ steps.gate.outputs.decision }})"
```

The action writes the checks to the job summary. Inputs `artifact-id`, `provenance`, `signature-bundle`, `type`, `fail-on-pending` and `cli-version` are also available; see `.github/actions/securestor-gate/action.yml`.

## GitLab CI

```yaml
include:
  - remote: https://raw.githubusercontent.com/securestor/securestor/main/ci/gitlab/securestor.gitlab-ci.yml

securestor:gate:
  extends: .securestor-gate
  needs: [build]
  variables:
    SECURESTOR_FILE: dist/app.tar.gz
    SECURESTOR_REPOSITORY: releases
    SECURESTOR_NAME: app
    SECURESTOR_VERSION: $CI_COMMIT_TAG
    SECURESTOR_SBOM: sbom.cdx.json
    SECURESTOR_REQUIRE: sbom
```

Set `SECURESTOR_URL` and `SECURESTOR_API_KEY` (masked) as CI/CD variables. The job keeps `securestor-check.json` as a job artifact and exports `SECURESTOR_ARTIFACT_ID` to later jobs.

## Builds and CI sign-in

A **build** records one CI run: its name and number, commit and branch, a link to the run, the artifacts it uploaded, its test counts, and whether it passed. **Artifacts > Builds** lists them, the **Build** tab of an artifact shows the run that produced it, and `require=ci` on the policy check accepts only artifacts from a passed build.

What makes a build worth trusting is who reported it. Anyone with an API key can claim a commit and a green status. So builds are either:

- **CI verified**: reported by a pipeline that signed in with the identity token its CI system issues to each job (OpenID Connect, as PyPI and npm "trusted publishing" do). The commit, branch and run link come from that signed token, not from the request. Only the same CI trust policy can link artifacts to the build or finish it, and only artifacts its own account uploaded can be linked.
- **Unverified**: reported with a user session or an API key. Shown, but `require=ci` does not accept them.

### Set up CI sign-in

A tenant admin opens **Access → CI Sign-in** and adds a CI trust policy:

| Field | Meaning |
|---|---|
| CI system | GitHub Actions, GitLab CI, Bitbucket Pipelines, Azure DevOps, Jenkins, CircleCI, Buildkite, or another OIDC issuer (see the table below) |
| Audience | The `aud` the job's token must carry (default `securestor`) |
| Claim rules | Claims the token must carry, e.g. `repository = acme/firmware` and `ref = refs/heads/main`. `*` matches any run of characters. The repository or project must be pinned to an exact name |
| Role | The role of the policy's service account `ci-<name>` (default Developer). Service accounts have no password and are not counted as user seats |
| Token lifetime | 1 to 60 minutes (default 15) |

Each identity token is accepted once. Disabling a policy, changing its role or deleting it revokes the tokens it issued. Under the hood the CLI calls `POST /api/v1/ci/token` with `{"tenant": "<slug>", "token": "<CI identity token>"}` and uses the short-lived token it gets back; any refusal answers the same 401, so a caller cannot probe which check failed.

### GitHub Actions

```yaml
jobs:
  firmware:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write          # lets the job request its identity token
    env:
      SECURESTOR_URL: ${{ vars.SECURESTOR_URL }}
      SECURESTOR_TENANT: acme
    steps:
      - uses: actions/checkout@v4
      - run: securestor-cli build start firmware-nightly --version "1.4.0-$GITHUB_RUN_NUMBER"
      - run: make dist
      - run: securestor-cli upload dist/fw.bin --repository firmware --name fw --version "1.4.0-$GITHUB_RUN_NUMBER" --build current
      - run: securestor-cli build finish passed
      - if: failure()
        run: securestor-cli build finish failed
```

No API key is stored: the CLI requests the job's token (audience `securestor`, or `SECURESTOR_AUDIENCE`), exchanges it once and reuses the SecureStor token for the rest of the job. `build start` remembers the build, so `upload --build current`, `build link` and `build finish` need no ID.

### GitLab CI

```yaml
firmware:
  id_tokens:
    SECURESTOR_ID_TOKEN:
      aud: securestor
  variables:
    SECURESTOR_TENANT: acme
  script:
    - securestor-cli build start firmware-nightly
    - make dist
    - securestor-cli upload dist/fw.bin --repository firmware --name fw --version "1.4.0-$CI_PIPELINE_IID" --build current
    - securestor-cli build finish passed
```

### Other CI systems with identity tokens

Every CI system below issues a signed OpenID Connect token per job. The policy must pin the claim that names your repository or project to an exact value (the screen pre-fills it), so a policy can never accept every customer of a shared CI service. The CLI finds the token by itself; the **Setup** button of each policy shows the pipeline snippet.

| CI system | Issuer | Claim to pin | How the job gets its token | From the token |
|---|---|---|---|---|
| Bitbucket Pipelines | `https://api.bitbucket.org/2.0/workspaces/<workspace>/pipelines-config/identity/oidc` (repository settings → OpenID Connect) | `repositoryUuid` (or `sub`); `branchName` for branches | `oidc: true` on the step (`BITBUCKET_STEP_OIDC_TOKEN`). The default audience is your workspace's: set the policy audience to it, or add `oidc: audiences: [securestor]` | branch |
| Azure DevOps | `https://vstoken.dev.azure.com/<organization ID>` or `https://login.microsoftonline.com/<Entra tenant>/v2.0` | `sub` = `sc://<org>/<project>/<service connection>` | A workload identity federation service connection; set `SECURESTOR_SERVICE_CONNECTION_ID` and map `SYSTEM_ACCESSTOKEN: $(System.AccessToken)`. The CLI calls `SYSTEM_OIDCREQUESTURI` | none: the token names the service connection, so commit and branch are as the pipeline reports them (shown as *reported* on the build) |
| Jenkins | Your controller's, from the OpenID Connect Provider plugin (e.g. `https://jenkins.example.com/oidc`) | `sub` (the job URL by default) | `withCredentials([string(credentialsId: 'securestor-id-token', variable: 'SECURESTOR_ID_TOKEN')])` with an "OpenID Connect id token" credential whose audience is `securestor`. Use plugin 111.v29fd614b_3617 or later (SECURITY-3574) | commit, branch and build URL, if you add `commit`/`git_commit`, `branch`/`git_branch` and `build_url` claim templates |
| CircleCI | `https://oidc.circleci.com/org/<organization ID>` | `oidc.circleci.com/project-id` (or `vcs-origin`) | Jobs with a context get `CIRCLE_OIDC_TOKEN_V2`; the CLI asks `circleci run oidc get` for audience `securestor` and otherwise uses that token (audience = organization ID) | branch (`vcs-ref`) |
| Buildkite | `https://agent.buildkite.com` (shared by all organizations) | `organization_slug` **and** `pipeline_slug` | The CLI runs `buildkite-agent oidc request-token --audience securestor` | commit, branch or tag, build URL |

Bitbucket:

```yaml
pipelines:
  branches:
    main:
      - step:
          oidc: true
          script:
            - export SECURESTOR_URL=https://securestor.example.com SECURESTOR_TENANT=acme
            - securestor-cli build start firmware --lifecycle firmware
            - make dist && securestor-cli upload dist/fw.bin --repository firmware --name fw --version "1.4.0+$BITBUCKET_BUILD_NUMBER" --build current
            - securestor-cli build finish passed
```

Azure DevOps:

```yaml
steps:
  - script: |
      securestor-cli build start firmware --lifecycle firmware
      make dist
      securestor-cli upload dist/fw.bin --repository firmware --name fw --version "1.4.0+$(Build.BuildId)" --build current
      securestor-cli build finish passed
    env:
      SYSTEM_ACCESSTOKEN: $(System.AccessToken)
      SECURESTOR_SERVICE_CONNECTION_ID: <service connection ID>
      SECURESTOR_URL: https://securestor.example.com
      SECURESTOR_TENANT: acme
```

Jenkins:

```groovy
withCredentials([string(credentialsId: 'securestor-id-token', variable: 'SECURESTOR_ID_TOKEN')]) {
  withEnv(['SECURESTOR_URL=https://securestor.example.com', 'SECURESTOR_TENANT=acme']) {
    sh 'securestor-cli build start firmware --lifecycle firmware'
    sh 'make dist && securestor-cli upload dist/fw.bin --repository firmware --name fw --version "1.4.0+$BUILD_NUMBER" --build current'
    sh 'securestor-cli build finish passed'
  }
}
```

Without the trust of an identity token a field is still stored, but the build marks it as *reported* rather than *from token* (`ci_attested` in the API lists the fields that came from the token).

### Gate on the build

```bash
securestor-cli check --artifact-id "$ID" --require ci,sbom --wait 15m
```

### Without the CLI

```
POST  /api/v1/builds                       {"name", "number", "version"?, "commit"?, "ref"?, "run_url"?}
POST  /api/v1/builds/{id}/artifacts        {"artifact_ids": [...]}
PATCH /api/v1/builds/{id}                  {"status": "passed"|"failed"|"cancelled", "tests"?: {"passed", "failed", "skipped"}}
GET   /api/v1/builds, /api/v1/builds/{id}, /api/v1/artifacts/{id}/builds
```

Starting the same name and number again as the same reporter returns the existing build, so retried steps are safe. A finished build never changes status again.

Not yet: posting the build or gate status back to the pull request or merge request (needs per-tenant GitHub/GitLab credentials).

## Lifecycles and promotion

A **lifecycle** is the path builds take, such as `nightly → qa → release`. Each stage has a gate; a build enters the stage when the gate passes. Artifact admins define lifecycles on the **Lifecycles** screen (or `POST /api/v1/lifecycles`):

| Stage setting | Meaning |
|---|---|
| After | Stages the build must be in first (all of them, or any) |
| Requirements | `signature`, `sbom`, `provenance`, `ci`: added to the policy check that runs for **every artifact** of the build. The policy check also applies the repository and tenant policies (vulnerabilities, licences, malware, Rego) |
| Soak time | How long the build must have been in the stages before it |
| Approvals | 0 to 5, from the approver group (administrators when none is set). With separation of duties (default), whoever asked, whoever reported the build and whoever uploaded its artifacts cannot approve. One rejection rejects |
| Who may promote | A group; by default anyone who may upload |
| Automatic | The newest passed build whose gate passes enters the stage by itself, e.g. `nightly`. If a build is refused, the next newest is tried. After a rollback only newer builds enter |

**Projects can share a lifecycle.** The build name is the project. Define `standard` once and let `payments`, `portal` and every other service follow it (`build start payments --lifecycle standard`). Each project has its own current build in each stage, its own rollback and its own automatic promotions. So keep a project's build name the same from build to build, and put what changes in the number and version. The **Lifecycles** screen opens on all projects: one row each, with the current build in every stage. Search by name, or show only projects with a waiting promotion or with a newer build that is not released yet. Choose a project or one of its stages to open it; the address in the browser can be shared. `GET /api/v1/projects?q=&lifecycle=&status=waiting|unreleased` returns the same list.

**Teams own projects.** When teams share a lifecycle, create a team for each under **Lifecycles → Teams** (or `POST /api/v1/teams`): its members, who promote and roll back, its approvers (the members when none are set) and its projects. A project is in one team at most. Then choose per stage, in the lifecycle's editor:

| Stage setting | With a team | Without a team |
|---|---|---|
| The project's team approves | The team's approvers | The stage's approver group, or administrators |
| Only the project's team promotes | The team's members | The stage's promoter group, or only administrators |

So teams can approve their own `qa` while one release group approves every `release`. Separation of duties still applies: nobody approves a build they asked for, reported or uploaded. A pipeline that promotes needs its service account in the members' group. Artifact admins manage teams.

Report builds with the lifecycle, then promote them:

```bash
securestor-cli build start firmware --lifecycle firmware
...
securestor-cli build check qa                 # dry run: what the gate says now
securestor-cli build promote qa --wait 2h     # exits 0 only if the build entered qa
securestor-cli build promote release --override --reason "CVE-2026-1234 is not reachable, see VEX"   # administrators; an API key needs the admin scope
```

A promotion is **promoted**, **pending** (waiting for approvals, soak time or checks still running, finished by the server in the background, and expired 14 days after the soak time) or **failed** with the checks that failed. Approvers are notified (category *Promotions to approve*) and find the request under **Lifecycles → Approvals**, where several can be decided at once. An override still needs the stage's approvals and is recorded with its reason.

**Rollback** makes an earlier build current again at once, without gates (it passed them before): `POST /api/v1/lifecycles/{lifecycle}/stages/{stage}/rollback {"build", "reason"}`, or open the stage on the board and choose **Roll back** next to the project, for artifact admins and the stage's promoter group. The build that was current leaves the stage and every stage after it, so it cannot be released without passing the gates again. `build` is the project; without it, the request is refused (`HTTP 400`) when several projects have a build in the stage.

**The content cannot change after promotion.** A build records the checksum of each artifact when it is linked. While the build is in a stage, uploading other content under the same name and version is refused: `HTTP 409` with code `promoted_build`, or `DENIED` for a container tag. Uploading the same content again still works. If the content was replaced before the promotion, the gate fails with a `content` check that even an override does not pass. So give every build its own version or tag, and do not link moving tags such as `latest`.

**An organization's own policies** (paid plans, **Compliance → Policy Editor**) are checks of the stages they apply to: `organization policy: <name>`. A policy blocks, warns, or only records what it found (`recorded`), which stops nothing. An administrator can override one that blocks.

Promotions, overrides and rollbacks are append-only: the database refuses to change a decided promotion or delete one.

### Released builds are checked again

A build that passed its gate can meet a new vulnerability later. The policy check of every stage's current build runs again as soon as one of its artifacts was scanned, and at least every hour, because the list of exploited vulnerabilities, waivers and policies change too. A build that no longer passes is **at risk**, usually within a minute after the scan has finished: it is marked on **Lifecycles** (filter *At risk*, or `GET /api/v1/projects?status=at_risk`), and the project's team is notified, or else the stage's approvers, or else the administrators (category *Releases at risk*).

The build stays in its stage, and downloads go on unless your download policy refuses them: taking it out would break what runs on it. Release a fixed build, or roll back. Problems that an administrator overrode when the build entered the stage do not count until the finding changes.

### Signed proof of a promotion

Every build that enters a stage gets a **signed proof**: "these exact files entered `release`". Someone without access to SecureStor can check it, for example a deployment script, an update server or a customer. It is a [SLSA verification summary](https://slsa.dev/spec/v1.2/verification_summary) in a DSSE envelope, signed with the installation's Ed25519 key.

```bash
securestor-cli build proof release -o proof.json        # the build this job started, or --build ID
securestor-cli promotion-keys -o securestor-keys.pem    # once; keep it where the check runs

# offline, without an API key; exits 0 only when everything matches
securestor-cli verify-promotion fw.bin --proof proof.json --key securestor-keys.pem --stage release --project firmware
securestor-cli verify-promotion sha256:4bf1... --proof proof.json --key securestor-keys.pem --stage release   # an image digest
```

What to know before you rely on it:

- **Always name the stage**, and the project if several share the key file. A valid signature alone only says that SecureStor made the proof. cosign (`verify-blob-attestation --type https://slsa.dev/verification_summary/v1`) checks the signature and the file, but not the stage or the tenant.
- **A proof cannot be taken back.** It says what happened at its time, so the proof of a build that was rolled back or became at risk later is still valid. When that matters, ask SecureStor for the current state, or accept only recent proofs.
- An **override** is in the proof. Add `--refuse-overridden` to reject such builds. A **rollback** makes a new proof that says so.
- Proofs name no people and leave out what the checks found, so you can give them to customers. They do hold the names of the project, its files and the gate's rules.
- The key is the audit log's key; see [its rotation](AUDIT_LOG_INTEGRITY.md). Get the public key from SecureStor yourself, not from whoever hands you the proof.
- Promotions from before this release have no proof, nor do builds with an artifact that has no SHA-256 checksum.

**Download evidence** on the build's page (`GET /api/v1/builds/{build_id}/evidence`) is a ZIP for an auditor: the build, every promotion with its checks and the people who approved, all proofs, the artifacts' attestations and the public keys. Both downloads need access to every repository the build has artifacts in.

### From a stage to products and devices

A stage can hand on the builds that enter it. Set this up under *When a build has entered* in the lifecycle editor, or with the stage's fields in the API:

| Setting | A build that enters the stage |
|---|---|
| `product_release` | makes a release of its [product](CRA_PRODUCTS_AND_TECHNICAL_FILE.md), with the build's version (its number, if it has none) and files |
| `ota_channel`, `ota_start_percentage` | is offered to the [devices](EMBEDDED_REPOSITORY.md#ota-rollout-management) of that channel, starting with this share of them. With 0, an administrator starts each rollout |

A typical firmware lifecycle: `dev`, then `beta` (channel `beta`, 5%), then `release` (channel `stable`, 0%, and a product release).

**Product release.** Say which projects a product is made from under **Compliance → Products**, or with `PUT /api/v1/products/{id}/projects {"add": ["payments"]}` (security admins). A release you planned becomes released on the day the build enters. Several projects can make one release together when their builds have the same version. A second build of the same project and version is refused, so a release never changes its content. A rollback does not withdraw the release: what was on the market stays on record with its support period, so set it to *withdrawn* yourself when that is right.

**Device update.** Each firmware or OTA file of the build gets its rollout, for the hardware target in its metadata (`hw_target`). The repository's trust policy applies: signature, SBOM and no older version. In the stage's **Details**, administrators start, widen, pause and resume it, and everybody sees how many devices installed it and how many failed.

- The gate of the next stage **waits while the rollout is paused** or not started, and fails when it was rolled back. A rollout pauses by itself when too many devices fail. Add a soak time so that enough devices have reported first.
- **Rolling the stage back** stops the build's rollout within half a minute and brings back the earlier one. An earlier rollout that had not reached all devices comes back paused. Devices that already installed the build keep it, because devices are never offered an older version: release a fixed build with a higher version.
- Give files for different hardware their own `hw_target`. Two projects cannot update the same devices through one channel of one repository; the second is refused.

If something cannot be made, the promotion still counts. The stage's **Details** say why, and SecureStor tries again for three days, for example until a signature arrives (**Try again** does it at once). These settings count for builds that enter from then on. Only administrators connect a stage to a channel (an API key needs an administration scope), but then whoever passes the stage's gate reaches devices: protect such a stage with approvals or a promoter group.

### Stage views: one address per stage

Make a virtual repository a **stage view** (`PUT /api/v1/repositories/{id}/stage-view {"lifecycle": "firmware", "stage": "release"}`) and it serves only the artifacts of builds in that stage or a later one, and never its remote members. Point devices, deployment tools or a Docker pull at `release` and they only ever see released builds; a rollback takes effect for them at once. Link the image tag (index) to the build; its platform images come with it. Multi-platform images pushed before this release must be pushed again for a stage view to serve their platform images. For the newest artifact of a stage use the stable address

```
GET /api/v1/lifecycles/firmware/stages/release/artifacts/fw.bin   → 302 to the download of the current release build's fw.bin
```

When several projects in the stage have a file with that name, add `?build=payments`; without it the answer is `HTTP 409`.

To try it end to end, follow [the promotion testing guide](PROMOTION_TESTING_GUIDE.md). See [the build promotion design](design/BUILD_PROMOTION_ARCHITECTURE.md) for what follows.

## Other CI systems

Any system that can run a binary can use the CLI and its exit codes. API keys work on every `/api/v1` endpoint within their scopes: a key with only read scopes can read but not change anything, and only a key with an admin scope can use admin endpoints. Bitbucket, Azure DevOps, Jenkins, CircleCI and Buildkite sign in like GitHub and GitLab (see above); any other CI system that issues OIDC identity tokens can use a policy of type *Other OIDC issuer* with the token in `SECURESTOR_ID_TOKEN`. Without the CLI, call the API directly:

```bash
curl -fsS -H "Authorization: Bearer $SECURESTOR_API_KEY" \
  "$SECURESTOR_URL/api/v1/policy/check?artifact_id=$ID&require=sbom" | jq -e '.allowed'
```
