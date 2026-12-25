# Testing build promotion: CLI and CI systems

A step-by-step guide for testing lifecycles, promotion, approvals, rollback
and stage views. It starts on one machine with the CLI and an API key, then
moves to real CI systems that sign in with their identity tokens.

| Part | You test | You need |
|---|---|---|
| [1. Set up](#1-set-up) | A running server, the CLI, users and a group | Docker |
| [2. Promotion with the CLI](#2-promotion-with-the-cli) | Lifecycles, gates, approvals, override, rollback, the stable download address | Part 1 |
| [3. Stage views with Docker](#3-stage-views-with-docker) | A virtual repository that serves only promoted images | Part 2 |
| [4. Promotion from CI systems](#4-promotion-from-ci-systems) | CI sign-in for GitHub, GitLab, Bitbucket, Azure DevOps, Jenkins, CircleCI and Buildkite; verified builds; `ci` requirement | A server the CI system can reach |
| [5. Automated tests](#5-automated-tests) | The unit and database tests | Go, a test Postgres |

The user guide for the features is in
[CI_CD_INTEGRATION.md](CI_CD_INTEGRATION.md#lifecycles-and-promotion).

---

## 1. Set up

### 1.1 Start the server

```bash
make docker-up          # Postgres, Redis, OPA, the API on :8080, the UI on :3000
make migrate            # applies migration 0018 (lifecycles and promotions)
```

Check that the new tables exist:

```bash
docker compose exec postgres sh -c 'psql -U "$POSTGRES_USER" -d securestor -c "\\dt lifecycle*" -c "\\dt promotion*"'
```

You should see `lifecycles`, `lifecycle_stages`, `promotions` and
`promotion_approvals`. `POSTGRES_USER` comes from your `.env`.

#### Using the LOCAL.md bundle instead

The bundle from [LOCAL.md](../LOCAL.md) runs its own migrations on start.
It serves the API only over HTTPS on **port 8443**; port 8081 is plain HTTP
and redirects to port 443, which is not mapped, so requests to 8081 come back
empty. Everywhere below use

```bash
export SECURESTOR_URL=https://localhost:8443
```

and add `-k` to `curl` (the certificate comes from Caddy's own test CA). The
CLI has no `-k`: make it trust Caddy's CA instead. Go reads `SSL_CERT_FILE`,
so copy the CA certificate out of the `proxy` container:

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test &&
sudo docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt /tmp/caddy-root.crt &&
sudo chmod 644 /tmp/caddy-root.crt
```

```bash
export SSL_CERT_FILE=/tmp/caddy-root.crt
```

For `docker login` and `docker push` in part 3, put the same file in
`/etc/docker/certs.d/localhost:8443/ca.crt` and use `localhost:8443` as the
registry address. Run the `psql` check above from the bundle folder with
`sudo docker compose exec postgres …`.

### 1.2 Build the CLI

```bash
go build -o bin/securestor-cli ./cmd/securestor-cli
export PATH="$PWD/bin:$PATH"
```

### 1.3 Users, group and API keys

Sign in to the UI (http://localhost:3000) as a tenant administrator and create:

| Who | Role | Used for |
|---|---|---|
| `admin` (you) | Admin | Creating lifecycles, overrides, rollbacks |
| `dev` | Developer | Reporting builds and asking for promotions |
| `qa` | Developer or Viewer | Approving promotions to `qa`. Viewers can approve: approving needs membership of the approver group, not upload rights |

Then, under **Access → Users**, tab **Groups**, create a group **QA approvers** with `qa` as
a member, and under **Access → API Keys** create one key with read and write
scopes for each of `admin`, `dev` and `qa` (sign in as each, or create them
as admin for each user). The key of `admin` also needs the admin scope: overrides
and administrator approvals are refused without it.

Find your tenant. `SECURESTOR_TENANT` takes the tenant's ID or its slug.
The ID is the safest choice, and the API tells you which tenant an API key
belongs to:

```bash
curl -sS -H "Authorization: Bearer <admin's key>" http://localhost:8080/api/auth/me | jq -r .tenant_id
```

On the LOCAL.md bundle use `curl -sSk ... https://localhost:8443/api/auth/me`.
An empty answer means the request did not reach the API (see "Using the
LOCAL.md bundle" above); `null` means the API key was refused.

The slug is the short name in the tenant's address. The tenant created on
the first start has the slug `admin`, unless `BOOTSTRAP_TENANT_SLUG` in your
`.env` says otherwise; a platform administrator can see every tenant's slug
in tenant management. CI pipelines (part 4) can use either value.

Set up your shell. Every later command uses these variables:

```bash
export SECURESTOR_URL=http://localhost:8080
export ADMIN_KEY=<admin's key>  DEV_KEY=<dev's key>  QA_KEY=<qa's key>
export SECURESTOR_TENANT=$(curl -sSk -H "Authorization: Bearer $ADMIN_KEY" "$SECURESTOR_URL/api/auth/me" | jq -r .tenant_id)
echo "$SECURESTOR_TENANT"   # a UUID; if it says null, the key is wrong
export SECURESTOR_STATE_DIR=$(mktemp -d)   # where the CLI remembers the current build

# ss KEY METHOD PATH [JSON]: call the API, print the HTTP status and the body
ss() {
  curl -sSk -X "$2" -H "Authorization: Bearer $1" -H "X-Tenant-ID: $SECURESTOR_TENANT" \
    -H "Content-Type: application/json" ${4:+-d "$4"} \
    -w '\nHTTP %{http_code}\n' "$SECURESTOR_URL/api/v1$3"
}
```

`jq` is used below to pick IDs out of answers.

### 1.4 A repository

```bash
ss "$ADMIN_KEY" POST /repositories '{"name":"firmware","type":"generic","repository_type":"local"}'
echo 'firmware 1' > fw-1.bin
```

---

## 2. Promotion with the CLI

These builds are reported with an API key, so they are **not** CI verified.
That is enough to test every gate except the `ci` requirement (see part 4).

### 2.1 Create a lifecycle

Three stages: `nightly` takes every passed build automatically, `qa` needs one
approval from **QA approvers**, `release` comes after `qa` and requires an
SBOM.

```bash
QA_GROUP=$(ss "$ADMIN_KEY" GET /groups | head -n -1 | jq -r '.groups[] | select(.display_name | ascii_downcase == "qa approvers") | .id')
echo "$QA_GROUP"   # one UUID; empty means no group by that name

ss "$ADMIN_KEY" POST /lifecycles "$(cat <<JSON
{"name": "firmware", "description": "Device firmware",
 "stages": [
   {"name": "nightly", "auto_promote": true},
   {"name": "qa", "upstream": ["nightly"], "approvals": 1, "approver_group_id": "$QA_GROUP"},
   {"name": "release", "upstream": ["qa"], "requirements": ["sbom"]}
 ]}
JSON
)"
```

Expect `HTTP 201` with the lifecycle. Also check that:

| Try | Expected |
|---|---|
| The same request with `$DEV_KEY` | `HTTP 403`: only artifact admins define lifecycles |
| A stage with `"upstream": ["nope"]` | `HTTP 400`, naming the unknown stage |
| `qa` upstream of `nightly` and `nightly` upstream of `qa` | `HTTP 400`: a cycle |
| The same name again | `HTTP 409` |

You can also create the lifecycle on the **Lifecycles** screen
(**New lifecycle**).

### 2.2 Report a build

As `dev`:

```bash
export SECURESTOR_API_KEY=$DEV_KEY
securestor-cli build start firmware 1 --lifecycle firmware --version 1.0.0
securestor-cli upload fw-1.bin --repository firmware --name fw.bin --version 1.0.0 --build current
securestor-cli build finish passed
```

`build start` prints the build ID and notes that the build is not CI
verified. Outside CI you have to give the build number (`1`).

### 2.3 Automatic promotion to `nightly`

The server's background job runs every 30 seconds. Within a minute the build
should be in `nightly`:

```bash
ss "$DEV_KEY" GET /lifecycles/firmware/board | head -n -1 \
  | jq '.board.stages[] | {stage: .stage.name, current: .current.build.number, kind: .current.kind}'
```

Expect `nightly` with build `1`, kind `auto`. On the **Lifecycles** screen
the `nightly` column shows `firmware #1` with `(auto)`.

If nothing happens:
- the artifact's scan may still be running: the check shows `pending`;
- `docker compose logs api | grep promotion` shows the job's errors.

### 2.4 Dry run, then promote to `qa`

```bash
securestor-cli build check qa
```

```
qa: pending
  pass    lifecycle: follows firmware
  pass    build: the CI build passed
  pass    upstream: reached nightly
  pass    artifacts: 1 artifact(s), checked for ...
  pending approvals: needs 1 approval(s) from QA approvers
```

`build check` changes nothing. Now ask for the promotion:

```bash
securestor-cli build promote qa
echo "exit $?"
```

Expect `promotion to qa: pending`, a line `waiting for approvals (promotion
<id>)` and exit code 0. Without `--wait` a pending promotion is not an error.
With `--wait` the CLI keeps waiting:

```bash
securestor-cli build promote qa --wait 10m &    # same promotion: same idempotency key
```

Running `build promote qa` again returns the same promotion instead of a new
one.

### 2.5 Approvals and separation of duties

| Try | Expected |
|---|---|
| `dev` approves: `ss "$DEV_KEY" POST /promotions/<id>/approvals '{"decision":"approve"}'` | `HTTP 403`: not in the approver group. Even after adding `dev` to the group, `dev` cannot approve: they asked for the promotion and reported the build |
| `qa` lists what waits for them: `ss "$QA_KEY" GET '/promotions?awaiting=me'` | The promotion to `qa` |
| `qa` approves: `ss "$QA_KEY" POST /promotions/<id>/approvals '{"decision":"approve","comment":"HIL tests green"}'` | `HTTP 200`, status `promoted` |

The `--wait` command from 2.4 now prints `promotion to qa: promoted` and
exits 0.

In the UI, sign in as `qa`: the bell shows a notification in the category
**Promotions to approve**, and **Lifecycles → Approvals** has
**Approve** and **Reject** buttons. Test **Reject** with a second build: one
rejection rejects the promotion.

### 2.6 A failing gate, and an override

`release` requires an SBOM, which build 1 does not have:

```bash
securestor-cli build promote release
echo "exit $?"
```

Expect `HTTP 409` from the server, an error naming the failed check (the
policy check of `fw.bin 1.0.0` and the missing SBOM) and a non-zero exit code,
so a CI job stops here.

Override as an administrator:

| Try | Expected |
|---|---|
| `SECURESTOR_API_KEY=$DEV_KEY securestor-cli build promote release --override --reason "test"` | Refused (403): only administrators override |
| `SECURESTOR_API_KEY=$ADMIN_KEY securestor-cli build promote release --override` | Refused (400): an override needs a reason |
| `SECURESTOR_API_KEY=$ADMIN_KEY securestor-cli build promote release --override --reason "SBOM follows in 1.0.1"` | `promoted`; the failed check shows as `overridden` |

Or attach an SBOM to the artifact (`securestor-cli sbom sbom.json
--artifact-id <id>`) and promote without an override.

### 2.7 Build 2, the stable download address and rollback

Report and promote a second build the same way (number `2`, version `1.0.1`,
file `fw-2.bin` with different contents) up to `release`.

The stable address always serves the current build of a stage:

```bash
curl -sSk -o /dev/null -w '%{http_code} %{redirect_url}\n' \
  -H "Authorization: Bearer $DEV_KEY" -H "X-Tenant-ID: $SECURESTOR_TENANT" \
  "$SECURESTOR_URL/api/v1/lifecycles/firmware/stages/release/artifacts/fw.bin"
```

Expect `302` to `/api/v1/artifacts/<build 2's fw.bin>/download`.

Roll `release` back:

| Try | Expected |
|---|---|
| `ss "$DEV_KEY" POST /lifecycles/firmware/stages/release/rollback '{"reason":"boot loop"}'` | `HTTP 403`: `dev` is neither an artifact admin nor in the stage's promoter group |
| `ss "$ADMIN_KEY" POST /lifecycles/firmware/stages/release/rollback '{}'` | `HTTP 400`: a rollback needs a reason |
| `ss "$ADMIN_KEY" POST /lifecycles/firmware/stages/release/rollback '{"reason":"boot loop on rev B"}'` | `HTTP 200`, a promotion of kind `rollback` for build 1 |

The stable address now redirects to build 1's `fw.bin`, and build 2 is no
longer in `release`. If you roll back `qa` instead, build 2 also leaves
`release`, because it is withdrawn from the stage and every stage after it.
On the board, **Details** of the stage and then **Roll back** does the same.

### 2.8 More gates worth a test

| Gate | How to test | Expected |
|---|---|---|
| Skipping a stage | Promote a new build straight to `release` | `failed`: `upstream: the build has not reached qa` |
| A running build | Promote before `build finish` | `pending`, waiting for `build`; completes by itself once the build passes |
| Promoting twice | Promote a build to a stage it is already in | `HTTP 409`: use a rollback to make it the current build again. The UI offers no **Promote** button once a build is in every stage |
| A failed build | `build finish failed`, then promote | `failed`: `build: the CI build failed` |
| Find a project | Open **Lifecycles**, search part of a name, then choose **Newer build not released** | Only matching projects are listed. Reload the page: the search and filter are still there |
| Teams | Create two teams with a group and a project each, and let the project's team approve `qa` | Each approver sees and approves only their own team's project |
| Signed proof | `securestor-cli build proof release --build <id> -o proof.json`, `securestor-cli promotion-keys -o keys.pem`, then `securestor-cli verify-promotion fw.bin --proof proof.json --key keys.pem --stage release` | `verified: …`. Change a byte of the file, or ask for `--stage qa`: refused |
| Evidence | Open the build and choose **Download evidence** | A ZIP with `promotions.json`, `proofs/`, `attestations/` and `keys.pem` |
| At risk | Make the policy stricter so that a released build fails it, then scan its artifact again | Within a minute the project shows **at risk**, with the reason in the stage's **Details**, and its team gets a notification. The build stays in the stage |
| Product release | Tick *Make a release of the project's product* on `release`, add the project to a product, promote | The product has a release with the build's version and files; the build's page says *Released as* |
| Device update | Give `beta` the channel `beta` with 10%, promote a build with a file in a firmware repository | **Details** of `beta` shows the rollout at 10%. Pause it: the check for the next stage waits. Roll `beta` back: the rollout is *stopped* |
| Two projects, one lifecycle | Report and promote builds named `firmware` and `bootloader` with the same `--lifecycle` | Both are current in the stage. A rollback without `"build"` answers `HTTP 400`; with it, only that project goes back |
| No artifacts | A build with no `upload --build current` | `failed`: `artifacts: no artifacts are linked to the build` |
| Soak time | Set `"min_soak_seconds": 600` on `qa` (PUT the lifecycle) | `pending`, waiting for `soak` until 10 minutes after the build entered `nightly` |
| Cancel | `ss "$DEV_KEY" POST /promotions/<pending id>/cancel` | `cancelled`; `qa` cannot cancel someone else's promotion (403) |
| Replacing a promoted file | Upload other content as the same name and version | `HTTP 409`, code `promoted_build`; the same content is accepted |
| Replacing a file before promotion | Upload other content after `build finish`, then promote | `failed`: `content: … other content was uploaded`, also with an override |
| Expiry | A pending promotion older than 14 days, plus the stage's soak time | Becomes `cancelled` with an `expired` check (set `created_at` back in psql to try it) |
| Removing a used stage | PUT the lifecycle without `qa` | `HTTP 409` |
| Records are append-only | `UPDATE promotions SET status='failed' WHERE status='promoted'` in psql | The database refuses |

---

## 3. Stage views with Docker

A stage view is a virtual repository that serves only the artifacts of builds
in a stage (or a later one). It applies to the package-manager protocols
(`docker`, `pip`, `npm`, ...), so test it with Docker.

```bash
ss "$ADMIN_KEY" POST /repositories '{"name":"containers","type":"docker","repository_type":"local"}'
CONTAINERS=$(ss "$ADMIN_KEY" GET /repositories | head -n -1 | jq -r '.[] | select(.name=="containers") | .id')
ss "$ADMIN_KEY" POST /repositories "{\"name\":\"containers-release\",\"type\":\"docker\",\"repository_type\":\"virtual\",\"members\":[\"$CONTAINERS\"]}"
RELEASE_VIEW=$(ss "$ADMIN_KEY" GET /repositories | head -n -1 | jq -r '.[] | select(.name=="containers-release") | .id')

ss "$ADMIN_KEY" PUT /repositories/$RELEASE_VIEW/stage-view '{"lifecycle":"firmware","stage":"release"}'
```

Push two images, version 1 in a build that reaches `release` and version 2
in one that does not:

```bash
docker login localhost:8080 -u dev -p '<dev key id>:<secret>'
docker tag alpine:3.20 localhost:8080/containers/app:1 && docker push localhost:8080/containers/app:1
docker tag alpine:3.19 localhost:8080/containers/app:2 && docker push localhost:8080/containers/app:2

# The artifact IDs of the two tags
ss "$DEV_KEY" GET /repositories/$CONTAINERS/artifacts | head -n -1 | jq '.artifacts[] | {id, name, version}'

securestor-cli build start app 1 --lifecycle firmware && securestor-cli build link <app:1 ID> && securestor-cli build finish passed
# promote this build to release as in part 2

securestor-cli build start app 2 --lifecycle firmware && securestor-cli build link <app:2 ID> && securestor-cli build finish passed
# leave it in nightly
```

| Try | Expected |
|---|---|
| `docker pull localhost:8080/containers-release/app:1` | Works |
| `docker pull localhost:8080/containers-release/app:2` | `manifest unknown`: build 2 is not in `release` |
| `docker pull localhost:8080/containers/app:2` | Works: the member repository itself is unchanged |
| Roll `release` back to an earlier build, then pull `app:1` again | `manifest unknown` at once |
| A multi-platform image (`docker buildx build --platform linux/amd64,linux/arm64 --push`), link the tag | Pulling it from the view works on both platforms |

`GET /repositories/$RELEASE_VIEW/stage-view` shows the view;
`DELETE` makes it a plain virtual repository again. Only virtual repositories
can be stage views (others answer `HTTP 400`).

---

## 4. Promotion from CI systems

Builds reported by a pipeline that signed in with its CI identity token are
**CI verified**: commit, branch and run link come from the signed token.
Add `"ci"` to a stage's requirements to accept only such builds.

### 4.1 What the CI system needs

1. **A SecureStor URL it can reach.** A hosted CI service cannot reach
   `localhost`. Use a test server with a public HTTPS address, or a tunnel
   (`cloudflared tunnel --url http://localhost:8080` or `ngrok http 8080`) and
   use its URL as `SECURESTOR_URL`. Self-hosted runners and Jenkins on your
   network can use the internal address.
2. **Outbound HTTPS from SecureStor to the CI system's issuer**, to fetch its
   signing keys (`/.well-known/openid-configuration`).
3. **The CLI on the runner.** Build it in the job (`go build -o securestor-cli
   ./cmd/securestor-cli` in a checkout of SecureStor) or download it ([Command line tools](TOOLS.md)).
4. **A CI trust policy** (admin, **Access → CI Sign-in**, or
   `POST /api/v1/ci/trust-policies`). The **Setup** button of a policy shows a
   pipeline snippet for its CI system.

A trust policy, for example for Bitbucket:

```bash
ss "$ADMIN_KEY" POST /ci/trust-policies '{
  "name": "fw-bitbucket", "provider": "bitbucket",
  "issuer": "https://api.bitbucket.org/2.0/workspaces/acme/pipelines-config/identity/oidc",
  "audience": "securestor",
  "claim_rules": {"repositoryUuid": "{1b2c3d4e-...}", "branchName": "main"},
  "role": "developer", "token_ttl_seconds": 900, "enabled": true}'
```

The policy must pin the claim that names your repository or project (table
in 4.2) to an exact value; otherwise the server answers `HTTP 400`.

### 4.2 Per CI system

| CI system | Issuer | Claim rules to start with | In the pipeline |
|---|---|---|---|
| GitHub Actions | `https://token.actions.githubusercontent.com` (default) | `repository = acme/firmware`, `ref = refs/heads/main` | `permissions: id-token: write` |
| GitLab CI | `https://gitlab.com` (default) or your instance | `project_path = acme/firmware`, `ref = main` | `id_tokens: SECURESTOR_ID_TOKEN: aud: securestor` |
| Bitbucket Pipelines | `https://api.bitbucket.org/2.0/workspaces/<workspace>/pipelines-config/identity/oidc` (Repository settings → OpenID Connect) | `repositoryUuid = {…}`, `branchName = main` | `oidc: true` on the step, and either `oidc: audiences: [securestor]` or the policy audience set to the workspace's default audience |
| Azure DevOps | `https://vstoken.dev.azure.com/<organization ID>` | `sub = sc://<org>/<project>/<service connection>` | A workload identity federation service connection; `SECURESTOR_SERVICE_CONNECTION_ID` and `SYSTEM_ACCESSTOKEN: $(System.AccessToken)` in the step's env |
| Jenkins | Your controller's OpenID Connect Provider plugin issuer, e.g. `https://jenkins.example.com/oidc` | `sub = https://jenkins.example.com/job/firmware/` | An "OpenID Connect id token" credential (audience `securestor`) bound with `withCredentials` to `SECURESTOR_ID_TOKEN`. Plugin 111.v29fd614b_3617 or later |
| CircleCI | `https://oidc.circleci.com/org/<organization ID>` | `oidc.circleci.com/project-id = <project UUID>` | The job runs with a context (gives `CIRCLE_OIDC_TOKEN_V2`) |
| Buildkite | `https://agent.buildkite.com` | `organization_slug = acme` **and** `pipeline_slug = firmware` | Nothing: the CLI runs `buildkite-agent oidc request-token` |

### 4.3 The pipeline

Each job does the same four steps. Set `SECURESTOR_URL` and
`SECURESTOR_TENANT` as pipeline variables; **do not** set
`SECURESTOR_API_KEY`, or the CLI uses the key instead of the identity token.

```bash
securestor-cli build start firmware --lifecycle firmware --version "1.0.$BUILD_NUMBER_VAR"
make dist    # or: echo "firmware $BUILD_NUMBER_VAR" > fw.bin
securestor-cli upload fw.bin --repository firmware --name fw.bin --version "1.0.$BUILD_NUMBER_VAR" --build current
securestor-cli build finish passed
securestor-cli build promote qa --wait 30m     # optional: the job waits for QA's approval
```

The build number comes from the CI system: `$GITHUB_RUN_NUMBER`,
`$CI_PIPELINE_IID`, `$BITBUCKET_BUILD_NUMBER`, `$(Build.BuildId)`,
`$BUILD_NUMBER` (Jenkins), `$CIRCLE_PIPELINE_NUMBER`,
`$BUILDKITE_BUILD_NUMBER`. `build start` takes it by itself; only the version
string above needs it.

Ready-made snippets per system are in
[CI_CD_INTEGRATION.md](CI_CD_INTEGRATION.md#other-ci-systems-with-identity-tokens)
and on the policy's **Setup** button.

### 4.4 What to check for each CI system

| Check | Where | Expected |
|---|---|---|
| Sign-in works | The job log of `build start` | No "not CI verified" note. The policy's **last used** time updates |
| The build is verified | **Artifacts > Builds**, or `GET /builds/<id>` | `CI verified`; `trust_policy` is the policy |
| Attested fields | Build details | Commit and Ref marked **(from token)**. Azure DevOps shows them as **(reported)** because its token names only the service connection; Jenkins shows them only if the credential has `commit`, `branch` and `build_url` claim templates |
| The run link | Build details → **Open run** | Opens the CI run (Bitbucket, Buildkite, GitHub, GitLab) |
| The token is single-use | Re-send the same identity token to `POST /api/v1/ci/token` | `HTTP 401` |
| A wrong branch is refused | Run the pipeline on another branch | `build start` fails with `CI sign-in: HTTP 401` |
| The policy pins the repository | Remove the identity claim from the policy | `HTTP 400` when saving |
| `ci` requirement | Add `"ci"` to the requirements of `qa`; promote a build reported with `$DEV_KEY` (part 2) and one from CI | The API-key build fails the policy check; the CI build passes |
| Approval from a CI job | Let the job `build promote qa --wait 30m`, approve as `qa` | The job continues and exits 0; a rejection makes it fail |
| Promotion from CI is retried safely | Re-run the job's promote step | The same promotion, not a second one |

### 4.5 Testing a CI system without its cloud service

To check the CLI's token handling for a system you cannot run, use the
**Other OIDC issuer** provider with any OIDC issuer you control, and put the
token in `SECURESTOR_ID_TOKEN`; or run the CLI's own tests, which fake each
system's environment (part 5). The CLI looks for a token in this order:

1. `SECURESTOR_ID_TOKEN` (GitLab, Jenkins, any system)
2. GitHub Actions: `ACTIONS_ID_TOKEN_REQUEST_URL` and `_TOKEN`
3. Bitbucket: `BITBUCKET_STEP_OIDC_TOKEN`
4. Azure DevOps: `SYSTEM_OIDCREQUESTURI`, `SYSTEM_ACCESSTOKEN` and `SECURESTOR_SERVICE_CONNECTION_ID`
5. Buildkite: `buildkite-agent oidc request-token` when `BUILDKITE=true`
6. CircleCI: `circleci run oidc get`, else `CIRCLE_OIDC_TOKEN_V2` or `CIRCLE_OIDC_TOKEN`

---

## 5. Automated tests

```bash
go test ./internal/promotion ./internal/ciauth ./internal/registry ./internal/middleware ./cmd/securestor-cli
cd frontend && npm test -- src/features/lifecycles src/features/builds
```

| Test | Covers |
|---|---|
| `internal/promotion` (model tests) | Lifecycle validation, cycles, downstream stages, outcomes |
| `internal/promotion` `TestPromotionLifecycle` | The whole flow against Postgres: auto-promotion, approvals and separation of duties, idempotency, append-only records, override rules, rollback, stage view contents, the current artifact, a failing policy check, removing a used stage |
| `internal/ciauth` | Issuer shapes, required claims and run details per CI system |
| `internal/registry` `TestStageViewServesPromotedBuildsOnly` | A stage view lists and serves only promoted versions and never falls back to the upstream registry |
| `internal/promotion` `TestProjectsShareALifecycle`, `TestLongApprovalQueue` | Projects that share a lifecycle do not touch each other; a long approval queue does not hold up promotions that are ready |
| `internal/middleware` `TestAccessGuardPromotion` | Who may create lifecycles, promote, approve, roll back and set stage views |
| `cmd/securestor-cli` | Token retrieval and run details per CI system; `build promote --wait`; a failed promotion fails the job |
| `frontend/src/features/lifecycles` | Board, approvals, promote dialog, rollback, lifecycle editor, setup snippets |

`TestPromotionLifecycle` runs only with a test database. It refuses a
database whose name does not contain `test`:

```bash
docker compose exec postgres sh -c 'createdb -U "$POSTGRES_USER" securestor_test'
TEST_DATABASE_URL="postgres://<POSTGRES_USER>:<POSTGRES_PASSWORD>@localhost:5432/securestor_test?sslmode=disable" \
  go test ./internal/promotion -run TestPromotionLifecycle -v
```

---

## Troubleshooting

| Symptom | Cause |
|---|---|
| `build start` without a number fails outside CI | Give the number: `build start NAME NUMBER` |
| A promotion stays `pending` on `checks` | An artifact's scan is still running; the background job completes the promotion when it finishes |
| `nightly` does not fill up | Only `passed` builds of the lifecycle are promoted automatically, once each, the newest first. Check the logs for the `promotion` component |
| `CI sign-in: HTTP 401` | The token's issuer, audience or claims do not match an enabled policy (the server does not say which, on purpose). Compare the policy with the token: decode it at jwt.io or with `cut -d. -f2 \| base64 -d` |
| Bitbucket sign-in fails on the audience | Bitbucket's default audience is the workspace's; add `oidc: audiences: [securestor]` to the step or change the policy audience |
| Azure DevOps: `request Azure DevOps identity token: HTTP 401` | `SYSTEM_ACCESSTOKEN` is not mapped into the step's env, or the service connection ID is wrong |
| CircleCI: no token | The job has no context; tokens are only issued to jobs with one |
| A pull from a stage view says `manifest unknown` for a promoted image | The image tag (not only a platform image) must be linked to the build; multi-platform images pushed before this release must be pushed again |
| `403` when approving | The user is not in the stage's approver group, or asked for the promotion, reported the build or uploaded one of its artifacts |
