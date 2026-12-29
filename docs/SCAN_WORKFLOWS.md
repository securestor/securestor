# Scan workflows

A scan workflow decides which installed scanners run for an artifact, under
what conditions, and what happens when one fails. Each tenant defines its own
workflows. Built-in workflows cover every artifact type and apply whenever
none of the tenant's workflows matches.

Code: `internal/scanworkflow` (model, matching, planning, store),
`internal/handlers/workflows_handler.go` (API),
`internal/service/scan_service.go` (`runWorkflow`),
`frontend/src/features/security-tools` (UI: Scanners → Scan Workflows).

## Definition

| Field | Meaning |
|---|---|
| `name`, `description` | Unique per tenant. Names starting with "system" are reserved. |
| `enabled` | Disabled workflows are kept but never chosen. |
| `priority` | 0–1000, default 100. Lower wins. |
| `scope.repository_ids`, `scope.artifact_types`, `scope.tags` | Which artifacts it covers. An empty list matches anything. Tags match if the artifact has any of them. |
| `steps[]` | Up to 20 scanners, by the names `GET /workflows/scanners` lists. Each has `required`, `timeout_seconds` (30–7200) and an optional `when` condition: `artifact_types`, `min_size_bytes`, `max_size_bytes`, `filename_pattern` (glob). |
| `execution.max_concurrency` | 1–8 scanners at once. |
| `execution.timeout_seconds` | Limit for the whole scan. |
| `execution.failure_policy` | `continue`: failures are recorded and the scan completes. `fail_on_required`: the scan fails if a required step is not installed or fails. |

## Which workflow a scan runs

1. Take the tenant's enabled workflows whose scope matches the artifact.
2. Pick the lowest priority number. Break ties by the most specific scope
   (repositories, then types, then tags), then by name.
3. If none matches, use the built-in workflow for the artifact's type.

Every scan records `workflow_id`, `workflow_name`, `workflow_version` and
`workflow_steps` (the plan, with reasons for skipped steps) in its metadata.
Statistics are counted from those records, using
`idx_security_scans_workflow`.

## Versions and concurrency

Every save creates a version in `scan_workflow_versions` with an optional
change note. `PUT /workflows/:id` must send the `version` it edited. If someone
saved in between, it gets `409 Conflict` instead of overwriting their change.
The UI can restore an older version as a new draft.

## API (`/api/v1/workflows`)

| Method and path | |
|---|---|
| `GET /workflows` | `{ workflows, system }` |
| `GET /workflows/scanners` | Installed scanners and the types they support |
| `GET /workflows/resolve?artifact_id=` | The workflow and plan the artifact's next scan would use |
| `POST /workflows/dry-run` `{ workflow, artifact_id }` | Plan an unsaved definition against an artifact. Nothing is scanned. |
| `POST /workflows/:id/dry-run` `{ artifact_id }` | Same, for a saved or built-in workflow |
| `POST /workflows` · `PUT /workflows/:id` · `DELETE /workflows/:id` | Change workflows. Invalid definitions get `422` with `fields: [{ field, message }]`. |
| `POST /workflows/:id/enable` · `/disable` | Saved as a new version |
| `GET /workflows/:id/versions` · `GET /workflows/:id/statistics?period=7d\|30d\|90d\|all` | History and run counts |

Writes need the security role (`access_guard.go`). Reads and dry runs need read
access. Built-in workflows (`system:<name>`) cannot be changed. Data is
isolated per tenant by row-level security and by an explicit `tenant_id`
filter.

## Triggers

Uploads and manual rescans always scan. A workflow can also rescan the
artifacts it covers (those in its scope for which it is the chosen workflow):

| Field | Meaning |
|---|---|
| `triggers.schedule` | Five-field cron expression in UTC, such as `0 2 * * *`, at most once an hour. |
| `triggers.on_new_vulnerability_data` | Rescan when the Grype vulnerability database the scanners match against has a newer build. This finds CVEs published after the artifacts were scanned. The first build a workflow sees only sets its baseline. |
| `triggers.latest_versions_only` | Rescan only the newest version of each artifact. |
| `triggers.max_artifacts_per_run` | 1–5000, default 200. Artifacts scanned longest ago go first, so capped runs work through everything over time. |

The runner (`scanworkflow.Runner`) checks every minute on one replica (Postgres
advisory lock). It claims due workflows with `FOR UPDATE SKIP LOCKED` and
queues low-priority system rescans through the durable scan queue. Artifacts
with a scan already waiting or running are skipped. When the tenant's queue is
full the run stops as `partial`, and the rest wait for the next run. Every run
is recorded in `scan_workflow_trigger_runs`. Rescans carry
`trigger = workflow_<kind>`, `trigger_workflow_id` and `trigger_run_id` in
their metadata. The runner also refreshes the Grype database every 12 hours
when no scans are running.

## Gates

`gates.download` and `gates.promotion` each take:

| Field | Meaning |
|---|---|
| `mode` | `off`, `warn` (allow and log/report) or `block` |
| `max_critical`, `max_high` | Findings allowed; omit for no limit. Findings accepted by a risk waiver do not count. |
| `block_on_scan_failure` | Fail when the latest scan, or its malware part, failed. |
| `block_unscanned` | Fail before the first scan finishes. |
| `max_scan_age_hours` | Fail when the latest scan is older (0: any age). Pairs with a schedule. |
| `require_current_version` | Fail unless the latest scan ran this workflow at its current version, so changed steps apply only once artifacts are rescanned. |

Malware and quarantined artifacts always fail an active gate.

The gate that applies is the one on the workflow that currently covers the
artifact, so a tightened gate takes effect at once. Built-in workflows have no
gates. Each replica caches a tenant's workflows for 30 seconds. Changes on the
same replica apply immediately; on other replicas they apply within that time.

- **Download gate:** checked after the server-wide `DOWNLOAD_GATE_*` policy on
  direct, Helm and OCI registry downloads. A block returns the same refusal and
  notification as the server-wide gate. Proxied remote artifacts are not
  covered by workflows.
- **Promotion gate:** added as the `workflow` check to `GET /api/v1/policy/check`,
  which pipelines call before promoting or deploying (and which product
  releases use). A block fails the decision, a warning warns, and a gate
  waiting on a running scan is `pending`.

Dry runs report what both gates decide for the chosen artifact.

## More API

| Method and path | |
|---|---|
| `POST /workflows/:id/run` | Run the triggers now (202). The run continues in the background. |
| `GET /workflows/:id/runs` | Trigger runs, newest first |
| `GET /workflows/scanners` | Also returns `vulnerability_data: { available, built_at }` |

## Scanners and settings (`/api/v1/security-tools`)

The Scanners page lists what is really on the server. All of it is read-only.

| Method and path | |
|---|---|
| `GET /security-tools` | Every scanner the server knows: its status (`healthy`, `degraded`, `missing`), the programs it runs with their versions, the built-in workflows that run it, and how many of the tenant's scans used it. `summary` has the scan totals. |
| `GET /security-tools/:id` | One scanner |
| `POST /security-tools/:id/health-check` | Starts the scanner's programs and checks its vulnerability database. Needs the security role. |
| `GET /security-tools/settings` | The scan settings in use, each with the environment variable that changes it. Needs the security role. |

Usage is counted from the plan each scan records (`workflow_steps`), so scans
from before workflows existed are only in the totals.

Scanner programs do not receive the server's environment, which holds its
secrets. They get general settings (paths, proxy, certificates) and their own,
such as `TRIVY_*` for Trivy. The list is in `internal/toolenv`; start any new
program with `toolenv.Command`.

TruffleHog reports the secrets it finds without trying them. With
`SCAN_VERIFY_SECRETS=true` it logs in with each one at the service it belongs
to. That shows which still work, and rates those high instead of medium, but it
sends credentials from artifacts to third parties.

To update a scanner, change its version in the `Dockerfile` and rebuild the
image. To add one:

1. Install its program in the `Dockerfile`, at a fixed version.
2. Implement the `Scanner` interface in `internal/scanner`.
3. Register it in `registerAllScanners` (`scanner_manager.go`), and list its
   programs in `scannerPrograms` (`tools.go`) so the page can show versions.
4. To run it by default, add its name to a built-in workflow in `registry.go`.

Tenants can then use it as a workflow step.
