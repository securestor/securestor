# Compliance Dashboard

*Compliance → Compliance Dashboard* shows, for one organization, a fixed set of
**controls**: measurable checks against data the platform already holds. Each one
has a status (pass, warning, failing, unknown, not applicable), the numbers behind
it, and a link to the page that lists what it counts. Nothing on the page is
estimated or hard-coded.

## Controls

| Area | Control (`id`) | Measures | Pass | Warning | Failing |
|---|---|---|---|---|---|
| Vulnerability handling | `vulnerabilities.open` | Critical and high findings from each artifact's latest scan, not waived (same numbers as *Findings*) | none | high > 0 | critical > 0 |
| | `vulnerabilities.exploited` | Artifacts with a CVE from the CISA or EU list of exploited vulnerabilities, neither reported nor dismissed | 0 | n/a | > 0 |
| | `vulnerabilities.scan_coverage` | In-scope artifacts whose latest finished scan completed | 100% | 80–99% | < 80% |
| Incident reporting (CRA Art. 14) | `reporting.deadlines` | Open CRA reports: early warning 24 h, notification 72 h, final report | none overdue | due within 24 h, or an exploited vulnerability without a corrective measure | any overdue |
| Supply chain transparency | `supply_chain.sbom_coverage` | In-scope artifacts with an SBOM (CRA Annex I, Part II) | 100% | 80–99% | < 80% |
| | `supply_chain.provenance` | In-scope artifacts with a **verified** provenance attestation. Advisory: never fails | 100% | < 100% | n/a |
| Product lifecycle | `lifecycle.security_contact` | Products with no security contact (CRA Annex II) | 0 | n/a | > 0 |
| | `lifecycle.support_window` | Released versions whose support ends within 90 days (already-ended versions are shown, not judged) | 0 | > 0 | n/a |
| Data governance | `data_governance.policies` | Active compliance policies | ≥ 1 | 0 | n/a |
| | `data_governance.retention` | Retention records past their grace period and not deleted | 0 | > 0 | n/a |
| | `data_governance.legal_holds` | Holds pending approval > 7 days, or active after their end date | 0 | > 0 | n/a |
| | `data_governance.erasure` | Open erasure requests against GDPR Art. 12(3)'s one month | none due | due within 7 days | older than one month |
| Audit trail | `audit.chain` | Audit entries after the last signed checkpoint | all covered, or checkpoint recent | entries not covered and last checkpoint older than 3 × `AUDIT_CHAIN_CHECKPOINT_INTERVAL` | n/a |

The other two statuses:

- **Not applicable:** there is nothing to measure yet (no artifacts, no products, an empty audit chain).
- **Unknown:** the control's query failed. The page then shows no numbers for that control. The other controls are still measured, and the failure is logged with `component=compliance`.

**Overall** is the worst status among the controls, where unknown ranks worse than
pass. The headline reads "N of M applicable controls pass".

**Coverage scope.** The coverage controls measure the artifacts linked to
**released** product versions, i.e. what is on the market. Until a release lists
artifacts, they measure every artifact, and the page says so.

**What the audit control does not do.** It reads the chain head and the last
checkpoint, which costs one query. Re-verifying every hash is too expensive to
run on each page load, so that is left to *Audit Logs → Verify*, and to the hourly
checkpoint job, which refuses to sign a broken chain.

## API

`GET /api/v1/compliance/overview[?refresh=1]` returns:

```json
{
  "tenant_id": "…", "generated_at": "2026-06-01T12:00:00Z",
  "scope": "released", "in_scope_artifacts": 42,
  "summary": {"overall": "warn", "passing": 9, "warning": 2, "failing": 0, "unknown": 0, "not_applicable": 2, "applicable": 11},
  "controls": [{"id": "supply_chain.sbom_coverage", "area": "supply_chain", "status": "warn",
                "value": 40, "total": 42, "detail": {"scope": "released"}, "link": "artifacts"}],
  "history": [{"day": "2026-05-31", "passing": 9, "warning": 2, "failing": 0, "unknown": 0}]
}
```

- **Access:** auditor, security admin, admin and platform admin. Other roles get 403, because the response includes vulnerability and incident counts. The endpoint is available on every license tier.
- **Response header:** `Cache-Control: private, no-store`.
- **Errors:** 503 `overview_unavailable` when nothing could be computed.
- **`GET /api/v1/compliance/stats`:** derived from the same overview, so the counts agree. It keeps its old role (any user) and returns `active_policies`, `total_policies`, `active_legal_holds`, `pending_erasure_requests`, `overdue_erasure_requests`, `retention_overdue`, `overall` and `generated_at`.

Control IDs are stable. Titles and sentences are translated in the frontend
(`compliance.json → dashboard`), so the API carries only IDs and numbers.

## How it scales

- **Queries.**
  - One aggregate query per fact group: ten in total.
  - Every query filters on `tenant_id` using existing indexes, for example the partial index on open KEV exposures and the latest-scan index on `security_scans`.
  - Row-level security applies as a backstop.
  - The vulnerability numbers reuse the *Findings* code, so the two pages cannot disagree.
- **Cache.**
  - Each replica keeps a tenant's overview for 60 seconds.
  - Concurrent requests for the same tenant share one computation.
  - **Refresh** recomputes, but never more often than every 10 seconds, so repeated clicks cannot flood the database.
  - A computation is capped at 20 seconds and finishes even if the browser disconnects.
- **Partial failure.** A failing group marks only its own controls unknown. It never blanks the page.
- **History.**
  - Each computation upserts one row per tenant and day in `compliance_posture_snapshots` (migration `0005`). That row holds the counts plus each control's status.
  - The singleton job `compliance-posture-snapshot` refreshes every active tenant every 6 hours. It runs on one replica at a time, and its first run is a minute after start. This keeps the history continuous for tenants whose dashboard nobody opens.
  - The page shows the last 90 days and can display them as a table.
  - Writing the snapshots grows the table by one small row per tenant per day. Prune it with `DELETE FROM compliance_posture_snapshots WHERE day < CURRENT_DATE - 730` if you keep less than two years.

## What this replaced

- The page used to show three hard-coded percentages ("Retention 85%, Data locality 92%, Audit coverage 78%"). Its counters read field names the API never returned, so they were always 0.
- `/compliance/stats` returned fixed mock numbers.
- `/compliance/dashboard`, `/compliance/dashboard/metrics` and `/compliance/dashboard/trends` queried columns that do not exist (`compliance_policies.is_enabled`, `legal_holds.artifact_id`, `audit_logs.created_at`, …). They ignored the errors and returned zeros. The trends endpoint also ran six queries per day of range, more than 2,000 for one year. These three endpoints are removed; no page used them.
- `internal/api/compliance_policy_handler.go` held fourteen mock handlers that were never registered. It is deleted.

The CRA bundle and evidence exports used the same broken queries. They also
had a fake "signature" (a timestamp in hex), a PDF that needed a macOS font
path, and a page that sent requests the server did not accept. They are
replaced by signed evidence bundles (below). With them,
`internal/repository/compliance_reporting_repository.go` and
`internal/models/compliance_reporting.go` are deleted.

## Storage report

*Compliance → Where Our Files Are* answers where the files of an organization or a repository are, with a
signed report for auditors. See [Storage zones](production-hardening.md#storage-zones).

## Evidence bundles

*Compliance → Evidence Export* downloads a ZIP of the records an auditor or a
market surveillance authority asks for.

| Endpoint | Returns |
|---|---|
| `GET /api/v1/compliance/export/cra-bundle?from=&to=` | every section |
| `GET /api/v1/compliance/export/evidence?sections=a,b&from=&to=` | the named sections |
| `GET /api/v1/compliance/export/sections` | the section names and limits |

`from` and `to` take RFC 3339 times or `YYYY-MM-DD` dates. The default is the last 90 days, and one bundle covers at most 366 days.

| File | Section | Contents |
|---|---|---|
| `posture.json` | `posture` | The overview above, freshly measured |
| `cra_reports.json` | `cra_reports` | Every CRA report with submissions and deadlines |
| `vulnerabilities.json` | `vulnerabilities` | Every current finding, the summary, and active waivers |
| `sboms.ndjson` | `sboms` | Each artifact's SBOM: format, counts, document SHA-256 |
| `provenance.ndjson` | `provenance` | Provenance attestations and verification status |
| `products.json` | `products` | Products with releases and support periods |
| `policies.json` | `policies` | Compliance policies: rules, reason for the last change, tags and earlier versions |
| `legal_holds.json` | `legal_holds` | Legal holds with scope and approvals |
| `erasure_requests.json` | `erasure_requests` | Requests in the period plus any still open, without the data subject's name, e-mail or ID |
| `audit_logs.ndjson` | `audit_logs` | Audit entries in the period, with `chain_seq`, `prev_hash` and `entry_hash` |
| `audit_checkpoints.json` | `audit_checkpoints` | The period's signed checkpoints, plus the one before it |
| `manifest.json` | n/a | Tenant, period, who exported, and each file's SHA-256, size and record count |
| `manifest.sig` | n/a | Ed25519 signature over `manifest.json`, by the audit-chain key |
| `README.txt` | n/a | How to verify, and what is left out |

**Integrity.**
- `manifest.sig` is made with the same key that signs audit checkpoints. Its public key is at `GET /api/v1/audit/integrity/public-key`. The two signed messages cannot be confused, because checkpoint messages start with `securestor-audit-checkpoint-v1`.
- To verify a bundle with standard tools:

  ```bash
  (printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; echo "<public_key>" | base64 -d) | openssl pkey -pubin -inform DER -out audit-key.pem
  ```

  ```bash
  openssl pkeyutl -verify -pubin -inkey audit-key.pem -rawin -in manifest.json -sigfile manifest.sig
  ```

- Then compare `sha256sum` of each file with the manifest.
- A bundle without `manifest.sig` is incomplete. That is exactly what a failed export leaves, because the manifest is written last.

**Scale.**
- Sections stream straight into the ZIP. PostgreSQL serializes each row with `row_to_json`, so a year of audit log never sits in memory.
- Migration `0006` adds the `(tenant_id, timestamp)` index the audit section reads by.
- Each replica runs at most two exports at a time; a third gets 429 with `Retry-After: 30`.
- There is no server write timeout to cut long downloads.

**Access and record.**
- Auditor, security admin, admin and platform admin can export (`levelAudit`), and the license must include compliance reports.
- Every export, successful or failed, is written to the audit log as `evidence_exported`. The entry records the manifest's SHA-256, the sections and the period.

## Testing locally

```bash
go test ./internal/posture/ ./internal/handlers/ -run 'Threshold|Healthy|Summarize|Unknown|Service|Snapshot|ComplianceOverview' -count=1
```

```bash
cd frontend && npm test -- src/features/compliance/components/ComplianceDashboardView
```

The fact queries run against real PostgreSQL in `TestGatherAgainstSchema`, so a
renamed column fails a test instead of silently showing zeros. Start a database as
described in [TENANT_SETTINGS_LOCAL_TEST.md](TENANT_SETTINGS_LOCAL_TEST.md), Part 2, then run:

```bash
TEST_DATABASE_URL='postgres://postgres:test@127.0.0.1:55432/securestor_test?sslmode=disable' go test ./internal/posture/ -run TestGatherAgainstSchema -count=1 -v
```

In the full stack, sign in as an admin and open *Compliance → Compliance Dashboard*.
Then make a control change and click **Refresh**. For example:

- Create a product without a security contact: *Security contact published* fails.
- Add the contact: it passes.
- Approve nothing for a week on a legal hold: *Legal holds reviewed* warns.
- Sign in as a viewer: the page explains that the role is missing.
