# SecureStor Licensing Architecture

## Implemented flow

| Layer | Code | Responsibility |
|---|---|---|
| Token format and trust | [verifier.go](../internal/license/verifier.go) | Backward-compatible v1 verification; v2 PS256, `kid` keyring, claims validation, optional binding and signed revocation |
| Manager | [manager.go](../internal/license/manager.go) | Loading the signed claims, expiry/grace, capabilities, refresh |
| Lifecycle | [lifecycle.go](../internal/license/lifecycle.go) | Preview, activation, removal, bootstrap, picking up changes made by other replicas |
| Usage and limits | [meter.go](../internal/license/meter.go), [limits.go](../internal/license/limits.go) | Counting usage, daily history, warnings, comparing usage with the limits |
| Offline mode | [offline.go](../internal/license/offline.go) | Signature-verified offline export/import, signed entitlements, expiry and restricted file handling |
| API enforcement | [feature_gate.go](../internal/middleware/feature_gate.go) and [server.go](../internal/api/server.go) | Post-grace read-only enforcement for authenticated `/api/v1` requests |
| Issuing | `license-tool`, not part of the open-source core | License generation/verification, revocation-list generation, offline import/export |
| Tests | [enterprise_flow_test.go](../internal/license/enterprise_flow_test.go) | Signature, rotation, binding, revocation and offline tamper cases |

```text
Issuer / licensing service                         SecureStor installation
┌────────────────────────────────────┐             ┌───────────────────────────────┐
│ RSA private key / crypto.Signer    │             │ compiled-in public keyring    │
│ license-tool (default v2 / PS256)  │--license--->│ Parse → Verify → claims check │
│ signed revocation-list generator   │             │ ID/time/binding/revocation    │
└────────────────────────────────────┘             │          ↓                    │
      private key stays issuer-side                │ DB: operational state only   │
                                                   │ signed claims drive limits    │
   public keys (built into the release) + CRL ---->│ API writes blocked after grace│
                                                   │ DB unavailable → offline file │
                                                   └───────────────────────────────┘
```

The signed payload is authoritative for entitlements, limits, validity and binding. Database rows and offline JSON are not trusted for those claims.

### Trusted keys are compiled in

The public keys that verify licenses are the `*.pem` files in [internal/license/trustedkeys/](../internal/license/trustedkeys/README.md), embedded in the binary at build time. The file name is the key ID: `2026-q4.pem` verifies licenses issued with `-key-id 2026-q4`, and `default.pem` also verifies v1 licenses. Production builds ignore `LICENSE_PUBLIC_KEY` and `LICENSE_PUBLIC_KEYS`, because anyone who controls a deployment's environment could otherwise trust their own key and sign their own license; the server logs a notice if they are set. Builds made with `-tags licensedev` also read those variables, for local testing with the sample license.

Until a key file is added, no commercial license verifies and every installation runs as community edition.

### Who can manage the license

The license applies to the whole installation, so the license routes are limited to platform administrators (`is_super_admin`), enforced in [tenant_guard.go](../internal/middleware/tenant_guard.go): preview, activation, removal, export, the license details, its history, usage, reports, notifications and the license audit log. Any signed-in user may read `GET /license/capabilities` and the feature catalog, which the UI uses to show or hide screens. The bootstrap admin created on first start is a platform administrator.

## Token and configuration

### v1 compatibility

Existing two-part tokens (`BASE64(JSON).BASE64(RSA-SHA256 signature)`) remain verifiable with the trusted key named `default`. New v1 generation is available with `-format-version 1`, but v2 is the generator default.

### v2

The three-part token uses base64url-encoded header, payload and signature:

```json
{"alg":"PS256","kid":"2026-q4","typ":"SECURESTOR-LICENSE","ver":2}
```

The RSA-PSS/SHA-256 signature covers `header.payload`. RSA keys must be 2048–8192 bits. Payload validation checks identifiers, enums, timestamps, limits, feature-code shape, duplicates and the 0–90 day signed grace period. V2 requires a stable UUID `license_id`; `not_before` and `installation_id` are optional claims.

Rotation: add the new public key file to `internal/license/trustedkeys/` and release; once customers run that release, issue with the new `kid`; remove the old file only after every license it signed has expired. Invalid key material fails closed.

In development builds (`-tags licensedev`), `LICENSE_PUBLIC_KEYS` (a JSON map from `kid` to PEM, newlines escaped as `\n`) adds keys, and `LICENSE_PUBLIC_KEY` installs one under `kid` `default`.

For an installation-bound license, set `LICENSE_INSTALLATION_ID` to the exact signed value. The server rejects bound licenses if the variable is missing or differs. Unbound licenses remain supported.

### Revocation

Revocation is optional. If `LICENSE_REVOCATION_FILE` is set, the file must be present and valid; unavailable, malformed, expired or untrusted lists fail closed. The file is a signed JSON envelope generated by `license-tool` and uses the configured v2 keyring:

```json
{
  "version": 1,
  "kid": "2026-q4",
  "payload": "<base64url JSON>",
  "signature": "<base64url RSA-PSS signature>"
}
```

The signed payload includes `version`, `issuer`, `issued_at`, `expires_at` and `revoked_license_ids`. Lists may be valid for at most 90 days. The verifier rechecks a changed revocation configuration after a short five-second verification-cache window. For an air-gapped deployment, operators must securely deliver and install refreshed signed lists; there is no remote revocation service in this repository.

## Changing the license

All of this is in **Platform Admin → License**, and in the API for platform administrators:

| Request | What it does |
|---|---|
| `POST /license/preview` | Verifies a key and answers what would change: plan, features gained and lost, limits against what is in use. Stores nothing |
| `POST /license/activate` | Puts the license in use. The one before it is kept in the history |
| `DELETE /license` | Removes the license, with a reason of 10 characters or more. The installation continues as community edition; nothing is deleted, and the same key can be activated again |
| `GET /license/history`, `GET /license/audit` | Every license this installation had, and who changed it, when and why |
| `POST /license/export` | The offline license file. It contains the key, so treat it as a secret |

Exactly one license is in use at a time; a unique index in the database guarantees it. Other API replicas notice a change within 30 seconds. `LICENSE_KEY` is read at startup while no commercial license is in use, so adding it to an installation that already ran as community edition works; a key that an administrator removed is not activated again from the environment. Preview, activation, removal and export stay available while the installation is read-only.

## Lifecycle and enforcement

- The signed `grace_period_days` claim controls v2 expiry grace (0–90 days). Legacy online v1 uses its historical 30-day grace; legacy offline validation keeps its historical seven-day grace.
- During grace, licensed operations continue and responses carry `X-License-Status: grace-period`.
- After grace, authenticated `/api/v1` GET/HEAD/OPTIONS requests remain available. Other methods return HTTP 402 with `status: expired_read_only` and `X-License-Mode: read-only`. License activation/export and the non-mutating feature-check endpoint are exceptions so customers can renew or diagnose.
- No data is deleted by expiry. The license is re-evaluated dynamically on capability reads, not only at the five-minute refresh interval.
- Revocation or failed verification is fail-closed for licensed features and enters the same read-only state at once, without grace. Writes then return `status: unverified_read_only`, reads carry `X-License-Status: unverified-read-only`, and `/license/entitlements` reports `unverified: true`, so nobody is told to renew a license that has not expired. Activating a valid license or removing this one ends it.

- The same rule covers the native registries: Docker, npm, PyPI and NuGet pushes are refused (HTTP 403, Docker error `DENIED`) once the license is read-only, while pulls keep working (`registry.Service.WriteGate`).

The guard is attached to the `/api/v1` group in [server.go](../internal/api/server.go). New API groups mounted outside that group must apply the same lifecycle middleware before exposing mutating operations.

## Plans and feature entitlements

Website plans map to license tiers: **Community** = `community` (free), **Team** = `professional`, **Enterprise** = `enterprise` (`ultimate` includes everything in it). The paid features and the lowest tier that includes each are compiled into [entitlements.go](../internal/license/entitlements.go). That table is authoritative: the `license_features` table only describes features (a migration keeps it in step), so editing the database cannot unlock a feature. A signed license can grant a feature outside its tier (`enabled_features`, for trials) or withhold one (`disabled_features`). The unsigned community license is always treated as the free tier, whatever its database row says.

| Plan | Feature code | Enforced on |
|---|---|---|
| Team | `policy_gates` | Creating, changing or deleting `/compliance/policies` (reading stays free). Policies that already block promotions keep blocking when the plan ends |
| Team | `saml_sso` | Creating or editing SAML providers and SAML sign-in (OIDC is free) |
| Enterprise | `air_gapped_mode` | `/enterprise/air-gapped/bundles/*` (transfer bundles) |
| Enterprise | `compliance_reports` | `/cra/*`, `/compliance/export/*` |
| Enterprise | `geo_replication` | Changing `/settings/replication` (reading stays free) |

`external_kms`, `federation` and `evidence_export` are reserved codes: nothing is built behind them, so they are not part of any plan on sale.

Route rules are in one table, `entitlementRuleFor` in [entitlement_guard.go](../internal/middleware/entitlement_guard.go); routes of a module (`internal/extension`) state their feature themselves; SAML settings are checked in the SSO handler because the provider type is in the request body, and the SAML module asks it too. Refusals are HTTP 403 with `error: feature_not_licensed`, `feature_code`, `required_tier` and `required_plan`. If the license includes the feature but the image does not contain it (a Community image), the error is `feature_not_installed`. After expiry, features the license included stay readable (GET) so customers can still reach their reports.

Deliberately free in every edition, because downgrading must never switch off a protection or a legal obligation: the vulnerability download gate (`DOWNLOAD_GATE_*`; only managing policies through the API is a Team feature), artifact signing and verification, encryption key management (rotation, backups, re-wrap) and data erasure.

## User interface

The UI never decides plans itself. `GET /api/v1/license/entitlements` (any signed-in user; no customer details, limits or usage) returns the plan, its state (`active`, `grace`, `read_only`) and, for every paid feature, whether it is `available` now, whether the license `licensed` it, and the `required_plan`. It is computed by the same `CheckFeature` the API uses.

- [LicenseContext.jsx](../frontend/src/context/LicenseContext.jsx) loads it once for the whole app and refreshes it every five minutes, on window focus and after a license is activated.
- [screenEntitlements.js](../frontend/src/features/licensing/screenEntitlements.js) maps each screen to its paid feature and a mode: `locked` screens show an upgrade notice naming the plan; `view-only` screens (replication, policy editor) stay readable with a banner; a feature included in an expired license stays readable. Locked screens stay in the menu with a plan badge. Screens whose backend is unfinished (`preview`: SCIM provisioning, sovereign cloud) are hidden unless `showPreviewFeatures` is set in the runtime config or `REACT_APP_SHOW_PREVIEW_FEATURES=true`.
- Paid screens are part of the Enterprise image only. [extension](../frontend/src/extension/index.js) adds them when the frontend is built; without them the same menu entries show the upgrade notice, or say that the image does not contain the feature if the license includes it.
- The SSO screen offers SAML only when `saml_sso` is available and the image contains its form, and hides LDAP (no server implementation) outside preview mode.
- A banner on every screen shows an approaching expiry (14 days), the grace period, or read-only mode; platform admins get a renew link.
- If entitlements cannot be loaded, screens are shown and the API decides, so a transient error never locks paying users out.

## Licensed limits

Limits come from the signed license; a limit the license leaves out is unlimited, and the community license has none.

| Limit | Enforcement |
|---|---|
| `max_tenants` | Hard: `POST /tenants` returns 402 `license_limit_reached` when the live count of active tenants has reached it |
| `max_repositories` | Hard: `POST /repositories`, same response |
| `max_artifacts`, `max_storage_gb` | Hard: uploads (`/artifacts/upload`, Helm chart upload) and Docker/npm/PyPI pushes are refused once metered usage reaches the limit. Usage is metered every five minutes, so a limit can be overshot by what is uploaded in that window |
| `max_users` | Soft: seats are billed as a true-up (the Team plan charges per extra user), so new users are never blocked; peak users are recorded in `license_usage_metrics` and a warning notification is raised |
| `max_nodes` | Informational: API replicas that reported in the last minutes (`cluster_nodes`), recorded and warned about |

Usage is counted every five minutes. The highest value of each day is kept for 25 months in `license_usage_daily`. **Platform Admin → Usage** shows it, and `GET /license/usage/report?format=csv|json&days=` downloads it for a true-up or renewal. Reports contain counts only, no tenant, user or artifact names.

Installation-wide usage and limits are returned by `GET /license/capabilities` only to platform administrators; other users get the tier, status and features.

## Platform administration

**Platform Admin** is for platform administrators only. Its API is under `/api/v1/platform`, and every figure is read when the page is opened; a check that fails is shown as failed.

| Screen | What it covers |
|---|---|
| Platform Overview | What needs attention (expiry, limits, failing parts, administrators without two-step sign-in), with a link to the screen that fixes it |
| Tenants | Search, usage and limits per tenant, create, edit, suspend, delete with a grace period, export |
| License, Usage | See above |
| Administrators | Giving and removing platform access with a reason, two-step sign-in, tenant isolation, audit log integrity |
| Infrastructure | Database, cache, storage, replication, servers, scan workers, background jobs |
| Activity & Audit Logs | What platform administrators did, and the audit logs of every tenant |

An administrator cannot remove their own platform access, the last active one cannot be removed, and a tenant administrator can neither deactivate nor delete a platform administrator. A tenant is switched off only by suspending it; editing it cannot.

## Notifications

License notifications carry a de-duplication key, unique per license, so repeated refreshes and multiple API replicas create one row per event: one expiry warning at each of 30, 14, 7, 3 and 1 days and on the expiry day (severity rising from warning to critical), one expiry notice, one activation notice, and at most one limit warning per resource per day. A migration removes the duplicates older versions created.

## Activating a license

Activate using bootstrap (`LICENSE_KEY`, read only when no license is active yet) or, as a platform admin, the UI or API:

```bash
curl -X POST "$HOST/api/v1/license/activate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"license_key\":\"$(cat .license-sample/license.key)\"}"
```

A revocation list is signed by the license issuer and set with `LICENSE_REVOCATION_FILE`. The issuer's public key configuration must match the `kid` used to sign the license and revocation list.

## Scope and remaining operational work

Implemented here: compatible v1 verification, v2 PS256 signing and key IDs, compiled-in trusted keys with rotation by key ID, platform-admin-only license management, compiled-in plan entitlements with API, SAML and registry enforcement, licensed tenant/repository/content limits, de-duplicated notifications, claim validation, optional installation binding, signed local revocation lists, signed grace periods, post-grace read-only API enforcement, DB claim re-derivation, private/atomic offline-file writes, and regression tests.

Not included: audit-log export endpoints (on the website's plan list, but not mounted, so there is nothing to gate yet), per-plan audit retention (30 days / 1 year / 7 years), a hosted license issuance/revocation service, cloud-specific HSM/KMS client, automatic CRL distribution, persistent clock rollback detection, hardware/cluster fingerprint enrollment, Ed25519, or automated renewal. `GenerateLicenseV2WithSigner` is the extension point for a deployment-specific signer. Operators remain responsible for distributing CRLs, setting stable installation IDs and monitoring renewal dates.

## Validation

```bash
go test ./internal/license ./internal/middleware ./internal/registry ./internal/handlers
go build ./internal/api
```
