# Tenant settings

*Administration → Tenant Settings* is where an organization's administrators set
the policies SecureStor enforces for their organization. **Every setting on the
page is enforced**: if the platform does not act on a value, it is not offered.

The defaults equal the platform's own behaviour, so an organization that never
opens the page behaves exactly as one without these settings, and upgrading
changes nothing for existing organizations. An organization can only make the
platform stricter, never looser.

## Settings

| Setting | Key | Default | Range | Enforced at | Takes effect |
|---|---|---|---|---|---|
| Minimum password length | `password.min_length` | 8 | 8–128 | Changing a password, resetting it, accepting an invitation | New passwords |
| Sign-in lasts at most | `session.max_hours` | 24 | 1–24 hours | Token and session-cookie lifetime at sign-in (password, MFA and SSO) | New sign-ins |
| Allowed IP ranges | `network.allowed_ip_ranges` | empty (any address) | up to 200 addresses or CIDR ranges, IPv4 and IPv6 | Password sign-in; every `/api/v1` request (so SSO sessions too); Docker/OCI registry, native Helm and package-client authentication | Within 30 s |
| Allow API keys | `api_keys.enabled` | on | | Creating a key; every use of a key (registries, package clients) | Within 30 s |
| Maximum API key lifetime | `api_keys.max_lifetime_days` | 0 (no limit) | 0–3650 days | Creating a key: an expiry is required within the limit; a key requested without one gets the maximum | New keys |
| Two-step verification | (`/tenant/security/mfa-policy`) | platform floor | off · administrators · everyone | Sign-in | Next sign-in |

Two-step verification keeps its own endpoint and storage (`tenants.mfa_policy`,
bounded by the platform floor `MFA_MINIMUM_POLICY`); the page shows it with the other
sign-in settings and saves it as soon as it is applied.

The platform's own password rules (length 8–128, upper and lower case, a digit
and a symbol) always apply; the tenant setting only adds length.

### Allowed IP ranges

- The address is the one the API sees after trusted proxies
  (`TRUSTED_PROXIES`): configure those correctly before using this setting,
  or every request appears to come from the load balancer.
- An administrator cannot save a list that excludes the address they are
  connected from (the page also warns before saving and offers to add it).
- **Platform administrators are never restricted**, so an organization that
  locks itself out (for example after its office address changes) can be helped
  by the platform operator, who can see the settings in *Platform Admin →
  Tenant Management → Settings*.
- If the policy cannot be read (database unavailable and nothing cached), API
  requests are refused with 503 rather than let through.
- Sessions and keys already issued are checked on every request, so a new list
  applies to them within the cache interval.

## How it works

```
Administration → Tenant Settings ──PATCH /api/v1/tenant/settings (If-Match: "<version>")──►
  tenantpolicy.Service ── validate against the schema ── refuse a self-lockout ──
  UPDATE tenants SET settings = jsonb_set(settings, '{policies}', …), settings_version + 1
  INSERT tenant_settings_changes_history (who, IP, reason, old → new per setting)

enforcement points ── tenantpolicy.For(tenant) ── per-replica cache (30 s) ── tenants.settings->'policies'
```

- **Schema-driven.** `internal/tenantpolicy/schema.go` defines each setting (type,
  default, limits, unit, when it applies). `GET /tenant/settings` returns the
  schema with the values, and the page renders from it. Adding a setting means
  adding it to the schema, enforcing it, and adding its label to the locale files.
- **Optimistic concurrency.** Every write sends the version it read in
  `If-Match`; a stale version gets `409` with the current version, so two
  administrators cannot overwrite each other's changes.
- **Validation.** Values are checked against the schema on write (`422` with one
  message per problem) and again on read, so a value written directly to the
  database is never trusted. Unknown keys are refused.
- **Audit.** Each change records who made it, from where, why (optional reason),
  and each setting's old and new value. History is paged (`?limit=&before=`) and
  any entry can be restored, as a new version. Entries from the earlier settings
  format are shown but cannot be restored.
- **Scale.** Enforcement reads come from a per-replica in-memory cache with a 30 s
  lifetime; a replica that writes drops its own entry at once. A request costs one
  map lookup, and each replica reads each active tenant's row at most twice a
  minute. If the database is briefly unavailable, the last known policy is used.
  Settings live in the tenant row (no extra table or join); history is indexed by
  `(tenant_id, id DESC)` (migration 0004) for paging.
- **Isolation.** The tenant always comes from the caller's token. Writes run with
  the tenant's row-level-security scope. `/tenant/settings` requires a tenant
  administrator; `GET /admin/tenants/:id/settings` is for platform administrators
  and is read-only.

## API

```
GET   /api/v1/tenant/settings                 → {version, updated_at, values, overridden, schema, client_ip}; ETag: "<version>"
PATCH /api/v1/tenant/settings                 If-Match: "<version>"; {"values": {"<key>": <value> | null}, "reason": "…"}
POST  /api/v1/tenant/settings/validate        same body; checks without saving
GET   /api/v1/tenant/settings/history         ?limit=50&before=<id> → {history: [...], next_before}
POST  /api/v1/tenant/settings/restore/:id     If-Match: "<version>"
GET   /api/v1/admin/tenants/:tenantId/settings (platform administrators)
```

`null` resets a setting to its default. Responses: `409` stale version,
`422` invalid values (`details` lists each), `428` missing `If-Match`.

Example (CI or configuration-as-code):

```bash
V=$(curl -s -H "Authorization: Bearer $TOKEN" https://securestor.example.com/api/v1/tenant/settings | jq .version)
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -H "If-Match: \"$V\"" -H 'Content-Type: application/json' \
  -d '{"values": {"password.min_length": 14, "api_keys.max_lifetime_days": 90}, "reason": "ISO 27001 A.5.17"}' \
  https://securestor.example.com/api/v1/tenant/settings
```

## What was removed, and why

The page used to edit a settings document of about 150 fields in ten sections
(security, users, storage, notifications, integrations, compliance, billing,
feature flags, monitoring, advanced security). None of them were read anywhere
else: the platform did not enforce the password policy, session timeout,
IP ranges, data residency, DLP, threat detection, KMS choice and so on that the
page let administrators set. New tenants were also given a "secure-by-default
baseline" of these values and the creation was logged as `cra_compliant`, which
was not true of the running system.

The document, its 826-line validator, and the settings-template and onboarding
services that were never wired in are gone. Values stored in that format stay in
`tenants.settings` (they are included in data exports) but are no longer shown
or used. Capabilities that do exist elsewhere keep their own pages: SSO, SCIM,
roles, API keys, retention, download policy, SMTP and replication.

Settings that could be added next, each with a real enforcement point:

- password expiry and reuse history (needs password history storage);
- idle-session timeout (needs server-side activity tracking);
- allowed email domains for invitations and SCIM;
- required SSO (refuse password sign-in for non-administrators).
