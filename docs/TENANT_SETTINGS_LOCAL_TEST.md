# Testing Tenant Settings locally

How to check, on your own machine, that each setting in *Administration →
Tenant Settings* is saved, recorded and **enforced**. Background:
[TENANT_SETTINGS.md](TENANT_SETTINGS.md).

There are three parts:

| Part | What it checks | Time | Needs |
|---|---|---|---|
| 1. Automated tests | Schema, handler, guard, UI | 5 min | Go, Node |
| 2. Store against PostgreSQL | Versioning, history, restore on a real database | 10 min | Docker |
| 3. Whole product | Each setting enforced end to end | 45 min | Docker, the compose bundle from [LOCAL.md](../LOCAL.md) |

The commands assume the repository is at `~/securestor`; adjust the
path if yours differs.

---

## Part 1: automated tests

```bash
cd ~/securestor && go test ./internal/tenantpolicy/ ./internal/middleware/ ./internal/handlers/ ./internal/registry/ -run 'Tenant|Policy|Normalize|AllowsIP|CheckPassword|APIKeyExpiry|Diff|SessionLifetime|CredentialChecks|Defaults' -count=1 -v
```

Expected: every test `PASS`; `TestServiceLifecycle` shows `SKIP` (it needs Part 2).

```bash
cd ~/securestor/frontend && CI=true npx react-scripts test --watchAll=false src/features/tenant-settings
```

Expected: `Tests: 10 passed`.

---

## Part 2: the settings store against PostgreSQL

Starts a throwaway PostgreSQL, runs the migrations and the store's integration
test (save, version conflict, invalid values, reset, history paging, restore,
legacy history entries, cache refresh).

```bash
docker run -d --name ss-pg-test -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=test -e POSTGRES_DB=securestor_test postgres:16-alpine
```

Wait a few seconds for it to start, then:

```bash
cd ~/securestor && TEST_DATABASE_URL='postgres://postgres:test@127.0.0.1:55432/securestor_test?sslmode=disable' go test ./internal/tenantpolicy/ -run TestServiceLifecycle -count=1 -v
```

Expected: `--- PASS: TestServiceLifecycle`. The first run takes longer because it
applies every migration, including `0004_tenant_settings_history_paging`.

Clean up:

```bash
docker rm -f ss-pg-test
```

---

## Part 3: the whole product

### 3.1 Start the stack

Follow [LOCAL.md](../LOCAL.md) steps 1 to 5 (build the images from this branch,
package, `init.sh`, `.env`, mock encryption, start). When `api` is `healthy`,
open <https://localhost:8443> and sign in as the bootstrap admin
(`BOOTSTRAP_ADMIN_USERNAME`).

All commands below run in the bundle folder:

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test
```

Set these once per terminal (replace the values):

```bash
export SS=https://localhost:8443 SS_USER='your.name' SS_PASS='your-admin-password'
```

Get a session token for the API calls:

```bash
export SS_TOKEN=$(curl -sk -X POST "$SS/api/auth/login" -H 'Content-Type: application/json' -d "{\"username\":\"$SS_USER\",\"password\":\"$SS_PASS\"}" | jq -r .token) && echo "${SS_TOKEN:0:20}…"
```

If the account has two-step verification, the login answers `mfa_required`
instead of a token: use the UI for those steps, or a second admin without it.

### 3.2 The page and upgrade behaviour

1. Open *Administration → Tenant Settings*.
2. Expect three cards: **Sign-in and passwords**, **Network access**, **API keys**,
   and the tabs Policies, Email (SMTP), History, Data & lifecycle.
3. Every value shows its default: password length 8, sign-in 24 hours, no IP
   ranges ("any address can be used"), API keys on, key lifetime 0 (no limit).
   This is the "nothing changes on upgrade" check.
4. **Save** is disabled until you change something.

The same through the API (note `client_ip`, used in 3.5):

```bash
curl -sk "$SS/api/v1/tenant/settings" -H "Authorization: Bearer $SS_TOKEN" | jq '{version, values, overridden, client_ip}'
```

### 3.3 Minimum password length

1. Set **Minimum password length** to `14`, type a reason (e.g. `test`), click **Save 1 change**.
   Expect a toast "Settings saved (version N)".
2. Open your profile and change your password to `Abcdef1!xyz` (11 characters).
   Expect the error *password must be at least 14 characters long*.

   Through the API:

   ```bash
   curl -sk -X POST "$SS/api/auth/change-password" -H "Authorization: Bearer $SS_TOKEN" -H 'Content-Type: application/json' -d "{\"current_password\":\"$SS_PASS\",\"new_password\":\"Abcdef1!xyz\"}"
   ```

   Expect `New password validation failed: password must be at least 14 characters long`.
3. Optional: invite a user (*Access → Users*) and accept the invitation with an
   11-character password; it is refused the same way.
4. Click **Reset to default** under the setting and save, so the next steps start clean.

### 3.4 Sign-in lifetime

1. Set **Sign-in lasts at most** to `1` hour and save.
2. Sign out and sign in again.
3. Check the token's expiry:

   ```bash
   curl -sk -X POST "$SS/api/auth/login" -H 'Content-Type: application/json' -d "{\"username\":\"$SS_USER\",\"password\":\"$SS_PASS\"}" | jq '.expires_at | todate'
   ```

   Expect about one hour from now (it used to be 24 hours, and before this
   change `expires_at` was always 0). In the browser's developer tools
   (Application → Cookies), `securestor_session` has a Max-Age of about 3600.
4. Sessions issued before the change keep their original expiry (as documented).
5. Reset the setting to its default and save.

### 3.5 Allowed IP ranges

The address the API sees is the one Caddy forwards. With the default
`TRUSTED_PROXIES` (loopback and private networks), that is usually the Docker
network gateway, such as `172.18.0.1`, not `127.0.0.1`. The page shows it.

**Lockout protection**

1. In **Network access**, type `10.0.0.0/8` and press Enter.
   Expect the yellow warning *Your current address (…) is not in these ranges*.
2. Click **Save**. Expect the error *the allowed IP ranges must include the
   address you are connecting from (…)*. Nothing is saved.
3. Click **Add my address (…)**. The warning goes away. Save.

**Enforcement.** Your browser's address is now the only one allowed. Simulate a
caller from elsewhere by calling the API from inside the `api` container: it
connects from loopback, which is a trusted proxy, so the API uses the
`X-Forwarded-For` address you send.

```bash
sudo docker compose exec api wget -qO- -S --header "Authorization: Bearer $SS_TOKEN" --header "X-Forwarded-For: 203.0.113.9" http://127.0.0.1:8080/api/v1/tenant/settings 2>&1 | grep -E 'HTTP/|network_not_allowed'
```

If your admin is a **tenant** admin: expect `HTTP/1.1 403` and `network_not_allowed`.
If it is a **platform super admin**, expect `200`: platform admins are never
restricted (that is what lets them help a tenant that locked itself out). To see
the 403, use a tenant admin or a normal user of the same tenant.

Repeat with your own address in `X-Forwarded-For` (the `client_ip` from 3.2):
expect `200`.

**Sign-in from outside** (password login, non-super-admin user):

```bash
sudo docker compose exec api wget -qO- -S --header "Content-Type: application/json" --header "X-Forwarded-For: 203.0.113.9" --post-data '{"username":"<tenant user>","password":"<their password>"}' http://127.0.0.1:8080/api/auth/login 2>&1 | grep -E 'HTTP/|network_not_allowed'
```

Expect `403` and `network_not_allowed`. The failed attempt appears in *Audit Logs*.

**Registry clients** follow the same rule (create an API key first, see 3.6):

```bash
sudo docker compose exec api wget -qO- -S --header "Authorization: Bearer <key_id:secret>" --header "X-Forwarded-For: 203.0.113.9" http://127.0.0.1:8080/v2/ 2>&1 | grep 'HTTP/'
```

Expect `401` from outside and `200` with your own address.

**Propagation.** Another replica applies a change within 30 seconds (each one
caches the policy for that long); the replica that saved it applies it at once.

Finish by removing all ranges (or **Reset to default**) and saving.

### 3.6 API keys

**Maximum lifetime**

1. Set **Maximum API key lifetime** to `30` days and save.
2. Create a key without an expiry:

   ```bash
   curl -sk -X POST "$SS/api/v1/keys" -H "Authorization: Bearer $SS_TOKEN" -H 'Content-Type: application/json' -d '{"name":"lifetime-test","scopes":["artifacts:read"]}' | jq '{expires_at, key_secret}'
   ```

   Expect `expires_at` 30 days from now. Keep `key_secret` for the next step.
3. Ask for a longer expiry:

   ```bash
   curl -sk -X POST "$SS/api/v1/keys" -H "Authorization: Bearer $SS_TOKEN" -H 'Content-Type: application/json' -d "{\"name\":\"too-long\",\"scopes\":[\"artifacts:read\"],\"expires_at\":\"$(date -u -d '+90 days' +%Y-%m-%dT%H:%M:%SZ)\"}"
   ```

   Expect `422` with `api_key_lifetime` and *expire after at most 30 days*.

**Turning keys off**

1. Check the key works:

   ```bash
   curl -sk -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer <key_secret>" "$SS/v2/"
   ```

   Expect `200`.
2. Turn **Allow API keys** off and save. Within 30 seconds the same request gives
   `401`, and creating a key gives `403` with `api_keys_disabled`.
3. Turn it back on and save; the key works again (it was not deleted).

### 3.7 Two-step verification policy

1. In **Sign-in and passwords**, choose **Required for everyone** and click **Apply**.
   Expect a toast and *In force: Required for everyone*.
2. Sign in as a user without an authenticator: the sign-in asks them to set one up.
3. Set it back to what it was.

### 3.8 Concurrency, validation and history

**Two admins at once**

1. Open Tenant Settings in two browser tabs.
2. In tab A change the password length to 12 and save.
3. In tab B change the sign-in lifetime to 8 and save.
   Expect *Someone else changed the settings. They have been reloaded* and tab B
   now shows 12. Nothing from tab A was overwritten.

**Validation through the API**

```bash
V=$(curl -sk "$SS/api/v1/tenant/settings" -H "Authorization: Bearer $SS_TOKEN" | jq .version) && curl -sk -X PATCH "$SS/api/v1/tenant/settings" -H "Authorization: Bearer $SS_TOKEN" -H "If-Match: \"$V\"" -H 'Content-Type: application/json' -d '{"values":{"session.max_hours":48,"security.zero_trust_mode":true}}' | jq
```

Expect `invalid_settings` with two messages (out of range, unknown setting).
Without the `If-Match` header the answer is `428`; with an old version it is `409`.

**History**

1. Open the **History** tab. Expect one row per save with when, who, each
   setting's old → new value, and the reason you typed.
2. Rows from before this change (if your database has any) read
   *Earlier settings format: …* and have no **Restore** button.
3. Click **Restore** on an earlier row: the settings return to that state as a
   new version, and a "Restored" row appears.
4. With more than 50 changes, **Show older changes** loads the next page.

### 3.9 Read-only states and platform view

1. As platform admin, open *Platform Admin → Tenant Management* and click the
   tenant's settings icon (tooltip *View settings (read-only)*). Expect a read-only list of the five settings, with
   "(default)" next to those not set.
2. Optional: suspend or schedule the tenant for deletion there. Its admin's
   Tenant Settings page shows the banner and every control is disabled.
   Cancel it afterwards.

### 3.10 Clean up

Reset every setting to its default and save, or remove the whole test stack.
**This deletes the test's data volumes:**

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test && sudo docker compose down -v
```

---

## Results checklist

| Check | Expected |
|---|---|
| Defaults on first open | 8 characters, 24 hours, any address, keys on, no lifetime limit |
| Password shorter than the minimum | Refused on change, reset and invitation |
| Sign-in lifetime 1 h | `expires_at` and cookie about one hour away |
| IP list excluding yourself | Warning in the page, refused on save |
| Request from outside the ranges | 403 `network_not_allowed` (API, sign-in); 401 on registries; platform admins exempt |
| Key lifetime 30 days | Key without expiry gets 30 days; longer refused with 422 |
| API keys off | Existing keys refused, new keys 403; back on restores them |
| Two tabs saving | Second save gets a conflict and reloads |
| Invalid values | 422 with one message per problem |
| History | Who, when, old → new, reason; restore makes a new version |
