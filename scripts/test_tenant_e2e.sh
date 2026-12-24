#!/usr/bin/env bash
#
# End-to-end test for tenant management: isolation, versioned settings, quotas,
# lifecycle (suspend / reactivate / deletion grace / export / purge) and audit.
#
# It creates two throw-away tenants (e2e-a-*, e2e-b-*) and removes them at the end.
#
# Requirements: curl, jq, and database access for test fixtures.
#
# Usage:
#   SUPER_PASS='admin123' ./scripts/test_tenant_e2e.sh
#   sudo SUPER_PASS='admin123' ./scripts/test_tenant_e2e.sh      # if docker needs sudo
#
# Environment:
#   BASE_URL     API base URL                       (default http://localhost:8080)
#   SUPER_USER   platform operator username         (default admin)
#   SUPER_PASS   its password                       (required)
#   PSQL_CMD     command that runs SQL from stdin   (default: docker compose exec -T postgres psql ...)
#   KEEP=1       keep the test tenants afterwards
#
# NOTE: SUPER_USER is flagged is_super_admin=true in the database, as the platform
# routes require it.

set -uo pipefail

BASE_URL="${BASE_URL:-http://localhost:8080}"
SUPER_USER="${SUPER_USER:-admin}"
SUPER_PASS="${SUPER_PASS:-}"
PSQL_CMD="${PSQL_CMD:-docker compose exec -T postgres psql -U securestor -d securestor -v ON_ERROR_STOP=1 -tAq}"
KEEP="${KEEP:-0}"
RUN_ID="$(date +%s)"
TEST_PASS="${SUPER_PASS}"

PASS=0
FAIL=0
SKIP=0
FAILED_NAMES=()
BODY_FILE="$(mktemp)"
trap 'rm -f "$BODY_FILE"' EXIT

if [ -t 1 ]; then G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; B=$'\e[1m'; N=$'\e[0m'; else G=""; R=""; Y=""; B=""; N=""; fi

section() { printf '\n%s== %s ==%s\n' "$B" "$1" "$N"; }
pass() { PASS=$((PASS + 1)); printf '  %sPASS%s %s\n' "$G" "$N" "$1"; }
fail() { FAIL=$((FAIL + 1)); FAILED_NAMES+=("$1"); printf '  %sFAIL%s %s\n' "$R" "$N" "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }
skip() { SKIP=$((SKIP + 1)); printf '  %sSKIP%s %s\n' "$Y" "$N" "$1"; }
die() { printf '%s%s%s\n' "$R" "$1" "$N" >&2; exit 2; }

sql() { printf '%s\n' "$1" | $PSQL_CMD 2>&1; }

# call METHOD PATH TOKEN [JSON_BODY] [extra curl args...]  ->  sets CODE and BODY
call() {
  local method="$1" path="$2" token="$3" data="${4:-}"
  shift 4 2>/dev/null || shift $#
  local args=(-s -o "$BODY_FILE" -w '%{http_code}' -X "$method" "$BASE_URL$path")
  [ -n "$token" ] && args+=(-H "Authorization: Bearer $token")
  if [ -n "$data" ]; then args+=(-H 'Content-Type: application/json' -d "$data"); fi
  args+=("$@")
  CODE="$(curl "${args[@]}")"
  BODY="$(cat "$BODY_FILE")"
}

# expect_code NAME WANT   (uses CODE from the last call)
expect_code() {
  if [ "$CODE" = "$2" ]; then pass "$1 (HTTP $CODE)"; else fail "$1" "expected HTTP $2, got $CODE: ${BODY:0:200}"; fi
}

# expect_json NAME JQ_EXPR WANT   (uses BODY from the last call)
expect_json() {
  local got
  got="$(printf '%s' "$BODY" | jq -r "$2" 2>/dev/null)"
  if [ "$got" = "$3" ]; then pass "$1"; else fail "$1" "expected $2 == '$3', got '$got'"; fi
}

login() {
  curl -s -X POST "$BASE_URL/api/auth/login" -H 'Content-Type: application/json' \
    -d "$(jq -n --arg u "$1" --arg p "$2" '{username:$u,password:$p}')" | jq -r '.token // empty'
}

############################################################
section "Preflight"
############################################################
command -v curl >/dev/null || die "curl is required"
command -v jq >/dev/null || die "jq is required"
[ -n "$SUPER_PASS" ] || die "Set SUPER_PASS to the password of $SUPER_USER"

code="$(curl -s -o /dev/null -w '%{http_code}' "$BASE_URL/api/v1/health" || true)"
if [ "$code" = "000" ]; then die "API not reachable at $BASE_URL (start it with: docker compose up -d)"; fi
pass "API reachable at $BASE_URL"

out="$(sql 'select 1')" || die "Cannot run SQL via: $PSQL_CMD
$out
Set PSQL_CMD, or run this script with sudo if Docker needs it."
pass "database access works"

for col in "tenants.status" "tenants.settings_version"; do
  t="${col%%.*}"; c="${col##*.}"
  [ "$(sql "select count(*) from information_schema.columns where table_name='$t' and column_name='$c'")" = "1" ] \
    || die "Column $col missing - rebuild and restart the API so migrations run (docker compose up -d --build api)"
done
[ "$(sql "select count(*) from information_schema.tables where table_name='tenant_audit_log'")" = "1" ] \
  || die "Table tenant_audit_log missing - rebuild and restart the API"
pass "migrations applied"

############################################################
section "Fixtures: platform operator and two tenants"
############################################################
sql "update users set is_super_admin=true where username='$SUPER_USER'" >/dev/null
SUPER_TENANT="$(sql "select tenant_id from users where username='$SUPER_USER' limit 1")"
SUPER_HASH="$(sql "select password_hash from users where username='$SUPER_USER' limit 1")"
[ -n "$SUPER_TENANT" ] || die "User $SUPER_USER not found"

TOK_SUPER="$(login "$SUPER_USER" "$SUPER_PASS")"
[ -n "$TOK_SUPER" ] || die "Login failed for $SUPER_USER"
pass "super admin login"

create_tenant() {
  call POST /api/v1/tenants "$TOK_SUPER" "$(jq -n --arg n "$1" --arg e "$1@example.com" '{name:$n,contact_email:$e}')"
  expect_code "create tenant $1" 201
  NEW_TENANT_ID="$(printf '%s' "$BODY" | jq -r '.id')"
}
NAME_A="e2e-a-$RUN_ID"; NAME_B="e2e-b-$RUN_ID"
create_tenant "$NAME_A"; TENANT_A="$NEW_TENANT_ID"
create_tenant "$NAME_B"; TENANT_B="$NEW_TENANT_ID"
[ -n "$TENANT_A" ] && [ "$TENANT_A" != "null" ] || die "Tenant A was not created"
[ -n "$TENANT_B" ] && [ "$TENANT_B" != "null" ] || die "Tenant B was not created"

# Users share the super admin's password hash so no hashing is needed here.
make_user() { # tenant username role
  local out
  out="$(sql "insert into roles (tenant_id, name, display_name) values ('$1','$3','$3') on conflict (tenant_id, name) do nothing")" \
    || die "role insert failed for $2: $out"
  out="$(sql "insert into users (tenant_id, username, email, password_hash, is_active, is_email_verified)
       values ('$1','$2','$2@example.com','$SUPER_HASH',true,true) on conflict (tenant_id, username) do nothing")" \
    || die "user insert failed for $2: $out"
  if [ "$3" = "admin" ]; then
    out="$(sql "insert into user_roles (tenant_id, user_id, role_id)
         select '$1', u.user_id, r.role_id from users u, roles r
         where u.tenant_id='$1' and u.username='$2' and r.tenant_id='$1' and r.name='admin'
         on conflict do nothing")" || die "role assignment failed for $2: $out"
  fi
  [ "$(sql "select count(*) from users where tenant_id='$1' and username='$2'")" = "1" ] \
    || die "user $2 was not created in tenant $1"
}
USER_A_ADMIN="e2e-a-admin-$RUN_ID"; USER_A_USER="e2e-a-user-$RUN_ID"; USER_B_ADMIN="e2e-b-admin-$RUN_ID"
make_user "$TENANT_A" "$USER_A_ADMIN" admin
make_user "$TENANT_A" "$USER_A_USER" viewer
make_user "$TENANT_B" "$USER_B_ADMIN" admin

[ -n "$SUPER_HASH" ] || die "SUPER_USER has no password hash to copy (SSO-only account?)"
TOK_A_ADMIN="$(login "$USER_A_ADMIN" "$TEST_PASS")"
if [ -z "$TOK_A_ADMIN" ]; then
  printf 'Login response for %s: %s\n' "$USER_A_ADMIN" "$(curl -s -X POST "$BASE_URL/api/auth/login" -H 'Content-Type: application/json' -d "$(jq -n --arg u "$USER_A_ADMIN" --arg p "$TEST_PASS" '{username:$u,password:$p}')")" >&2
fi
TOK_A_USER="$(login "$USER_A_USER" "$TEST_PASS")"
TOK_B_ADMIN="$(login "$USER_B_ADMIN" "$TEST_PASS")"
[ -n "$TOK_A_ADMIN" ] && pass "tenant A admin login" || die "tenant A admin login failed"
[ -n "$TOK_A_USER" ] && pass "tenant A user login" || die "tenant A user login failed"
[ -n "$TOK_B_ADMIN" ] && pass "tenant B admin login" || die "tenant B admin login failed"

############################################################
section "1. Tenant isolation"
############################################################
call GET /api/v1/tenant/settings "$TOK_A_ADMIN" ""
expect_code "A admin reads own settings" 200

call PUT "/api/v1/tenants/$TENANT_B" "$TOK_A_ADMIN" '{}'
expect_code "A admin cannot write B tenant" 404

for legacy in "settings" "settings/security" "unified-settings"; do
  call GET "/api/v1/tenants/$TENANT_A/$legacy" "$TOK_A_ADMIN" ""
  expect_code "legacy route /tenants/:id/$legacy removed" 404
done

call GET "/api/v1/admin/tenants/$TENANT_A/settings" "$TOK_SUPER" ""
expect_code "platform read-only settings (super admin)" 200

call GET "/api/v1/admin/tenants/$TENANT_A/settings" "$TOK_A_ADMIN" ""
expect_code "tenant admin cannot use platform settings route" 403

for platform in "admin/tenants/stats" "admin/tenants/rls" "admin/tenants/$TENANT_B/settings"; do
  call GET "/api/v1/$platform" "$TOK_A_ADMIN" ""
  expect_code "tenant admin denied on /$platform" 403
  call GET "/api/v1/$platform" "$TOK_A_USER" ""
  expect_code "normal user denied on /$platform" 403
done

call GET "/api/v1/admin/tenants/$TENANT_A/settings" "$TOK_SUPER" "" -H "X-Break-Glass-Reason: e2e support case"
expect_code "break-glass read with reason" 200
[ "$(sql "select count(*) from tenant_audit_log where tenant_id='$TENANT_A' and actor_is_super_admin and details->>'reason'='e2e support case'")" -ge 1 ] \
  && pass "break-glass read audited with reason" || fail "break-glass read not audited"

call GET "/api/v1/tenants/$TENANT_B" "$TOK_A_ADMIN" ""
expect_code "A admin cannot read B tenant record" 404

call PUT "/api/v1/tenants/$TENANT_A" "$TOK_A_USER" '{}'
expect_code "A normal user cannot update tenant" 403

call GET "/api/v1/tenants/$TENANT_A" "$TOK_A_USER" ""
expect_code "A normal user can read own tenant" 200

call POST /api/v1/tenants "$TOK_A_ADMIN" '{"name":"nope"}'
expect_code "tenant admin cannot create tenants" 403

call GET /api/v1/admin/tenants/stats "$TOK_A_ADMIN" ""
expect_code "tenant admin cannot reach platform stats" 403

call GET /api/v1/tenants "$TOK_A_ADMIN" ""
expect_code "tenant admin list" 200
expect_json "tenant admin sees only own tenant" '.tenants | length' 1

call GET /api/v1/tenants "$TOK_SUPER" ""
expect_json "super admin sees both test tenants" "[.tenants[].id] | (index(\"$TENANT_A\") != null) and (index(\"$TENANT_B\") != null)" true

call GET "/api/v1/tenants/$TENANT_B" "$TOK_SUPER" ""
expect_code "super admin can read any tenant" 200

call PUT "/api/v1/tenants/$TENANT_A" "$TOK_A_ADMIN" '{"description":"e2e","max_users":99999,"plan":"enterprise"}'
expect_code "tenant admin updates own tenant" 200
row="$(sql "select max_users||'|'||plan from tenants where tenant_id='$TENANT_A'")"
[ "$row" != "99999|enterprise" ] && pass "plan/quota fields ignored for tenant admin ($row)" || fail "tenant admin changed platform-controlled fields" "$row"

call GET /api/v1/tenants/not-a-uuid "$TOK_A_ADMIN" ""
expect_code "invalid tenant id rejected" 400

call GET /api/v1/tenants "" ""
expect_code "unauthenticated request rejected" 401

############################################################
section "2. Versioned settings"
############################################################
call GET /api/v1/tenant/settings "$TOK_A_ADMIN" "" -D "$BODY_FILE.h"
expect_code "get settings" 200
V0="$(printf '%s' "$BODY" | jq -r '.version')"
ETAG="$(grep -i '^etag:' "$BODY_FILE.h" 2>/dev/null | tr -d '\r' | awk '{print $2}')"
rm -f "$BODY_FILE.h"
[ -n "$V0" ] && [ "$V0" != "null" ] && pass "version present ($V0)" || fail "version missing"
[ "$ETAG" = "\"$V0\"" ] && pass "ETag matches version" || fail "ETag mismatch" "etag=$ETAG version=$V0"

call GET /api/v1/tenant/settings "$TOK_A_USER" ""
expect_code "normal user cannot read /tenant/settings" 403

PATCH='{"monitoring":{"log_level":"debug"}}'
call PATCH /api/v1/tenant/settings "$TOK_A_ADMIN" "$PATCH"
expect_code "patch without If-Match" 428

call PATCH /api/v1/tenant/settings "$TOK_A_ADMIN" "$PATCH" -H 'If-Match: "9999"'
expect_code "patch with stale version" 409

call POST /api/v1/tenant/settings/validate "$TOK_A_ADMIN" "$PATCH" -H "If-Match: \"$V0\""
expect_code "dry-run validate" 200
call GET /api/v1/tenant/settings "$TOK_A_ADMIN" ""
expect_json "dry-run did not change version" '.version' "$V0"

call PATCH /api/v1/tenant/settings "$TOK_A_ADMIN" "$PATCH" -H "If-Match: \"$V0\""
expect_code "patch with current version" 200
V1="$(printf '%s' "$BODY" | jq -r '.version // 0')"
[ "$V1" = "$((V0 + 1))" ] && pass "version incremented ($V0 -> $V1)" || fail "version not incremented" "got $V1"
expect_json "patched value stored" '.sections.monitoring.log_level' debug

call PATCH /api/v1/tenant/settings "$TOK_A_ADMIN" "$PATCH" -H "If-Match: \"$V0\""
expect_code "replaying the old version conflicts" 409

call PATCH /api/v1/tenant/settings "$TOK_A_ADMIN" '{"monitoring":{"no_such_field":1}}' -H "If-Match: \"$V1\""
expect_code "unknown field rejected" 422

call PATCH /api/v1/tenant/settings "$TOK_A_ADMIN" '{"nonsense":{"a":1}}' -H "If-Match: \"$V1\""
expect_code "unknown section rejected" 422

call PATCH /api/v1/tenant/settings "$TOK_A_ADMIN" '{"billing":{"plan_type":"enterprise"}}' -H "If-Match: \"$V1\""
expect_code "tenant admin cannot change billing" 403

call PATCH /api/v1/tenant/settings "$TOK_A_USER" "$PATCH" -H "If-Match: \"$V1\""
expect_code "normal user cannot patch" 403

call GET /api/v1/tenant/settings/history "$TOK_A_ADMIN" ""
expect_code "history" 200
HID="$(printf '%s' "$BODY" | jq -r '.history[0].id')"
expect_json "history records the change" '.history[0].change_type' update

call POST "/api/v1/tenant/settings/restore/$HID" "$TOK_A_ADMIN" "" -H "If-Match: \"$V1\""
expect_code "restore from history" 200
V2="$(printf '%s' "$BODY" | jq -r '.version // 0')"
[ "$V2" = "$((V1 + 1))" ] && pass "restore creates a new version" || fail "restore version" "got $V2"

# B must be untouched by everything done to A
call GET /api/v1/tenant/settings "$TOK_B_ADMIN" ""
expect_json "tenant B settings untouched" '.sections.monitoring.log_level != "debug"' true

############################################################
section "3. Quotas"
############################################################
sql "update tenants set max_repositories=1 where tenant_id='$TENANT_A'" >/dev/null
call POST /api/v1/repositories "$TOK_A_ADMIN" "$(jq -n --arg n "e2e-repo-1-$RUN_ID" '{name:$n,type:"generic",repo_type:"local"}')"
if [ "$CODE" = "200" ] || [ "$CODE" = "201" ]; then
  pass "first repository allowed (HTTP $CODE)"
  call POST /api/v1/repositories "$TOK_A_ADMIN" "$(jq -n --arg n "e2e-repo-2-$RUN_ID" '{name:$n,type:"generic",repo_type:"local"}')"
  expect_code "second repository blocked by quota" 402
  expect_json "quota response names the resource" '.resource' repositories
  sql "update tenants set max_repositories=0 where tenant_id='$TENANT_A'" >/dev/null
  call POST /api/v1/repositories "$TOK_A_ADMIN" "$(jq -n --arg n "e2e-repo-3-$RUN_ID" '{name:$n,type:"generic",repo_type:"local"}')"
  [ "$CODE" = "200" ] || [ "$CODE" = "201" ] && pass "limit 0 means unlimited" || fail "unlimited quota" "HTTP $CODE ${BODY:0:150}"
else
  skip "repository quota (could not create a repository: HTTP $CODE ${BODY:0:120})"
fi

############################################################
section "4. Lifecycle: suspend / reactivate"
############################################################
call GET "/api/v1/admin/tenants/$TENANT_A/lifecycle" "$TOK_SUPER" ""
expect_json "tenant A starts active" '.status' active

call POST "/api/v1/admin/tenants/$TENANT_A/suspend" "$TOK_A_ADMIN" '{"reason":"trying to suspend myself"}'
expect_code "tenant admin cannot suspend" 403

call POST "/api/v1/admin/tenants/$TENANT_A/suspend" "$TOK_SUPER" '{"reason":"short"}'
expect_code "suspend without a proper reason" 400

call POST "/api/v1/admin/tenants/$SUPER_TENANT/suspend" "$TOK_SUPER" '{"reason":"locking out operators"}'
expect_code "cannot suspend your own tenant" 409

call POST "/api/v1/admin/tenants/$TENANT_A/suspend" "$TOK_SUPER" '{"reason":"e2e test: payment overdue"}'
expect_code "suspend tenant A" 200
expect_json "status is suspended" '.status' suspended

call GET /api/v1/tenant/settings "$TOK_A_ADMIN" ""
expect_code "suspended tenant blocked (read)" 423
call PATCH /api/v1/tenant/settings "$TOK_A_ADMIN" '{}' -H 'If-Match: "1"'
expect_code "suspended tenant blocked (write)" 423

code="$(curl -s -o "$BODY_FILE" -w '%{http_code}' -X POST "$BASE_URL/api/auth/login" -H 'Content-Type: application/json' \
  -d "$(jq -n --arg u "$USER_A_ADMIN" --arg p "$TEST_PASS" '{username:$u,password:$p}')")"
[ "$code" = "403" ] && pass "suspended tenant cannot log in (HTTP 403)" || fail "suspended login" "got HTTP $code"

call GET /api/v1/tenant/settings "$TOK_B_ADMIN" ""
expect_code "other tenant unaffected" 200

call POST "/api/v1/admin/tenants/$TENANT_A/suspend" "$TOK_SUPER" '{"reason":"e2e test: second suspend"}'
expect_code "suspending twice is an invalid transition" 409

call POST "/api/v1/admin/tenants/$TENANT_A/reactivate" "$TOK_SUPER" ""
expect_code "reactivate tenant A" 200
call GET /api/v1/tenant/settings "$TOK_A_ADMIN" ""
expect_code "tenant A works again" 200

call POST "/api/v1/admin/tenants/$TENANT_A/reactivate" "$TOK_SUPER" ""
expect_code "reactivating an active tenant is invalid" 409

############################################################
section "5. Lifecycle: deletion grace period and export"
############################################################
call POST "/api/v1/admin/tenants/$TENANT_A/deletion" "$TOK_SUPER" '{"reason":"e2e test: customer left","grace_days":0}'
expect_code "request deletion (default grace)" 200
expect_json "status is pending_deletion" '.status' pending_deletion
GRACE="$(sql "select extract(day from purge_after - deletion_requested_at)::int from tenants where tenant_id='$TENANT_A'")"
[ "$GRACE" -ge 29 ] 2>/dev/null && pass "default grace period is about 30 days ($GRACE)" || fail "grace period" "got '$GRACE'"

call GET /api/v1/tenant/settings "$TOK_A_ADMIN" ""
expect_code "pending deletion: reads still work" 200
call PATCH /api/v1/tenant/settings "$TOK_A_ADMIN" '{}' -H 'If-Match: "1"'
expect_code "pending deletion: writes blocked" 423

call GET /api/v1/tenant/export "$TOK_A_ADMIN" ""
expect_code "tenant admin can export own data" 200
expect_json "export contains the tenant" ".tenant.tenant_id" "$TENANT_A"
expect_json "export contains users" '.users | length >= 2' true
expect_json "export excludes password hashes" '[.users[] | has("password_hash")] | any' false

call GET /api/v1/tenant/export "$TOK_A_USER" ""
expect_code "normal user cannot export" 403

call GET "/api/v1/admin/tenants/$TENANT_A/export" "$TOK_SUPER" ""
expect_code "super admin can export any tenant" 200

call DELETE "/api/v1/admin/tenants/$TENANT_A/deletion" "$TOK_SUPER" ""
expect_code "cancel deletion" 200
expect_json "tenant active again" '.status' active
[ "$(sql "select coalesce(purge_after::text,'none') from tenants where tenant_id='$TENANT_A'")" = "none" ] \
  && pass "purge date cleared" || fail "purge date not cleared"

call DELETE "/api/v1/admin/tenants/$TENANT_A/deletion" "$TOK_SUPER" ""
expect_code "cancelling when not pending is invalid" 409

############################################################
section "6. Lifecycle: purge"
############################################################
call POST "/api/v1/admin/tenants/$TENANT_B/deletion" "$TOK_SUPER" '{"reason":"e2e test: purge check","grace_days":1}'
expect_code "request deletion for tenant B" 200

call POST /api/v1/admin/tenants/purge-due "$TOK_SUPER" ""
expect_code "purge job runs" 200
[ "$(sql "select count(*) from tenants where tenant_id='$TENANT_B'")" = "1" ] \
  && pass "tenant inside its grace period is not purged" || fail "tenant purged too early"

sql "update tenants set purge_after = now() - interval '1 minute' where tenant_id='$TENANT_B'" >/dev/null
call POST /api/v1/admin/tenants/purge-due "$TOK_SUPER" ""
expect_code "purge job after the grace period" 200
expect_json "one tenant purged" '.purged >= 1' true
[ "$(sql "select count(*) from tenants where tenant_id='$TENANT_B'")" = "0" ] \
  && pass "tenant B removed" || fail "tenant B still exists" "$(printf '%s' "$BODY" | jq -c .errors)"
[ "$(sql "select count(*) from users where tenant_id='$TENANT_B'")" = "0" ] \
  && pass "tenant B users removed" || fail "tenant B users remain"
[ "$(sql "select count(*) from tenant_audit_log where tenant_id='$TENANT_B' and action='lifecycle.purged'")" = "1" ] \
  && pass "purge tombstone kept in audit log" || fail "purge tombstone missing"

############################################################
section "7. Audit trail"
############################################################
n="$(sql "select count(*) from tenant_audit_log where tenant_id='$TENANT_A' and action like 'lifecycle.%'")"
[ "$n" -ge 4 ] 2>/dev/null && pass "lifecycle events recorded for tenant A ($n)" || fail "lifecycle audit rows" "got '$n'"
n="$(sql "select count(*) from tenant_audit_log where tenant_id='$TENANT_A' and action like 'PATCH %' and status_code=200")"
[ "$n" -ge 1 ] 2>/dev/null && pass "settings changes recorded ($n)" || fail "settings audit rows" "got '$n'"
n="$(sql "select count(*) from tenant_audit_log where tenant_id='$TENANT_A' and details->>'reason' like 'e2e test:%'")"
[ "$n" -ge 1 ] 2>/dev/null && pass "reasons stored with lifecycle events" || fail "reason missing in audit details"
out="$(sql "delete from tenant_audit_log where tenant_id='$TENANT_A'")"
printf '%s' "$out" | grep -qi 'append-only' && pass "audit log rejects deletes" || fail "audit log is not append-only" "$out"
out="$(sql "update tenant_audit_log set action='x' where tenant_id='$TENANT_A'")"
printf '%s' "$out" | grep -qi 'append-only' && pass "audit log rejects updates" || fail "audit log accepted an update" "$out"
[ "$(sql "select count(*) from tenant_settings_changes_history where tenant_id='$TENANT_A' and version is not null")" -ge 2 ] \
  && pass "settings history has versions" || fail "settings history versions missing"

############################################################
section "8. Row-level security"
############################################################
call GET /api/v1/admin/tenants/rls "$TOK_A_ADMIN" ""
expect_code "tenant admin cannot read RLS status" 403
call GET /api/v1/admin/tenants/rls "$TOK_SUPER" ""
expect_code "super admin reads RLS status" 200
expect_json "tenant tables are protected" '.protected > 0 and (.unprotected | length) == 0' true

# Row counts as the non-superuser role, scoped to one tenant (superusers bypass RLS by design).
rls_count() { # tenant-scope-id table
  sql "begin; set local role securestor_app; select set_config('app.tenant_id','$1',true); select count(*) from $2; commit;" | tail -1
}
if [ "$(sql "select count(*) from pg_roles where rolname='securestor_app'")" = "1" ]; then
  total="$(sql "select count(*) from users")"
  mine="$(rls_count "$TENANT_A" users)"
  expect="$(sql "select count(*) from users where tenant_id='$TENANT_A'")"
  [ "$mine" = "$expect" ] && [ "$mine" != "$total" ] && pass "scoped session sees only tenant A users ($mine of $total)" \
    || fail "scoped session isolation" "scoped=$mine expected=$expect total=$total"
  other="$(sql "begin; set local role securestor_app; select set_config('app.tenant_id','$TENANT_A','t'); select count(*) from users where tenant_id='$SUPER_TENANT'; commit;" | tail -1)"
  [ "$other" = "0" ] && pass "scoped session cannot see the operator tenant users" || fail "the operator tenant users visible" "$other"
  out="$(sql "begin; set local role securestor_app; select set_config('app.tenant_id','$TENANT_A',true); insert into roles (tenant_id,name) values ('$SUPER_TENANT','rls-probe'); commit;")"
  printf '%s' "$out" | grep -qi 'row-level security' && pass "cross-tenant insert rejected by policy" || fail "cross-tenant insert allowed" "$out"
  sql "update tenant_rls_config set strict=true where id=1" >/dev/null
  unscoped="$(sql "begin; set local role securestor_app; select count(*) from users; commit;" | tail -1)"
  sql "update tenant_rls_config set strict=false where id=1" >/dev/null
  [ "$unscoped" = "0" ] && pass "strict mode hides rows from unscoped sessions" || fail "strict mode" "unscoped saw $unscoped"
else
  skip "RLS isolation probes (role securestor_app missing)"
fi

############################################################
section "Cleanup"
############################################################
if [ "$KEEP" = "1" ]; then
  skip "cleanup disabled (KEEP=1); tenant A = $TENANT_A"
else
  call POST "/api/v1/admin/tenants/$TENANT_A/deletion" "$TOK_SUPER" '{"reason":"e2e test: cleanup","grace_days":1}'
  sql "update tenants set purge_after = now() - interval '1 minute' where tenant_id='$TENANT_A'" >/dev/null
  call POST /api/v1/admin/tenants/purge-due "$TOK_SUPER" ""
  if [ "$(sql "select count(*) from tenants where tenant_id='$TENANT_A'")" = "0" ]; then
    pass "test tenants removed"
  else
    fail "cleanup of tenant A failed" "$(printf '%s' "$BODY" | jq -c .errors)"
  fi
fi

############################################################
printf '\n%sResult:%s %s%d passed%s, %s%d failed%s, %d skipped\n' "$B" "$N" "$G" "$PASS" "$N" "$R" "$FAIL" "$N" "$SKIP"
if [ "$FAIL" -gt 0 ]; then
  printf 'Failed checks:\n'
  for n in "${FAILED_NAMES[@]}"; do printf '  - %s\n' "$n"; done
  exit 1
fi
