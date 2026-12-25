#!/usr/bin/env bash
# End-to-end smoke test against a running SecureStor (docker compose up):
# sign in, create a repository, upload an artifact, download it back and
# compare checksums, run a security scan and wait for its result, and check
# that replication registered its storage nodes.
#
# Usage:
#   SECURESTOR_USER=admin SECURESTOR_PASSWORD='...' scripts/smoke_e2e.sh
#   SECURESTOR_TOKEN=<api key or JWT> scripts/smoke_e2e.sh   # accounts with MFA
#
# Settings (environment):
#   SECURESTOR_URL     API base URL (default http://localhost:8080)
#   SECURESTOR_TENANT  tenant slug for password sign-in (default admin)
#   SCAN_TIMEOUT       seconds to wait for the scan (default 300)
#   MIN_NODES          storage nodes that must be registered (default 3)
#
# Needs: curl, jq, zip, sha256sum. Exits non-zero on the first failure.
set -euo pipefail

URL="${SECURESTOR_URL:-http://localhost:8080}"
TENANT="${SECURESTOR_TENANT:-admin}"
SCAN_TIMEOUT="${SCAN_TIMEOUT:-300}"
MIN_NODES="${MIN_NODES:-3}"
RUN="smoke-$(date +%s)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

step() { printf '\n== %s\n' "$*"; }
ok()   { printf '   ok: %s\n' "$*"; }
die()  { printf '   FAIL: %s\n' "$*" >&2; exit 1; }

for bin in curl jq zip sha256sum; do
  command -v "$bin" >/dev/null || die "$bin is required"
done

# api METHOD PATH [curl args...] -> body on stdout; fails on HTTP >= 400
api() {
  local method=$1 path=$2; shift 2
  local out code
  out="$WORK/resp"
  code=$(curl -sS -o "$out" -w '%{http_code}' -X "$method" \
    -H "Authorization: Bearer $TOKEN" "$@" "$URL$path") || die "$method $path: connection failed"
  if [ "$code" -ge 400 ]; then
    die "$method $path -> HTTP $code: $(head -c 400 "$out")"
  fi
  cat "$out"
}

step "Health"
curl -fsS "$URL/api/v1/health/live" >/dev/null || die "API not reachable at $URL (is docker compose up?)"
ok "API reachable at $URL"

step "Sign in"
if [ -n "${SECURESTOR_TOKEN:-}" ]; then
  TOKEN=$SECURESTOR_TOKEN
  ok "using SECURESTOR_TOKEN"
else
  : "${SECURESTOR_USER:?set SECURESTOR_USER and SECURESTOR_PASSWORD, or SECURESTOR_TOKEN}"
  : "${SECURESTOR_PASSWORD:?set SECURESTOR_PASSWORD}"
  login=$(jq -n --arg u "$SECURESTOR_USER" --arg p "$SECURESTOR_PASSWORD" --arg t "$TENANT" \
    '{username:$u, password:$p, tenant:$t}' |
    curl -sS -X POST -H 'Content-Type: application/json' -d @- "$URL/api/auth/login")
  if [ "$(jq -r '.mfa_required // .mfa_enrollment_required // false' <<<"$login")" = "true" ]; then
    die "this account uses two-step verification: create an API key in the UI and pass SECURESTOR_TOKEN"
  fi
  TOKEN=$(jq -r '.token // empty' <<<"$login")
  [ -n "$TOKEN" ] || die "sign-in failed: $(head -c 300 <<<"$login")"
  ok "signed in as $SECURESTOR_USER (tenant $TENANT)"
fi

step "Create repository"
repo=$(api POST /api/v1/repositories -H 'Content-Type: application/json' \
  -d "$(jq -n --arg n "$RUN" '{name:$n, type:"generic", repository_type:"local", description:"smoke test"}')")
REPO_ID=$(jq -r '.repository.id // .repository.repository_id // .id' <<<"$repo")
[ -n "$REPO_ID" ] && [ "$REPO_ID" != null ] || die "no repository id in: $repo"
ok "repository $RUN ($REPO_ID)"

step "Build a test artifact (Python app pinning known-vulnerable packages)"
mkdir -p "$WORK/app"
cat >"$WORK/app/requirements.txt" <<'EOF'
django==2.2.0
requests==2.19.0
pyyaml==5.1
EOF
printf 'print("hello from %s")\n' "$RUN" >"$WORK/app/app.py"
(cd "$WORK/app" && zip -q "$WORK/app.zip" requirements.txt app.py)
LOCAL_SHA=$(sha256sum "$WORK/app.zip" | cut -d' ' -f1)
ok "app.zip, sha256 $LOCAL_SHA"

step "Upload"
up=$(api POST /api/v1/artifacts/upload \
  -F "file=@$WORK/app.zip" -F "name=smoke-app" -F "version=1.0.0" -F "repository_id=$REPO_ID")
ART_ID=$(jq -r '.id' <<<"$up")
[ -n "$ART_ID" ] && [ "$ART_ID" != null ] || die "no artifact id in: $up"
ok "artifact $ART_ID ($(jq -r '.size_formatted' <<<"$up"), $(jq -r '.storage_type' <<<"$up"), $(jq -r '.shard_count' <<<"$up") shards)"

step "Download and compare"
api GET "/api/v1/artifacts/$ART_ID/download" >"$WORK/back.zip"
GOT_SHA=$(sha256sum "$WORK/back.zip" | cut -d' ' -f1)
[ "$GOT_SHA" = "$LOCAL_SHA" ] || die "downloaded bytes differ (sha256 $GOT_SHA)"
ok "round trip identical"

step "Security scan"
code=$(curl -sS -o "$WORK/scan" -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"priority":"high"}' "$URL/api/v1/scanning/artifacts/$ART_ID/scan")
case "$code" in
  2*|409) ok "scan started (HTTP $code)" ;;  # 409: the upload already queued one
  *) die "start scan -> HTTP $code: $(head -c 300 "$WORK/scan")" ;;
esac
deadline=$(( $(date +%s) + SCAN_TIMEOUT ))
status=""
while [ "$(date +%s)" -lt "$deadline" ]; do
  res=$(curl -sS -H "Authorization: Bearer $TOKEN" "$URL/api/v1/scanning/artifacts/$ART_ID/results" || true)
  status=$(jq -r '.status // empty' <<<"$res" 2>/dev/null || true)
  case "$status" in completed|failed|error) break ;; esac
  sleep 5
done
case "$status" in
  completed)
    ok "scan completed"
    jq '{status, critical: .results.vulnerability_results.critical, high: .results.vulnerability_results.high,
         medium: .results.vulnerability_results.medium, low: .results.vulnerability_results.low,
         policy: (.policy_evaluation.decision // .policy_decision // null)}' <<<"$res" ;;
  "") die "no scan result within ${SCAN_TIMEOUT}s" ;;
  *) die "scan ended with status $status: $(jq -c '.error // .results.errors // .' <<<"$res" | head -c 400)" ;;
esac

step "Replication"
nodes=$(api GET /api/v1/settings/replication/nodes | jq 'if type == "object" then .nodes else . end // []')
count=$(jq length <<<"$nodes")
if [ "$count" -ge "$MIN_NODES" ]; then
  ok "$count storage nodes registered:"
  jq -r '.[] | "     \(.node_name)  \(.node_path)  active=\(.is_active)  healthy=\(.is_healthy)"' <<<"$nodes"
else
  die "expected $MIN_NODES registered storage nodes, found $count (see the replication log lines in the api container)"
fi

printf '\nAll checks passed. Repository %s, artifact %s.\n' "$REPO_ID" "$ART_ID"
