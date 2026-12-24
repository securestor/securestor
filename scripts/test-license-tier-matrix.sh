#!/bin/bash

set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost}"
API_AUTH_LOGIN="${API_AUTH_LOGIN:-$BASE_URL/api/auth/login}"
API_BASE="${API_BASE:-$BASE_URL/api/v1}"
TENANT_HEADER="${TENANT_HEADER:-X-Tenant-ID}"

USERNAME="${USERNAME:-admin}"
PASSWORD="${PASSWORD:-admin123}"
SELECTED_TIER="${1:-all}"

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

pass_count=0
fail_count=0

log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_pass() { echo -e "${GREEN}[PASS]${NC} $1"; pass_count=$((pass_count + 1)); }
log_fail() { echo -e "${RED}[FAIL]${NC} $1"; fail_count=$((fail_count + 1)); }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }

if [[ "$SELECTED_TIER" != "all" && "$SELECTED_TIER" != "professional" && "$SELECTED_TIER" != "enterprise" && "$SELECTED_TIER" != "ultimate" ]]; then
  echo "Usage: $0 [all|professional|enterprise|ultimate]"
  exit 1
fi

echo ""
echo "========================================================"
echo "License Tier Matrix Validation"
echo "========================================================"
log_info "BASE_URL=$BASE_URL"
log_info "Selected tier: $SELECTED_TIER"

log_info "Authenticating test user..."
AUTH_JSON=$(curl -s -X POST "$API_AUTH_LOGIN" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}")

TOKEN=$(echo "$AUTH_JSON" | jq -r '.token // empty')
TENANT_ID=$(echo "$AUTH_JSON" | jq -r '.user.tenant_id // empty')

if [[ -z "$TOKEN" || -z "$TENANT_ID" ]]; then
  log_fail "Authentication failed. Check USERNAME/PASSWORD or login endpoint."
  echo "$AUTH_JSON"
  exit 1
fi

log_pass "Authenticated as $USERNAME"

call_api() {
  local method=$1
  local path=$2
  local data=${3:-}

  if [[ -n "$data" ]]; then
    curl -s -X "$method" "${API_BASE}${path}" \
      -H 'Content-Type: application/json' \
      -H "Authorization: Bearer $TOKEN" \
      -H "${TENANT_HEADER}: ${TENANT_ID}" \
      -d "$data"
  else
    curl -s -X "$method" "${API_BASE}${path}" \
      -H 'Content-Type: application/json' \
      -H "Authorization: Bearer $TOKEN" \
      -H "${TENANT_HEADER}: ${TENANT_ID}"
  fi
}

validate_feature() {
  local feature_code=$1
  local expected_allowed=$2
  local tier_name=$3

  local resp
  local allowed
  resp=$(call_api POST "/license/features/${feature_code}/check")
  allowed=$(echo "$resp" | jq -r '.allowed // false')

  if [[ "$allowed" == "$expected_allowed" ]]; then
    log_pass "[$tier_name] feature '$feature_code' allowed=$allowed"
  else
    log_fail "[$tier_name] feature '$feature_code' expected=$expected_allowed actual=$allowed"
    echo "       response: $resp"
  fi
}

run_tier_suite() {
  local tier_name=$1
  local expected_tier=$2
  local license_key=$3
  local required=$4

  if [[ -z "$license_key" ]]; then
    if [[ "$required" == "true" ]]; then
      env_name=$(echo "$tier_name" | tr '[:lower:]' '[:upper:]')
      log_fail "Cannot test $tier_name: key not provided. Export LICENSE_KEY_${env_name}"
    else
      log_warn "Skipping $tier_name: key not provided"
    fi
    return 0
  fi

  echo ""
  echo "--- Testing $tier_name ---"

  activation_resp=$(call_api POST "/license/activate" "{\"license_key\":\"$license_key\"}")
  if echo "$activation_resp" | jq -e '.error' >/dev/null 2>&1; then
    log_fail "[$tier_name] activation failed"
    echo "       $activation_resp"
    return 0
  fi
  log_pass "[$tier_name] license activated"

  capabilities_resp=$(call_api GET "/license/capabilities")
  current_tier=$(echo "$capabilities_resp" | jq -r '.feature_tier // "unknown"')
  is_active=$(echo "$capabilities_resp" | jq -r '.is_active // false')

  if [[ "$current_tier" == "$expected_tier" && "$is_active" == "true" ]]; then
    log_pass "[$tier_name] capabilities tier=$current_tier active=$is_active"
  else
    log_fail "[$tier_name] capabilities mismatch tier=$current_tier active=$is_active"
  fi

  case "$tier_name" in
    professional)
      validate_feature "artifact_signing" "true" "$tier_name"
      validate_feature "external_kms" "false" "$tier_name"
      validate_feature "evidence_export" "false" "$tier_name"
      ;;
    enterprise)
      validate_feature "artifact_signing" "true" "$tier_name"
      validate_feature "external_kms" "true" "$tier_name"
      validate_feature "compliance_reports" "true" "$tier_name"
      validate_feature "evidence_export" "false" "$tier_name"
      ;;
    ultimate)
      validate_feature "artifact_signing" "true" "$tier_name"
      validate_feature "external_kms" "true" "$tier_name"
      validate_feature "compliance_reports" "true" "$tier_name"
      validate_feature "evidence_export" "true" "$tier_name"
      validate_feature "air_gapped_mode" "true" "$tier_name"
      ;;
  esac

  log_info "[$tier_name] running UI gate validator"
  AUTH_TOKEN="$TOKEN" TENANT_ID="$TENANT_ID" BASE_URL="$BASE_URL" ./scripts/test-ui-feature-gates.sh >/tmp/ui-gates-${tier_name}.log 2>&1 || true
  if grep -qE "Fail:.*0" /tmp/ui-gates-${tier_name}.log; then
    log_pass "[$tier_name] UI gate validation passed"
  else
    log_fail "[$tier_name] UI gate validation failed"
    tail -n 20 /tmp/ui-gates-${tier_name}.log || true
  fi
}

should_run_tier() {
  local tier_name=$1
  if [[ "$SELECTED_TIER" == "all" || "$SELECTED_TIER" == "$tier_name" ]]; then
    return 0
  fi
  return 1
}

tier_required() {
  local tier_name=$1
  if [[ "$SELECTED_TIER" == "$tier_name" ]]; then
    echo "true"
  else
    echo "false"
  fi
}

# Provide keys via environment variables:
# LICENSE_KEY_PROFESSIONAL
# LICENSE_KEY_ENTERPRISE
# LICENSE_KEY_ULTIMATE
if should_run_tier "professional"; then
  run_tier_suite "professional" "professional" "${LICENSE_KEY_PROFESSIONAL:-}" "$(tier_required professional)"
fi
if should_run_tier "enterprise"; then
  run_tier_suite "enterprise" "enterprise" "${LICENSE_KEY_ENTERPRISE:-}" "$(tier_required enterprise)"
fi
if should_run_tier "ultimate"; then
  run_tier_suite "ultimate" "ultimate" "${LICENSE_KEY_ULTIMATE:-}" "$(tier_required ultimate)"
fi

echo ""
echo "========================================================"
echo "Summary"
echo "========================================================"
echo -e "Pass: ${GREEN}${pass_count}${NC}"
echo -e "Fail: ${RED}${fail_count}${NC}"

if [[ "$fail_count" -gt 0 ]]; then
  exit 1
fi
