#!/bin/bash

set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost}"
API_BASE="${API_BASE:-$BASE_URL/api/v1}"
AUTH_TOKEN="${AUTH_TOKEN:-}"
TENANT_HEADER="${TENANT_HEADER:-X-Tenant-ID}"
TENANT_ID="${TENANT_ID:-00000000-0000-0000-0000-000000000001}"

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

auth_headers=(-H "Content-Type: application/json" -H "${TENANT_HEADER}: ${TENANT_ID}")
if [[ -n "$AUTH_TOKEN" ]]; then
  auth_headers+=(-H "Authorization: Bearer ${AUTH_TOKEN}")
fi

TABS=(
  "enterprise-air-gapped"
  "enterprise-kms"
  "enterprise-encryption"
  "enterprise-signing"
  "enterprise-scim"
  "enterprise-erasure"
  "enterprise-sovereign"
  "enterprise-compliance"
  "enterprise-evidence"
)

FEATURE_CODES=(
  "air_gapped_mode"
  "external_kms"
  "encryption_policies"
  "artifact_signing"
  "scim_provisioning"
  "data_erasure"
  "federation"
  "compliance_reports"
  "evidence_export"
)

REQUIRED_TIERS=(
  "ultimate"
  "enterprise"
  "enterprise"
  "professional"
  "enterprise"
  "enterprise"
  "ultimate"
  "enterprise"
  "ultimate"
)

UNAVAILABLE_BEHAVIOR=(
  "hidden"
  "hidden"
  "hidden"
  "hidden"
  "hidden"
  "hidden"
  "hidden"
  "hidden"
  "hidden"
)

echo ""
echo "========================================================"
echo "Enterprise UI Feature Gate Validation"
echo "========================================================"
log_info "BASE_URL=$BASE_URL"

log_info "Checking frontend availability..."
frontend_code=$(curl -s -o /tmp/securestor_ui_home.html -w "%{http_code}" "$BASE_URL" || true)
if [[ "$frontend_code" == "200" ]]; then
  log_pass "Frontend reachable at $BASE_URL"
else
  log_fail "Frontend not reachable (HTTP $frontend_code)"
fi

log_info "Fetching license capabilities..."
capabilities_response=$(curl -s -w "\n%{http_code}" "${auth_headers[@]}" "${API_BASE}/license/capabilities" || true)
capabilities_code=$(echo "$capabilities_response" | tail -n1)
capabilities_json=$(echo "$capabilities_response" | sed '$d')

if [[ "$capabilities_code" != "200" ]]; then
  log_fail "Could not fetch capabilities (HTTP $capabilities_code)"
  echo "$capabilities_json"
  if [[ "$capabilities_code" == "401" ]]; then
    echo ""
    log_warn "Set AUTH_TOKEN and retry for authenticated enterprise UI gate validation."
    echo "Example:"
    echo "  AUTH_TOKEN=\"<jwt-token>\" BASE_URL=$BASE_URL ./scripts/test-ui-feature-gates.sh"
    exit 2
  fi
  exit 1
fi

log_pass "Capabilities endpoint returned HTTP 200"

current_tier=$(echo "$capabilities_json" | jq -r '.feature_tier // "unknown"' 2>/dev/null || echo "unknown")
is_active=$(echo "$capabilities_json" | jq -r '.is_active // false' 2>/dev/null || echo "false")
log_info "Current tier: $current_tier | Active: $is_active"

echo ""
echo "Expected UI behavior by tab:"

for i in "${!TABS[@]}"; do
  tab="${TABS[$i]}"
  feature_code="${FEATURE_CODES[$i]}"
  tier="${REQUIRED_TIERS[$i]}"
  behavior="${UNAVAILABLE_BEHAVIOR[$i]}"

  available=$(echo "$capabilities_json" | jq -r --arg f "$feature_code" '.available_features[$f] // false' 2>/dev/null || echo "false")

  if [[ "$available" == "true" ]]; then
    log_pass "$tab: ENABLED (feature=$feature_code, tier>=$tier)"
  else
    behavior_label=$(echo "$behavior" | tr '[:lower:]' '[:upper:]')
    log_warn "$tab: ${behavior_label} (requires $tier, feature=$feature_code)"
  fi

  check_response=$(curl -s -w "\n%{http_code}" -X POST "${auth_headers[@]}" "${API_BASE}/license/features/${feature_code}/check" || true)
  check_code=$(echo "$check_response" | tail -n1)
  check_json=$(echo "$check_response" | sed '$d')

  if [[ "$check_code" == "200" ]]; then
    allowed=$(echo "$check_json" | jq -r '.allowed // false' 2>/dev/null || echo "false")
    if [[ "$allowed" == "$available" ]]; then
      log_pass "$tab check consistent with capabilities"
    else
      log_fail "$tab mismatch: capabilities=$available, check=$allowed"
    fi
  else
    log_fail "$tab feature check endpoint failed (HTTP $check_code)"
  fi
done

echo ""
echo "Manual UI verification steps:"
echo "1) Open $BASE_URL and login as the test user."
echo "2) In sidebar > Enterprise Features, verify unavailable items are hidden."
echo "3) Verify only enabled items are visible and load corresponding screens."
echo "4) Open Platform Admin > License, Paid features, and compare with script output above."

echo ""
echo "========================================================"
echo "Summary"
echo "========================================================"
echo -e "Pass: ${GREEN}${pass_count}${NC}"
echo -e "Fail: ${RED}${fail_count}${NC}"

if [[ "$fail_count" -gt 0 ]]; then
  exit 1
fi
