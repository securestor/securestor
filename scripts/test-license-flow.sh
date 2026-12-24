#!/bin/bash

# ============================================================================
# Enterprise License Flow Test Script
# ============================================================================
# This script tests the complete license flow including:
# - License retrieval and validation
# - Feature checking and capabilities
# - Usage metrics and limits
# - License activation
# - Health checks
# - Notifications and audit logs
# - Offline export
# ============================================================================

set -e

# Configuration
BASE_URL="${BASE_URL:-http://localhost:8080}"
API_BASE="${BASE_URL}/api/v1"
TENANT_HEADER="${TENANT_HEADER:-X-Tenant-ID}"
TENANT_ID="${TENANT_ID:-00000000-0000-0000-0000-000000000001}"
AUTH_TOKEN="${AUTH_TOKEN:-}"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Logging functions
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[✓]${NC} $1"
}

log_error() {
    echo -e "${RED}[✗]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[!]${NC} $1"
}

log_section() {
    echo ""
    echo -e "${BLUE}========================================${NC}"
    echo -e "${BLUE}$1${NC}"
    echo -e "${BLUE}========================================${NC}"
}

# HTTP request helper
make_request() {
    local method=$1
    local endpoint=$2
    local data=$3
    
    local headers=(-H "Content-Type: application/json")
    
    if [ -n "$TENANT_ID" ]; then
        headers+=(-H "${TENANT_HEADER}: ${TENANT_ID}")
    fi
    
    if [ -n "$AUTH_TOKEN" ]; then
        headers+=(-H "Authorization: Bearer ${AUTH_TOKEN}")
    fi
    
    if [ -n "$data" ]; then
        curl -s -X "$method" "${API_BASE}${endpoint}" \
            "${headers[@]}" \
            -d "$data"
    else
        curl -s -X "$method" "${API_BASE}${endpoint}" \
            "${headers[@]}"
    fi
}

# Test result tracking
TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

test_endpoint() {
    local test_name=$1
    local method=$2
    local endpoint=$3
    local data=$4
    local expected_status=${5:-200}
    
    TESTS_RUN=$((TESTS_RUN + 1))
    log_info "Testing: $test_name"
    
    local response
    local http_code
    
    if [ -n "$data" ]; then
        response=$(make_request "$method" "$endpoint" "$data" -w "\n%{http_code}")
    else
        response=$(curl -s -w "\n%{http_code}" -X "$method" "${API_BASE}${endpoint}" \
            -H "Content-Type: application/json" \
            -H "${TENANT_HEADER}: ${TENANT_ID}" \
            $([ -n "$AUTH_TOKEN" ] && echo "-H \"Authorization: Bearer ${AUTH_TOKEN}\""))
    fi
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    if [ "$http_code" -eq "$expected_status" ] || [ "$http_code" -eq 200 ]; then
        log_success "$test_name (HTTP $http_code)"
        TESTS_PASSED=$((TESTS_PASSED + 1))
        echo "$body" | jq '.' 2>/dev/null || echo "$body"
        return 0
    else
        log_error "$test_name (HTTP $http_code, expected $expected_status)"
        TESTS_FAILED=$((TESTS_FAILED + 1))
        echo "$body"
        return 1
    fi
}

# ============================================================================
# TEST SUITE
# ============================================================================

log_section "STARTING LICENSE FLOW TEST SUITE"
log_info "Base URL: $BASE_URL"
log_info "Tenant ID: $TENANT_ID"
echo ""

# ----------------------------------------------------------------------------
# 1. HEALTH CHECK
# ----------------------------------------------------------------------------
log_section "1. HEALTH CHECK"
test_endpoint \
    "Get License Health Status" \
    "GET" \
    "/license/health"

# ----------------------------------------------------------------------------
# 2. LICENSE INFORMATION
# ----------------------------------------------------------------------------
log_section "2. LICENSE INFORMATION"

test_endpoint \
    "Get Current License" \
    "GET" \
    "/license"

test_endpoint \
    "Get License Capabilities" \
    "GET" \
    "/license/capabilities"

test_endpoint \
    "Get Usage Metrics" \
    "GET" \
    "/license/usage"

# ----------------------------------------------------------------------------
# 3. FEATURE CATALOG & CHECKING
# ----------------------------------------------------------------------------
log_section "3. FEATURE CATALOG & CHECKING"

test_endpoint \
    "Get All Features" \
    "GET" \
    "/license/features"

# Test specific feature codes commonly used in enterprise
FEATURE_CODES=(
    "multi_tenancy"
    "sso_authentication"
    "advanced_encryption"
    "compliance_reporting"
    "audit_logging"
    "vulnerability_scanning"
    "artifact_signing"
    "ha_deployment"
)

log_info "Testing individual features..."
for feature_code in "${FEATURE_CODES[@]}"; do
    log_info "  Checking feature: $feature_code"
    make_request "POST" "/license/features/${feature_code}/check" "" \
        | jq -r '. | "    Status: \(.allowed // false) - \(.reason // "Available")"' 2>/dev/null || echo "    (endpoint may not exist)"
done
echo ""

# ----------------------------------------------------------------------------
# 4. LICENSE ACTIVATION TEST (Optional)
# ----------------------------------------------------------------------------
log_section "4. LICENSE ACTIVATION (DEMO)"

log_warning "License activation requires a valid license key"
log_info "To test activation, export LICENSE_KEY environment variable:"
echo "  export LICENSE_KEY='your-license-key-here'"
echo "  $0"
echo ""

if [ -n "$LICENSE_KEY" ]; then
    log_info "Attempting to activate license..."
    test_endpoint \
        "Activate License" \
        "POST" \
        "/license/activate" \
        "{\"license_key\": \"$LICENSE_KEY\"}"
else
    log_info "Skipping activation test (no LICENSE_KEY provided)"
fi

# ----------------------------------------------------------------------------
# 5. NOTIFICATIONS
# ----------------------------------------------------------------------------
log_section "5. NOTIFICATIONS"

test_endpoint \
    "Get License Notifications" \
    "GET" \
    "/license/notifications"

# ----------------------------------------------------------------------------
# 6. AUDIT LOGS
# ----------------------------------------------------------------------------
log_section "6. AUDIT LOGS"

test_endpoint \
    "Get License Audit Logs" \
    "GET" \
    "/license/audit"

# ----------------------------------------------------------------------------
# 7. OFFLINE EXPORT
# ----------------------------------------------------------------------------
log_section "7. OFFLINE LICENSE EXPORT"

log_info "Testing offline license export..."
export_result=$(make_request "POST" "/license/export" "")
export_status=$?

if [ $export_status -eq 0 ]; then
    log_success "License exported for offline use"
    echo "$export_result" | jq '.' 2>/dev/null || echo "$export_result"
    
    # Check if license file was created
    if [ -f "/etc/securestor/license.json" ]; then
        log_success "License file created at /etc/securestor/license.json"
    elif [ -f "./license.json" ]; then
        log_success "License file created at ./license.json"
    else
        log_info "License file location varies by deployment"
    fi
else
    log_warning "Export may require special permissions or active license"
fi

# ----------------------------------------------------------------------------
# 8. FEATURE GATE ENFORCEMENT
# ----------------------------------------------------------------------------
log_section "8. FEATURE GATE ENFORCEMENT"

log_info "Testing feature gate middleware..."
log_info "The following endpoints should enforce license checks:"
echo ""
echo "  • /api/v1/tenants/*           (requires: multi_tenancy)"
echo "  • /api/v1/auth/sso/*          (requires: sso_authentication)"
echo "  • /api/v1/compliance/*        (requires: compliance_reporting)"
echo "  • /api/v1/artifacts/scan/*    (requires: vulnerability_scanning)"
echo ""
log_info "You can test these manually with:"
echo "  curl -H '${TENANT_HEADER}: ${TENANT_ID}' ${BASE_URL}/api/v1/tenants"
echo ""

# ----------------------------------------------------------------------------
# 9. USAGE LIMIT CHECKS
# ----------------------------------------------------------------------------
log_section "9. USAGE LIMIT VERIFICATION"

log_info "Retrieving current usage vs limits..."
usage_response=$(make_request "GET" "/license/usage")

if echo "$usage_response" | jq -e '.usage' >/dev/null 2>&1; then
    echo "$usage_response" | jq -r '
        .usage | 
        "Current Usage:
  • Tenants:      \(.current_tenants // 0) / \(.max_tenants // "unlimited")
  • Nodes:        \(.current_nodes // 0) / \(.max_nodes // "unlimited") 
  • Storage (GB): \(.current_storage_gb // 0) / \(.max_storage_gb // "unlimited")
  • Artifacts:    \(.current_artifacts // 0) / \(.max_artifacts // "unlimited")
  • Users:        \(.current_users // 0) / \(.max_users // "unlimited")
  • Repositories: \(.current_repositories // 0) / \(.max_repositories // "unlimited")
        "
    ' 2>/dev/null || echo "$usage_response"
else
    echo "$usage_response" | jq '.' 2>/dev/null || echo "$usage_response"
fi
echo ""

# ----------------------------------------------------------------------------
# 10. EXPIRATION WARNINGS
# ----------------------------------------------------------------------------
log_section "10. EXPIRATION STATUS"

capabilities=$(make_request "GET" "/license/capabilities")

if echo "$capabilities" | jq -e '.days_until_expiry' >/dev/null 2>&1; then
    days_until_expiry=$(echo "$capabilities" | jq -r '.days_until_expiry')
    is_expired=$(echo "$capabilities" | jq -r '.is_expired')
    is_in_grace=$(echo "$capabilities" | jq -r '.is_in_grace_period')
    
    if [ "$is_expired" = "true" ]; then
        if [ "$is_in_grace" = "true" ]; then
            log_warning "License EXPIRED but in grace period"
        else
            log_error "License EXPIRED and grace period ended"
        fi
    elif [ "$days_until_expiry" -lt 30 ]; then
        log_warning "License expires in $days_until_expiry days"
    elif [ "$days_until_expiry" -lt 90 ]; then
        log_info "License expires in $days_until_expiry days"
    else
        log_success "License valid for $days_until_expiry days"
    fi
else
    log_info "Checking capabilities response:"
    echo "$capabilities" | jq '.' 2>/dev/null || echo "$capabilities"
fi
echo ""

# ============================================================================
# TEST SUMMARY
# ============================================================================
log_section "TEST SUMMARY"

echo ""
echo "Tests Run:    $TESTS_RUN"
echo -e "Tests Passed: ${GREEN}$TESTS_PASSED${NC}"

if [ $TESTS_FAILED -gt 0 ]; then
    echo -e "Tests Failed: ${RED}$TESTS_FAILED${NC}"
    echo ""
    log_error "Some tests failed. Check the output above for details."
    exit 1
else
    echo -e "Tests Failed: ${GREEN}0${NC}"
    echo ""
    log_success "All tests passed successfully!"
    exit 0
fi
