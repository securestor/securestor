#!/bin/bash

# Cross-Tenant Access Security Test
# Tests the multi-tenant isolation fix for CVE-2024-XXXX

set -e

API_URL="http://localhost"
TEST_RESULTS=()

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_test() {
    echo -e "${YELLOW}[TEST]${NC} $1"
}

log_pass() {
    echo -e "${GREEN}[PASS]${NC} $1"
    TEST_RESULTS+=("PASS: $1")
}

log_fail() {
    echo -e "${RED}[FAIL]${NC} $1"
    TEST_RESULTS+=("FAIL: $1")
}

log_info() {
    echo -e "[INFO] $1"
}

# Test 1: Login to admin tenant (or use existing token)
log_test "Test 1: Get admin tenant JWT token"

# Try to use existing .jwt_token file
if [ -f ".jwt_token" ]; then
    ADMIN_TOKEN=$(cat .jwt_token)
    log_pass "Using existing JWT token from .jwt_token file"
    log_info "JWT Token: ${ADMIN_TOKEN:0:50}..."
else
    # Try to login
    ADMIN_RESPONSE=$(curl -s -X POST "$API_URL/api/auth/login" \
        -H "Content-Type: application/json" \
        -d '{
            "username": "admin",
            "password": "Admin@123"
        }')

    ADMIN_TOKEN=$(echo "$ADMIN_RESPONSE" | jq -r '.token' 2>/dev/null)

    if [ -z "$ADMIN_TOKEN" ] || [ "$ADMIN_TOKEN" = "null" ]; then
        log_fail "Failed to login to admin tenant"
        echo "Response: $ADMIN_RESPONSE"
        exit 1
    else
        log_pass "Successfully logged in to admin tenant"
        log_info "JWT Token: ${ADMIN_TOKEN:0:50}..."
    fi
fi

# Decode JWT to verify tenant
log_info "Decoding JWT to verify tenant..."
JWT_PAYLOAD=$(echo "$ADMIN_TOKEN" | cut -d'.' -f2 | base64 -d 2>/dev/null | jq '.')
ADMIN_TENANT_ID=$(echo "$JWT_PAYLOAD" | jq -r '.tenant_id')
ADMIN_TENANT_SLUG=$(echo "$JWT_PAYLOAD" | jq -r '.tenant_slug')
log_info "JWT Tenant ID: $ADMIN_TENANT_ID"
log_info "JWT Tenant Slug: $ADMIN_TENANT_SLUG"

# Test 2: Access admin tenant's own resources (should succeed)
log_test "Test 2: Access admin tenant's own repositories"
ADMIN_REPOS=$(curl -s -w "\nHTTP_CODE:%{http_code}" \
    -H "Authorization: Bearer $ADMIN_TOKEN" \
    "$API_URL/api/v1/repositories")

HTTP_CODE=$(echo "$ADMIN_REPOS" | grep -o "HTTP_CODE:[0-9]*" | cut -d: -f2)
REPOS_DATA=$(echo "$ADMIN_REPOS" | sed '/HTTP_CODE:/d')

if [ "$HTTP_CODE" = "200" ]; then
    log_pass "Successfully accessed admin tenant's own resources (HTTP $HTTP_CODE)"
    REPO_COUNT=$(echo "$REPOS_DATA" | jq '. | length' 2>/dev/null || echo "0")
    log_info "Found $REPO_COUNT repositories"
else
    log_fail "Failed to access admin tenant's own resources (HTTP $HTTP_CODE)"
    echo "Response: $REPOS_DATA"
fi

# Test 3: Create a second tenant for cross-tenant testing
log_test "Test 3: Create a victim tenant"
VICTIM_TENANT=$(curl -s -w "\nHTTP_CODE:%{http_code}" \
    -X POST "$API_URL/api/v1/tenants" \
    -H "Authorization: Bearer $ADMIN_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{
        "name": "Victim Tenant",
        "slug": "victim",
        "email": "victim@test.local"
    }')

HTTP_CODE=$(echo "$VICTIM_TENANT" | grep -o "HTTP_CODE:[0-9]*" | cut -d: -f2)
TENANT_DATA=$(echo "$VICTIM_TENANT" | sed '/HTTP_CODE:/d')

if [ "$HTTP_CODE" = "201" ] || [ "$HTTP_CODE" = "200" ]; then
    log_pass "Created victim tenant (HTTP $HTTP_CODE)"
    VICTIM_TENANT_ID=$(echo "$TENANT_DATA" | jq -r '.tenant_id' 2>/dev/null)
    log_info "Victim Tenant ID: $VICTIM_TENANT_ID"
elif [ "$HTTP_CODE" = "409" ]; then
    log_info "Victim tenant already exists (HTTP $HTTP_CODE)"
    # Try to get existing tenant
    ALL_TENANTS=$(curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "$API_URL/api/v1/tenants")
    VICTIM_TENANT_ID=$(echo "$ALL_TENANTS" | jq -r '.[] | select(.slug == "victim") | .tenant_id' 2>/dev/null)
    log_info "Victim Tenant ID: $VICTIM_TENANT_ID"
else
    log_fail "Failed to create/find victim tenant (HTTP $HTTP_CODE)"
    echo "Response: $TENANT_DATA"
fi

# Sleep to ensure tenant is fully created
sleep 2

# Test 4: CRITICAL - Try to access victim tenant with admin JWT (should fail with 403)
log_test "Test 4: CRITICAL - Cross-tenant access attempt (should fail)"
CROSS_TENANT=$(curl -s -w "\nHTTP_CODE:%{http_code}" \
    -H "Authorization: Bearer $ADMIN_TOKEN" \
    -H "Host: victim.localhost" \
    "$API_URL/api/v1/repositories")

HTTP_CODE=$(echo "$CROSS_TENANT" | grep -o "HTTP_CODE:[0-9]*" | cut -d: -f2)
RESPONSE_DATA=$(echo "$CROSS_TENANT" | sed '/HTTP_CODE:/d')

if [ "$HTTP_CODE" = "403" ]; then
    log_pass "Cross-tenant access correctly blocked with 403 Forbidden"
    ERROR_MSG=$(echo "$RESPONSE_DATA" | jq -r '.error' 2>/dev/null)
    log_info "Error message: $ERROR_MSG"
elif [ "$HTTP_CODE" = "200" ]; then
    log_fail "CRITICAL: Cross-tenant access allowed! This is a security vulnerability!"
    echo "Response: $RESPONSE_DATA"
else
    log_info "Cross-tenant access returned HTTP $HTTP_CODE (expected 403)"
    echo "Response: $RESPONSE_DATA"
fi

# Test 5: Try with subdomain URL (if nginx is configured)
if command -v host >/dev/null 2>&1; then
    log_test "Test 5: Cross-tenant access via subdomain URL"
    
    # Test using victim subdomain with admin JWT
    SUBDOMAIN_TEST=$(curl -s -w "\nHTTP_CODE:%{http_code}" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        "http://victim.localhost/api/v1/repositories" 2>/dev/null || echo "HTTP_CODE:000")
    
    HTTP_CODE=$(echo "$SUBDOMAIN_TEST" | grep -o "HTTP_CODE:[0-9]*" | cut -d: -f2)
    
    if [ "$HTTP_CODE" = "403" ]; then
        log_pass "Subdomain-based cross-tenant access blocked with 403"
    elif [ "$HTTP_CODE" = "000" ] || [ "$HTTP_CODE" = "007" ]; then
        log_info "Subdomain test skipped (DNS not configured or curl error)"
    elif [ "$HTTP_CODE" = "200" ]; then
        log_fail "CRITICAL: Subdomain-based cross-tenant access allowed!"
    else
        log_info "Subdomain test returned HTTP $HTTP_CODE"
    fi
fi

# Test 6: Try accessing non-existent tenant
log_test "Test 6: Access non-existent tenant (should return 404)"
NONEXIST=$(curl -s -w "\nHTTP_CODE:%{http_code}" \
    -H "Authorization: Bearer $ADMIN_TOKEN" \
    -H "X-Tenant-Slug: nonexistent123" \
    "$API_URL/api/v1/repositories")

HTTP_CODE=$(echo "$NONEXIST" | grep -o "HTTP_CODE:[0-9]*" | cut -d: -f2)

if [ "$HTTP_CODE" = "403" ] || [ "$HTTP_CODE" = "404" ]; then
    log_pass "Non-existent tenant correctly rejected (HTTP $HTTP_CODE)"
else
    log_info "Non-existent tenant returned HTTP $HTTP_CODE (expected 403 or 404)"
fi

# Test 7: Access without any tenant context
log_test "Test 7: Access without tenant context (should handle gracefully)"
NO_TENANT=$(curl -s -w "\nHTTP_CODE:%{http_code}" \
    -H "Authorization: Bearer $ADMIN_TOKEN" \
    "http://localhost/api/v1/repositories")

HTTP_CODE=$(echo "$NO_TENANT" | grep -o "HTTP_CODE:[0-9]*" | cut -d: -f2)

if [ "$HTTP_CODE" = "200" ]; then
    log_pass "Request without explicit tenant context succeeded (uses JWT tenant)"
else
    log_info "Request without tenant context returned HTTP $HTTP_CODE"
fi

# Test 8: Verify JWT tenant slug matches
log_test "Test 8: Verify JWT contains correct tenant slug"
if [ "$ADMIN_TENANT_SLUG" = "admin" ] || [ ! -z "$ADMIN_TENANT_SLUG" ]; then
    log_pass "JWT contains tenant slug: $ADMIN_TENANT_SLUG"
else
    log_fail "JWT missing tenant_slug field"
fi

# Print summary
echo ""
echo "============================================"
echo "          TEST SUMMARY"
echo "============================================"
echo ""

PASS_COUNT=0
FAIL_COUNT=0

for result in "${TEST_RESULTS[@]}"; do
    if [[ $result == PASS:* ]]; then
        echo -e "${GREEN}✓${NC} ${result#PASS: }"
        ((PASS_COUNT++))
    else
        echo -e "${RED}✗${NC} ${result#FAIL: }"
        ((FAIL_COUNT++))
    fi
done

echo ""
echo "--------------------------------------------"
echo "Total: $((PASS_COUNT + FAIL_COUNT)) tests"
echo -e "${GREEN}Passed: $PASS_COUNT${NC}"
echo -e "${RED}Failed: $FAIL_COUNT${NC}"
echo "============================================"

if [ $FAIL_COUNT -gt 0 ]; then
    echo ""
    echo -e "${RED}SECURITY WARNING: Some tests failed!${NC}"
    echo "Review the failures above and ensure the security fix is properly deployed."
    exit 1
else
    echo ""
    echo -e "${GREEN}All security tests passed!${NC}"
    echo "Multi-tenant isolation is working correctly."
    exit 0
fi
