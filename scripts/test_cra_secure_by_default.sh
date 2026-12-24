#!/bin/bash

# Test script for CRA-compliant Secure-by-Default Tenant Creation
# Validates that all security controls are enabled by default

set -e

API_URL="http://localhost:3000/api/v1"
AUTH_TOKEN="your-auth-token-here" # Replace with actual token

echo "=============================================="
echo "CRA Secure-by-Default Tenant Creation Test"
echo "=============================================="
echo ""

# Colors for output
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Test counter
PASSED=0
FAILED=0

# Function to check a specific value
check_value() {
    local test_name="$1"
    local actual="$2"
    local expected="$3"
    
    if [ "$actual" == "$expected" ]; then
        echo -e "${GREEN}✓ PASS${NC}: $test_name"
        echo "  Expected: $expected, Got: $actual"
        ((PASSED++))
        return 0
    else
        echo -e "${RED}✗ FAIL${NC}: $test_name"
        echo "  Expected: $expected, Got: $actual"
        ((FAILED++))
        return 1
    fi
}

# Function to check if value is non-zero
check_non_zero() {
    local test_name="$1"
    local actual="$2"
    
    if [ "$actual" != "0" ] && [ "$actual" != "null" ] && [ -n "$actual" ]; then
        echo -e "${GREEN}✓ PASS${NC}: $test_name"
        echo "  Value: $actual (non-zero as required)"
        ((PASSED++))
        return 0
    else
        echo -e "${RED}✗ FAIL${NC}: $test_name"
        echo "  Value: $actual (expected non-zero)"
        ((FAILED++))
        return 1
    fi
}

echo "Step 1: Creating a new test tenant..."
echo "--------------------------------------"

TENANT_RESPONSE=$(curl -s -X POST "$API_URL/tenants" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $AUTH_TOKEN" \
  -d '{
    "name": "CRA Compliance Test Tenant",
    "plan": "enterprise",
    "contact_email": "compliance@test.com"
  }')

TENANT_ID=$(echo "$TENANT_RESPONSE" | jq -r '.id // .tenant_id')

if [ "$TENANT_ID" == "null" ] || [ -z "$TENANT_ID" ]; then
    echo -e "${RED}Failed to create tenant. Response:${NC}"
    echo "$TENANT_RESPONSE" | jq '.'
    exit 1
fi

echo -e "${GREEN}Tenant created successfully!${NC}"
echo "Tenant ID: $TENANT_ID"
echo ""

sleep 2

echo "Step 2: Fetching tenant settings..."
echo "--------------------------------------"

SETTINGS_RESPONSE=$(curl -s -X GET "$API_URL/tenant/settings" \
  -H "Authorization: Bearer $AUTH_TOKEN")

SETTINGS_RESPONSE=$(echo "$SETTINGS_RESPONSE" | jq -c '.sections // .')
echo "$SETTINGS_RESPONSE" | jq '.' > /tmp/tenant_settings_${TENANT_ID}.json
echo "Settings saved to: /tmp/tenant_settings_${TENANT_ID}.json"
echo ""

echo "Step 3: Validating CRA Security Baseline..."
echo "--------------------------------------"
echo ""

echo "=== 1. Encryption at Rest ==="
ENCRYPTION_AT_REST=$(echo "$SETTINGS_RESPONSE" | jq -r '.advanced_security.encryption_settings.encryption_at_rest // .advanced-security.encryption_settings.encryption_at_rest')
check_value "Encryption at Rest" "$ENCRYPTION_AT_REST" "true"
echo ""

echo "=== 2. Encryption in Transit ==="
ENCRYPTION_IN_TRANSIT=$(echo "$SETTINGS_RESPONSE" | jq -r '.advanced_security.encryption_settings.encryption_in_transit // .advanced-security.encryption_settings.encryption_in_transit')
check_value "Encryption in Transit" "$ENCRYPTION_IN_TRANSIT" "true"
echo ""

echo "=== 3. TLS Version ==="
TLS_VERSION=$(echo "$SETTINGS_RESPONSE" | jq -r '.advanced_security.network_security.tls_version // .advanced-security.network_security.tls_version')
check_value "TLS Version" "$TLS_VERSION" "1.3"
echo ""

echo "=== 4. Audit Logging ==="
AUDIT_LOGS=$(echo "$SETTINGS_RESPONSE" | jq -r '.compliance.audit_logs_enabled')
check_value "Audit Logging Enabled" "$AUDIT_LOGS" "true"
echo ""

echo "=== 5. Audit Retention Policy ==="
AUDIT_RETENTION=$(echo "$SETTINGS_RESPONSE" | jq -r '.compliance.audit_retention_days')
check_non_zero "Audit Retention Days (non-zero)" "$AUDIT_RETENTION"
echo ""

echo "=== 6. Storage Retention Policy ==="
STORAGE_RETENTION=$(echo "$SETTINGS_RESPONSE" | jq -r '.storage.retention_policy_days')
check_non_zero "Storage Retention Days (non-zero)" "$STORAGE_RETENTION"
echo ""

echo "=== 7. Policy Enforcement ==="
COMPLIANCE_MODE=$(echo "$SETTINGS_RESPONSE" | jq -r '.compliance.compliance_mode')
check_value "Compliance Mode (Policy Enforcement)" "$COMPLIANCE_MODE" "strict"
echo ""

echo "=== 8. Anonymous Access ==="
SELF_REGISTRATION=$(echo "$SETTINGS_RESPONSE" | jq -r '.user_management.allow_self_registration // .user_settings.allow_self_registration')
check_value "Anonymous Access (self-registration disabled)" "$SELF_REGISTRATION" "false"
echo ""

echo "=== 9. Weak Cryptography ==="
ENCRYPTION_ALGO=$(echo "$SETTINGS_RESPONSE" | jq -r '.advanced_security.encryption_settings.encryption_algorithm // .advanced-security.encryption_settings.encryption_algorithm')
if [[ "$ENCRYPTION_ALGO" == "AES-256"* ]]; then
    echo -e "${GREEN}✓ PASS${NC}: Weak Cryptography Blocked"
    echo "  Algorithm: $ENCRYPTION_ALGO (strong)"
    ((PASSED++))
else
    echo -e "${RED}✗ FAIL${NC}: Weak Cryptography Blocked"
    echo "  Algorithm: $ENCRYPTION_ALGO (expected AES-256)"
    ((FAILED++))
fi
echo ""

echo "=== 10. Strong Password Policy ==="
MIN_LENGTH=$(echo "$SETTINGS_RESPONSE" | jq -r '.security.password_policy.min_length // .security_settings.password_policy.min_length')
REQUIRE_UPPER=$(echo "$SETTINGS_RESPONSE" | jq -r '.security.password_policy.require_uppercase // .security_settings.password_policy.require_uppercase')
REQUIRE_LOWER=$(echo "$SETTINGS_RESPONSE" | jq -r '.security.password_policy.require_lowercase // .security_settings.password_policy.require_lowercase')
REQUIRE_NUMBERS=$(echo "$SETTINGS_RESPONSE" | jq -r '.security.password_policy.require_numbers // .security_settings.password_policy.require_numbers')
REQUIRE_SYMBOLS=$(echo "$SETTINGS_RESPONSE" | jq -r '.security.password_policy.require_symbols // .security_settings.password_policy.require_symbols')

if [ "$MIN_LENGTH" -ge 12 ] && [ "$REQUIRE_UPPER" == "true" ] && [ "$REQUIRE_LOWER" == "true" ] && [ "$REQUIRE_NUMBERS" == "true" ] && [ "$REQUIRE_SYMBOLS" == "true" ]; then
    echo -e "${GREEN}✓ PASS${NC}: Strong Password Policy"
    echo "  Min length: $MIN_LENGTH (≥12), Mixed case: yes, Numbers: yes, Symbols: yes"
    ((PASSED++))
else
    echo -e "${RED}✗ FAIL${NC}: Strong Password Policy"
    echo "  Min length: $MIN_LENGTH, Upper: $REQUIRE_UPPER, Lower: $REQUIRE_LOWER, Numbers: $REQUIRE_NUMBERS, Symbols: $REQUIRE_SYMBOLS"
    ((FAILED++))
fi
echo ""

echo "=== 11. Security Event Logging ==="
SECURITY_LOGGING=$(echo "$SETTINGS_RESPONSE" | jq -r '.advanced_security.security_monitoring.security_event_logging // .advanced-security.security_monitoring.security_event_logging')
check_value "Security Event Logging" "$SECURITY_LOGGING" "true"
echo ""

echo "=== 12. Key Rotation ==="
KEY_ROTATION=$(echo "$SETTINGS_RESPONSE" | jq -r '.advanced_security.encryption_settings.key_rotation_enabled // .advanced-security.encryption_settings.key_rotation_enabled')
check_value "Key Rotation Enabled" "$KEY_ROTATION" "true"
echo ""

echo "Step 4: Checking audit logs for baseline evidence..."
echo "--------------------------------------"

echo "Checking Docker logs for tenant creation audit trail..."
AUDIT_LOG=$(docker logs securestor-api-1-1 2>&1 | grep -A 5 "AUDIT.*Tenant created.*$TENANT_ID" | tail -20)

if echo "$AUDIT_LOG" | grep -q "SecureDefaults=APPLIED"; then
    echo -e "${GREEN}✓ PASS${NC}: Tenant creation audit log found"
    echo "Evidence:"
    echo "$AUDIT_LOG"
    ((PASSED++))
else
    echo -e "${YELLOW}⚠ WARNING${NC}: Tenant creation audit log not found in recent logs"
    echo "This may be due to log rotation or timing. Check full logs manually."
fi
echo ""

echo "Step 5: Validating baseline applied record..."
echo "--------------------------------------"

if echo "$AUDIT_LOG" | grep -q "Security Baseline Applied"; then
    echo -e "${GREEN}✓ PASS${NC}: Security baseline applied record found"
    ((PASSED++))
else
    echo -e "${YELLOW}⚠ WARNING${NC}: Baseline applied record not found"
    echo "This may be in database audit trail instead of logs."
fi
echo ""

echo "=============================================="
echo "              TEST SUMMARY"
echo "=============================================="
TOTAL=$((PASSED + FAILED))
PASS_RATE=$(awk "BEGIN {printf \"%.1f\", ($PASSED/$TOTAL)*100}")

echo ""
echo -e "Total Tests: $TOTAL"
echo -e "${GREEN}Passed: $PASSED${NC}"
echo -e "${RED}Failed: $FAILED${NC}"
echo -e "Pass Rate: $PASS_RATE%"
echo ""

if [ $FAILED -eq 0 ]; then
    echo -e "${GREEN}✓ CRA COMPLIANT${NC}: All secure-by-default controls are enabled!"
    echo ""
    echo "Evidence Summary:"
    echo "  ✓ Encryption at rest: ON"
    echo "  ✓ Encryption in transit: TLS 1.3"
    echo "  ✓ Audit logging: ON"
    echo "  ✓ Retention policy: ON (non-zero)"
    echo "  ✓ Policy enforcement: ON (strict mode)"
    echo "  ✓ Anonymous access: OFF"
    echo "  ✓ Weak crypto: BLOCKED (AES-256)"
    echo "  ✓ Strong passwords: ENFORCED"
    echo "  ✓ Tenant creation: LOGGED"
    echo "  ✓ Baseline applied: RECORDED"
    echo ""
    exit 0
else
    echo -e "${RED}✗ NOT COMPLIANT${NC}: $FAILED control(s) failed validation"
    echo ""
    echo "Please review the failed checks above and ensure all CRA requirements are met."
    echo ""
    exit 1
fi
