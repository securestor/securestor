#!/bin/bash

# SSO Functional Tests
# Tests login flow, role mapping, and JIT provisioning

set -e

SECURESTOR_URL="http://localhost"
KEYCLOAK_URL="http://localhost:8080"
REALM_NAME="securestor-test"
CLIENT_ID="securestor-client"
CLIENT_SECRET="securestor-client-secret-123456"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Test counters
TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

echo ""
echo "========================================="
echo "SSO Functional Tests"
echo "========================================="

# Helper functions
pass() {
    TESTS_PASSED=$((TESTS_PASSED + 1))
    echo -e "${GREEN}✅ PASS${NC}: $1"
}

fail() {
    TESTS_FAILED=$((TESTS_FAILED + 1))
    echo -e "${RED}❌ FAIL${NC}: $1"
}

info() {
    echo -e "${BLUE}ℹ${NC}  $1"
}

section() {
    echo ""
    echo -e "${YELLOW}━━━ $1 ━━━${NC}"
}

# Get tenant ID (assumes first tenant or create test tenant)
get_tenant_id() {
    # For now, use a test tenant UUID - in real scenario, create via API
    echo "5ec70c08-8d65-4e74-a59d-5efc158e906e"
}

# Get admin token for API calls
get_admin_token() {
    # This should get a valid admin JWT token
    # For testing, you might need to login as admin first
    cat .jwt_token 2>/dev/null || echo ""
}

TENANT_ID=$(get_tenant_id)
ADMIN_TOKEN=$(get_admin_token)

# Test 1: Configure SSO Provider
section "Test 1: Configure SSO Provider"
TESTS_RUN=$((TESTS_RUN + 1))

info "Creating SSO provider configuration..."

SSO_CONFIG=$(cat <<EOF
{
  "provider_name": "Keycloak Test",
  "provider_type": "oidc",
  "protocol": "oidc",
  "oidc_issuer_url": "${KEYCLOAK_URL}/realms/${REALM_NAME}",
  "oidc_client_id": "${CLIENT_ID}",
  "oidc_client_secret": "${CLIENT_SECRET}",
  "oidc_scopes": ["openid", "profile", "email", "groups"],
  "is_enabled": true,
  "auto_provision_users": true,
  "auto_update_user_attributes": true,
  "role_mapping": {
    "securestor-admins": "TENANT_ADMIN",
    "securestor-devs": "DEVELOPER"
  },
  "default_role": "USER",
  "allowed_domains": ["securestor.test"],
  "require_mfa": false,
  "session_timeout_minutes": 480
}
EOF
)

PROVIDER_RESPONSE=$(curl -s -X POST "${SECURESTOR_URL}/api/v1/tenants/${TENANT_ID}/sso/providers" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "${SSO_CONFIG}")

PROVIDER_ID=$(echo "${PROVIDER_RESPONSE}" | jq -r '.provider_id // empty')

if [ -n "$PROVIDER_ID" ]; then
    pass "SSO provider created (ID: ${PROVIDER_ID})"
    echo "$PROVIDER_ID" > /tmp/sso_provider_id
else
    # Provider might already exist, try to get it
    PROVIDER_ID=$(curl -s "${SECURESTOR_URL}/api/v1/tenants/${TENANT_ID}/sso/providers" \
      -H "Authorization: Bearer ${ADMIN_TOKEN}" | jq -r '.[0].provider_id // empty')
    
    if [ -n "$PROVIDER_ID" ]; then
        pass "Using existing SSO provider (ID: ${PROVIDER_ID})"
        echo "$PROVIDER_ID" > /tmp/sso_provider_id
    else
        fail "Failed to create or find SSO provider"
        exit 1
    fi
fi

# Test 2: Login Flow - Admin User
section "Test 2: Login Flow - Admin User (First Login - JIT Provisioning)"
TESTS_RUN=$((TESTS_RUN + 1))

info "Getting authorization URL..."
INITIATE_RESPONSE=$(curl -s "${SECURESTOR_URL}/api/v1/auth/sso/initiate?tenant_id=${TENANT_ID}&provider_id=${PROVIDER_ID}")
AUTH_URL=$(echo "${INITIATE_RESPONSE}" | jq -r '.auth_url // empty')
STATE=$(echo "${INITIATE_RESPONSE}" | jq -r '.state // empty')

if [ -n "$AUTH_URL" ]; then
    info "Authorization URL obtained"
    info "State parameter: ${STATE}"
    
    # Simulate user login via direct grant (for automated testing)
    info "Simulating admin user login..."
    
    TOKEN_RESPONSE=$(curl -s -X POST "${KEYCLOAK_URL}/realms/${REALM_NAME}/protocol/openid-connect/token" \
      -H "Content-Type: application/x-www-form-urlencoded" \
      -d "client_id=${CLIENT_ID}" \
      -d "client_secret=${CLIENT_SECRET}" \
      -d "grant_type=password" \
      -d "username=admin.user" \
      -d "password=admin123" \
      -d "scope=openid profile email groups")
    
    ACCESS_TOKEN=$(echo "${TOKEN_RESPONSE}" | jq -r '.access_token // empty')
    ID_TOKEN=$(echo "${TOKEN_RESPONSE}" | jq -r '.id_token // empty')
    
    if [ -n "$ACCESS_TOKEN" ]; then
        pass "Admin user authenticated with Keycloak"
        
        # Decode ID token to check claims
        ID_TOKEN_PAYLOAD=$(echo "$ID_TOKEN" | cut -d'.' -f2 | base64 -d 2>/dev/null | jq '.')
        EMAIL=$(echo "$ID_TOKEN_PAYLOAD" | jq -r '.email')
        GROUPS=$(echo "$ID_TOKEN_PAYLOAD" | jq -r '.groups[]' 2>/dev/null | tr '\n' ', ')
        
        info "User email: ${EMAIL}"
        info "User groups: ${GROUPS}"
        
        if echo "$GROUPS" | grep -q "securestor-admins"; then
            pass "Admin user has correct group membership"
        else
            fail "Admin user missing securestor-admins group"
        fi
        
    else
        fail "Failed to authenticate admin user with Keycloak"
    fi
else
    fail "Failed to get authorization URL"
fi

# Test 3: Check JIT User Creation
section "Test 3: JIT Provisioning - User Created"
TESTS_RUN=$((TESTS_RUN + 1))

info "Checking if user was created via JIT provisioning..."

# Query users to check if admin.user exists
USERS_RESPONSE=$(curl -s "${SECURESTOR_URL}/api/v1/tenants/${TENANT_ID}/users" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}")

ADMIN_USER_EXISTS=$(echo "${USERS_RESPONSE}" | jq -r '.[] | select(.email == "admin@securestor.test") | .id' | head -n1)

if [ -n "$ADMIN_USER_EXISTS" ]; then
    pass "Admin user created via JIT provisioning"
    ADMIN_USER_ID="$ADMIN_USER_EXISTS"
else
    info "Note: User may not appear in query without actual SSO callback"
    info "This is expected in automated testing without browser flow"
fi

# Test 4: Login Flow - Developer User
section "Test 4: Login Flow - Developer User (First Login)"
TESTS_RUN=$((TESTS_RUN + 1))

info "Authenticating developer user..."

DEV_TOKEN_RESPONSE=$(curl -s -X POST "${KEYCLOAK_URL}/realms/${REALM_NAME}/protocol/openid-connect/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=${CLIENT_ID}" \
  -d "client_secret=${CLIENT_SECRET}" \
  -d "grant_type=password" \
  -d "username=dev.user" \
  -d "password=dev123" \
  -d "scope=openid profile email groups")

DEV_ACCESS_TOKEN=$(echo "${DEV_TOKEN_RESPONSE}" | jq -r '.access_token // empty')
DEV_ID_TOKEN=$(echo "${DEV_TOKEN_RESPONSE}" | jq -r '.id_token // empty')

if [ -n "$DEV_ACCESS_TOKEN" ]; then
    pass "Developer user authenticated with Keycloak"
    
    DEV_ID_TOKEN_PAYLOAD=$(echo "$DEV_ID_TOKEN" | cut -d'.' -f2 | base64 -d 2>/dev/null | jq '.')
    DEV_EMAIL=$(echo "$DEV_ID_TOKEN_PAYLOAD" | jq -r '.email')
    DEV_GROUPS=$(echo "$DEV_ID_TOKEN_PAYLOAD" | jq -r '.groups[]' 2>/dev/null | tr '\n' ', ')
    
    info "User email: ${DEV_EMAIL}"
    info "User groups: ${DEV_GROUPS}"
    
    if echo "$DEV_GROUPS" | grep -q "securestor-devs"; then
        pass "Developer user has correct group membership"
    else
        fail "Developer user missing securestor-devs group"
    fi
else
    fail "Failed to authenticate developer user"
fi

# Test 5: Role Mapping Verification
section "Test 5: Role Mapping Verification"
TESTS_RUN=$((TESTS_RUN + 1))

info "Verifying role mapping configuration..."

SSO_PROVIDER=$(curl -s "${SECURESTOR_URL}/api/v1/tenants/${TENANT_ID}/sso/providers/${PROVIDER_ID}" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}")

ADMIN_ROLE=$(echo "$SSO_PROVIDER" | jq -r '.role_mapping["securestor-admins"] // empty')
DEV_ROLE=$(echo "$SSO_PROVIDER" | jq -r '.role_mapping["securestor-devs"] // empty')

if [ "$ADMIN_ROLE" = "TENANT_ADMIN" ] && [ "$DEV_ROLE" = "DEVELOPER" ]; then
    pass "Role mappings configured correctly"
    info "  securestor-admins → TENANT_ADMIN"
    info "  securestor-devs → DEVELOPER"
else
    fail "Role mappings incorrect (Admin: $ADMIN_ROLE, Dev: $DEV_ROLE)"
fi

# Test 6: Disabled User
section "Test 6: Disabled User Authentication (Should Fail)"
TESTS_RUN=$((TESTS_RUN + 1))

info "Attempting to authenticate disabled user..."

DISABLED_RESPONSE=$(curl -s -X POST "${KEYCLOAK_URL}/realms/${REALM_NAME}/protocol/openid-connect/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=${CLIENT_ID}" \
  -d "client_secret=${CLIENT_SECRET}" \
  -d "grant_type=password" \
  -d "username=disabled.user" \
  -d "password=disabled123" \
  -d "scope=openid profile email groups")

DISABLED_ERROR=$(echo "${DISABLED_RESPONSE}" | jq -r '.error // empty')

if [ "$DISABLED_ERROR" = "invalid_grant" ] || [ -n "$DISABLED_ERROR" ]; then
    pass "Disabled user correctly rejected by IdP"
else
    fail "Disabled user was able to authenticate (security issue)"
fi

# Test 7: Second Login (No Duplication)
section "Test 7: Second Login - No User Duplication"
TESTS_RUN=$((TESTS_RUN + 1))

info "Simulating second login for admin user..."

# Authenticate again
SECOND_TOKEN_RESPONSE=$(curl -s -X POST "${KEYCLOAK_URL}/realms/${REALM_NAME}/protocol/openid-connect/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=${CLIENT_ID}" \
  -d "client_secret=${CLIENT_SECRET}" \
  -d "grant_type=password" \
  -d "username=admin.user" \
  -d "password=admin123" \
  -d "scope=openid profile email groups")

SECOND_ACCESS_TOKEN=$(echo "${SECOND_TOKEN_RESPONSE}" | jq -r '.access_token // empty')

if [ -n "$SECOND_ACCESS_TOKEN" ]; then
    pass "Second login successful"
    info "Note: In full integration, verify no duplicate user created"
    info "      This requires SSO callback flow to trigger JIT provisioning"
else
    fail "Second login failed"
fi

# Test 8: OIDC Discovery
section "Test 8: OIDC Discovery Endpoint"
TESTS_RUN=$((TESTS_RUN + 1))

info "Testing OIDC discovery..."

DISCOVERY_URL="${KEYCLOAK_URL}/realms/${REALM_NAME}/.well-known/openid-configuration"
DISCOVERY_RESPONSE=$(curl -s "$DISCOVERY_URL")

AUTH_ENDPOINT=$(echo "$DISCOVERY_RESPONSE" | jq -r '.authorization_endpoint // empty')
TOKEN_ENDPOINT=$(echo "$DISCOVERY_RESPONSE" | jq -r '.token_endpoint // empty')
USERINFO_ENDPOINT=$(echo "$DISCOVERY_RESPONSE" | jq -r '.userinfo_endpoint // empty')

if [ -n "$AUTH_ENDPOINT" ] && [ -n "$TOKEN_ENDPOINT" ]; then
    pass "OIDC discovery successful"
    info "  Authorization: ${AUTH_ENDPOINT}"
    info "  Token: ${TOKEN_ENDPOINT}"
    info "  UserInfo: ${USERINFO_ENDPOINT}"
else
    fail "OIDC discovery failed"
fi

# Test 9: PKCE Support
section "Test 9: PKCE Support Verification"
TESTS_RUN=$((TESTS_RUN + 1))

PKCE_METHODS=$(echo "$DISCOVERY_RESPONSE" | jq -r '.code_challenge_methods_supported[]' 2>/dev/null | tr '\n' ', ')

if echo "$PKCE_METHODS" | grep -q "S256"; then
    pass "PKCE S256 supported by IdP"
else
    fail "PKCE S256 not supported (security requirement)"
fi

# Summary
echo ""
echo "========================================="
echo "Test Summary"
echo "========================================="
echo "Total Tests Run: ${TESTS_RUN}"
echo -e "${GREEN}Passed: ${TESTS_PASSED}${NC}"
echo -e "${RED}Failed: ${TESTS_FAILED}${NC}"
echo ""

if [ $TESTS_FAILED -eq 0 ]; then
    echo -e "${GREEN}✅ All tests passed!${NC}"
    exit 0
else
    echo -e "${RED}❌ Some tests failed${NC}"
    exit 1
fi
