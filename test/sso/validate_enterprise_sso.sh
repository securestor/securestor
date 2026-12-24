#!/bin/bash

# Enterprise SSO Validation Checklist
# Validates all requirements before production deployment

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

CHECKS_PASSED=0
CHECKS_FAILED=0
CHECKS_WARNING=0

check_pass() {
    CHECKS_PASSED=$((CHECKS_PASSED + 1))
    echo -e "${GREEN}✅${NC} $1"
}

check_fail() {
    CHECKS_FAILED=$((CHECKS_FAILED + 1))
    echo -e "${RED}❌${NC} $1"
}

check_warn() {
    CHECKS_WARNING=$((CHECKS_WARNING + 1))
    echo -e "${YELLOW}⚠️${NC}  $1"
}

info() {
    echo -e "${BLUE}ℹ${NC}  $1"
}

section() {
    echo ""
    echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${YELLOW}$1${NC}"
    echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
}

echo ""
echo "╔═══════════════════════════════════════════════════════╗"
echo "║   Enterprise SSO Pre-Production Validation           ║"
echo "╚═══════════════════════════════════════════════════════╝"
echo ""

# ============================================================================
# REQUIREMENT #1: Tenant-Scoped IdPs
# ============================================================================
section "Requirement #1: Tenant-Scoped IdPs"

# Check database schema
if grep -q "tenant_id UUID NOT NULL" internal/database/migrations.go; then
    check_pass "Schema: sso_providers.tenant_id defined"
else
    check_fail "Schema: Missing tenant_id in sso_providers"
fi

# Check foreign key constraint
if grep -q "REFERENCES tenants(tenant_id)" internal/database/migrations.go; then
    check_pass "Schema: Foreign key to tenants table"
else
    check_fail "Schema: Missing foreign key constraint"
fi

# Check tenant validation logic
if grep -q "validateTenantProvider\|validateTenantAccess" internal/auth/sso_*.go; then
    check_pass "Code: Tenant validation implemented"
else
    check_fail "Code: Tenant validation missing"
fi

# ============================================================================
# REQUIREMENT #2: OIDC First, SAML Second
# ============================================================================
section "Requirement #2: OIDC First, SAML Second"

# Check OIDC implementation
if [ -f "internal/auth/sso_oidc.go" ]; then
    check_pass "Code: OIDC implementation exists (sso_oidc.go)"
else
    check_fail "Code: OIDC implementation missing"
fi

# Check PKCE implementation
if grep -q "pkce_code_verifier\|S256" internal/auth/sso_oidc.go; then
    check_pass "Code: PKCE (S256) implemented for OIDC"
else
    check_fail "Code: PKCE missing (security risk)"
fi

# Check SAML implementation
if [ -f "internal/auth/sso_saml.go" ]; then
    check_pass "Code: SAML implementation exists (sso_saml.go)"
else
    check_warn "Code: SAML implementation not found (OK if OIDC-only)"
fi

# ============================================================================
# REQUIREMENT #3: JIT Provisioning
# ============================================================================
section "Requirement #3: Just-In-Time Provisioning"

# Check JIT provisioning logic
if [ -f "internal/auth/sso_provisioning.go" ]; then
    check_pass "Code: JIT provisioning module exists"
else
    check_fail "Code: JIT provisioning missing"
fi

# Check auto-provision flag
if grep -q "auto_provision_users" internal/database/migrations.go; then
    check_pass "Schema: auto_provision_users flag exists"
else
    check_fail "Schema: auto_provision_users missing"
fi

# Check user creation logic
if grep -q "CreateUser\|ProvisionUser" internal/auth/sso_provisioning.go; then
    check_pass "Code: User creation logic implemented"
else
    check_fail "Code: User creation missing"
fi

# Check duplicate prevention
if grep -q "sso_user_mappings_unique\|UNIQUE.*idp_user_id" internal/database/migrations.go; then
    check_pass "Schema: Unique constraint prevents duplicates"
else
    check_fail "Schema: No unique constraint (duplicate user risk)"
fi

# ============================================================================
# REQUIREMENT #4: Strict Role Mapping
# ============================================================================
section "Requirement #4: Strict Role Mapping"

# Check role_mapping column
if grep -q "role_mapping JSONB" internal/database/migrations.go; then
    check_pass "Schema: role_mapping JSONB column exists"
else
    check_fail "Schema: role_mapping missing"
fi

# Check role mapping logic
if grep -q "role_mapping\|MapRoles" internal/auth/sso_*.go; then
    check_pass "Code: Role mapping logic implemented"
else
    check_fail "Code: Role mapping missing"
fi

# Check default role handling
if grep -q "default_role" internal/database/migrations.go; then
    check_pass "Schema: default_role for unmapped users"
else
    check_warn "Schema: No default_role (deny-by-default is good)"
fi

# ============================================================================
# REQUIREMENT #5: MFA Enforcement via IdP
# ============================================================================
section "Requirement #5: MFA Enforcement via IdP"

# Check MFA validation function
if grep -q "validateMFAAssertion\|MFACompleted\|amr\|acr" internal/auth/sso_oidc.go; then
    check_pass "Code: MFA assertion validation implemented"
else
    check_fail "Code: MFA validation missing"
fi

# Check require_mfa flag
if grep -q "require_mfa" internal/database/migrations.go; then
    check_pass "Schema: require_mfa flag exists"
else
    check_fail "Schema: require_mfa missing"
fi

# Check MFA audit logging
if grep -q "mfa_used BOOLEAN" internal/database/migrations.go; then
    check_pass "Schema: mfa_used tracked in audit logs"
else
    check_fail "Schema: MFA tracking missing from audit"
fi

# ============================================================================
# REQUIREMENT #6: Full Audit Logging
# ============================================================================
section "Requirement #6: Full Audit Logging"

# Check audit table exists
if grep -q "CREATE TABLE.*sso_authentication_logs" internal/database/migrations.go; then
    check_pass "Schema: sso_authentication_logs table exists"
else
    check_fail "Schema: Audit log table missing"
fi

# Check required audit fields
AUDIT_FIELDS=(
    "user_email"
    "auth_status"
    "auth_method"
    "provider_id"
    "ip_address"
    "user_agent"
    "error_message"
    "mfa_used"
)

for field in "${AUDIT_FIELDS[@]}"; do
    if grep -q "$field" internal/database/migrations.go; then
        check_pass "Schema: Audit field '$field' exists"
    else
        check_fail "Schema: Missing audit field '$field'"
    fi
done

# Check audit indexes
if grep -q "idx_sso_auth_logs_" internal/database/migrations.go; then
    check_pass "Schema: Audit log indexes created"
else
    check_warn "Schema: No audit log indexes (performance impact)"
fi

# ============================================================================
# REQUIREMENT #7: Separate Super Admin SSO
# ============================================================================
section "Requirement #7: Separate Super Admin SSO"

# Check tenant_id nullable for super admin
if grep -q "tenant_id UUID.*-- NULL for super admin SSO\|tenant_id UUID -- Can be NULL" internal/database/migrations.go; then
    check_pass "Schema: Super Admin SSO supported (tenant_id nullable)"
else
    check_warn "Schema: Super Admin SSO not explicitly supported"
fi

# Check super admin validation
if grep -q "super.admin\|SuperAdmin\|IsSuperAdmin" internal/auth/sso_*.go; then
    check_pass "Code: Super Admin logic exists"
else
    check_warn "Code: No explicit Super Admin handling"
fi

# ============================================================================
# SECURITY CHECKS
# ============================================================================
section "Security Requirements"

# Check HTTPS enforcement
if grep -q "https\|TLS\|SSL\|RedirectURL.*https" internal/auth/sso_*.go; then
    check_warn "Code: HTTPS enforcement (verify BASE_URL in production)"
else
    check_warn "Code: HTTPS enforcement via BASE_URL environment variable"
fi

# Check token signature validation
if grep -q "verifier.Verify\|Verifier(&oidc.Config" internal/auth/sso_oidc.go; then
    check_pass "Code: Token signature validation implemented (oidc.Verifier)"
else
    check_fail "Code: Token signature validation missing (CRITICAL)"
fi

# Check state parameter validation (CSRF protection)
if grep -q "state.*validation\|ValidateState\|state_value" internal/auth/sso_*.go; then
    check_pass "Code: CSRF protection (state validation)"
else
    check_fail "Code: CSRF protection missing"
fi

# Check refresh token rotation
if grep -q "refresh_token_revoked_at\|RefreshAccessToken" internal/auth/sso_*.go internal/database/migrations.go; then
    check_pass "Code: Refresh token rotation implemented"
else
    check_fail "Code: Refresh token rotation missing"
fi

# Check clock skew handling
if grep -q "clock.skew\|ClockSkew\|leeway" internal/auth/sso_oidc.go; then
    check_pass "Code: Clock skew tolerance configured"
else
    check_warn "Code: No clock skew handling (may cause issues)"
fi

# ============================================================================
# TEST COVERAGE
# ============================================================================
section "Test Coverage"

# Check test files exist
TEST_FILES=(
    "test/sso/test_sso_flow.sh"
    "test/sso/test_role_enforcement.sh"
    "test/sso/test_tenant_isolation.sh"
)

for test_file in "${TEST_FILES[@]}"; do
    if [ -f "$test_file" ]; then
        check_pass "Tests: $(basename $test_file) exists"
    else
        check_fail "Tests: Missing $test_file"
    fi
done

# Check Keycloak test setup
if [ -f "test/sso/setup_keycloak.sh" ]; then
    check_pass "Tests: Keycloak setup script exists"
else
    check_fail "Tests: Keycloak setup missing"
fi

# Check docker-compose for test IdP
if [ -f "test/sso/docker-compose.keycloak.yml" ]; then
    check_pass "Tests: Keycloak docker-compose exists"
else
    check_fail "Tests: Test IdP infrastructure missing"
fi

# ============================================================================
# DOCUMENTATION
# ============================================================================
section "Documentation"

DOC_FILES=(
    "test/sso/README.md"
    "test/sso/ENTERPRISE_SSO_TEST_PLAN.md"
    "SSO_SECURITY_VALIDATION.md"
)

for doc_file in "${DOC_FILES[@]}"; do
    if [ -f "$doc_file" ]; then
        check_pass "Docs: $(basename $doc_file) exists"
    else
        check_warn "Docs: Missing $doc_file"
    fi
done

# ============================================================================
# SUMMARY
# ============================================================================
echo ""
echo "╔═══════════════════════════════════════════════════════╗"
echo "║                 VALIDATION SUMMARY                    ║"
echo "╚═══════════════════════════════════════════════════════╝"
echo ""
echo -e "${GREEN}✅ Passed:  ${CHECKS_PASSED}${NC}"
echo -e "${RED}❌ Failed:  ${CHECKS_FAILED}${NC}"
echo -e "${YELLOW}⚠️  Warnings: ${CHECKS_WARNING}${NC}"
echo ""

# Determine overall status
if [ $CHECKS_FAILED -eq 0 ]; then
    if [ $CHECKS_WARNING -eq 0 ]; then
        echo -e "${GREEN}╔═══════════════════════════════════════════════════════╗${NC}"
        echo -e "${GREEN}║  ✅ ALL CHECKS PASSED - READY FOR PRODUCTION         ║${NC}"
        echo -e "${GREEN}╚═══════════════════════════════════════════════════════╝${NC}"
        exit 0
    else
        echo -e "${YELLOW}╔═══════════════════════════════════════════════════════╗${NC}"
        echo -e "${YELLOW}║  ⚠️  WARNINGS DETECTED - REVIEW BEFORE PRODUCTION    ║${NC}"
        echo -e "${YELLOW}╚═══════════════════════════════════════════════════════╝${NC}"
        exit 0
    fi
else
    echo -e "${RED}╔═══════════════════════════════════════════════════════╗${NC}"
    echo -e "${RED}║  ❌ CRITICAL ISSUES - DO NOT DEPLOY TO PRODUCTION    ║${NC}"
    echo -e "${RED}╚═══════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo "Fix the failed checks before deploying SSO to production."
    exit 1
fi
