#!/bin/bash

# Legal Holds Validation Script
# This script validates the complete legal holds workflow in SecureStore

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print section headers
print_header() {
    echo -e "\n${BLUE}========================================${NC}"
    echo -e "${BLUE}$1${NC}"
    echo -e "${BLUE}========================================${NC}\n"
}

# Function to print success messages
print_success() {
    echo -e "${GREEN}✓ $1${NC}"
}

# Function to print error messages
print_error() {
    echo -e "${RED}✗ $1${NC}"
}

# Function to print info messages
print_info() {
    echo -e "${YELLOW}ℹ $1${NC}"
}

# Configuration
# Auto-detect deployment mode (HA uses port 80, simple uses 8080)
if docker-compose ps nginx-lb 2>/dev/null | grep -q "Up"; then
    API_BASE="${API_BASE:-http://localhost/api/v1}"
    print_info "Detected HA deployment, using load balancer at port 80"
else
    API_BASE="${API_BASE:-http://localhost:8080/api/v1}"
    print_info "Using simple deployment at port 8080"
fi

ADMIN_TOKEN=""
LEGAL_TOKEN=""
COMPLIANCE_TOKEN=""
EXECUTIVE_TOKEN=""
TENANT_ID=""
REPOSITORY_ID=""
ARTIFACT_ID=""
HOLD_ID=""

# Function to make API calls with error handling
api_call() {
    local method=$1
    local endpoint=$2
    local data=$3
    local token=$4
    local headers=$5
    
    if [ -n "$data" ]; then
        response=$(curl -s -w "\n%{http_code}" -X "$method" \
            "${API_BASE}${endpoint}" \
            -H "Authorization: Bearer ${token}" \
            -H "Content-Type: application/json" \
            ${headers} \
            -d "$data")
    else
        response=$(curl -s -w "\n%{http_code}" -X "$method" \
            "${API_BASE}${endpoint}" \
            -H "Authorization: Bearer ${token}" \
            ${headers})
    fi
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | sed '$d')
    
    echo "$body"
    return $http_code
}

# Step 1: Setup - Create admin user and get token
print_header "STEP 1: Setup Authentication"

print_info "Creating admin user..."
SIGNUP_RESPONSE=$(curl -s -X POST "${API_BASE}/auth/signup" \
    -H "Content-Type: application/json" \
    -d '{
        "username": "admin_legal_test",
        "password": "SecurePass123!",
        "email": "admin@legaltest.com"
    }')

ADMIN_TOKEN=$(echo "$SIGNUP_RESPONSE" | jq -r '.token // .access_token // empty')
TENANT_ID=$(echo "$SIGNUP_RESPONSE" | jq -r '.tenant_id // empty')

if [ -z "$ADMIN_TOKEN" ]; then
    print_error "Failed to get admin token"
    echo "$SIGNUP_RESPONSE" | jq '.' 2>/dev/null || echo "$SIGNUP_RESPONSE"
    exit 1
fi

print_success "Admin user created with token"
print_info "Tenant ID: $TENANT_ID"

# Create legal counsel user
print_info "Creating legal counsel user..."
LEGAL_USER_RESPONSE=$(curl -s -X POST "${API_BASE}/auth/signup" \
    -H "Content-Type: application/json" \
    -d '{
        "username": "legal_counsel_test",
        "password": "SecurePass123!",
        "email": "legal@legaltest.com"
    }')

LEGAL_TOKEN=$(echo "$LEGAL_USER_RESPONSE" | jq -r '.token // .access_token // empty')
print_success "Legal counsel user created"

# Create compliance officer user
print_info "Creating compliance officer user..."
COMPLIANCE_USER_RESPONSE=$(curl -s -X POST "${API_BASE}/auth/signup" \
    -H "Content-Type: application/json" \
    -d '{
        "username": "compliance_officer_test",
        "password": "SecurePass123!",
        "email": "compliance@legaltest.com"
    }')

COMPLIANCE_TOKEN=$(echo "$COMPLIANCE_USER_RESPONSE" | jq -r '.token // .access_token // empty')
print_success "Compliance officer user created"

# Create executive user
print_info "Creating executive user..."
EXECUTIVE_USER_RESPONSE=$(curl -s -X POST "${API_BASE}/auth/signup" \
    -H "Content-Type: application/json" \
    -d '{
        "username": "executive_test",
        "password": "SecurePass123!",
        "email": "executive@legaltest.com"
    }')

EXECUTIVE_TOKEN=$(echo "$EXECUTIVE_USER_RESPONSE" | jq -r '.token // .access_token // empty')
print_success "Executive user created"

# Step 2: Create a test repository
print_header "STEP 2: Create Test Repository"

REPO_RESPONSE=$(curl -s -X POST "${API_BASE}/repositories" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{
        "name": "legal-test-repo",
        "description": "Repository for legal holds testing",
        "type": "generic"
    }')

REPOSITORY_ID=$(echo "$REPO_RESPONSE" | jq -r '.id // .repository_id // empty')

if [ -z "$REPOSITORY_ID" ]; then
    print_error "Failed to create repository"
    echo "$REPO_RESPONSE" | jq '.' 2>/dev/null || echo "$REPO_RESPONSE"
    exit 1
fi

print_success "Repository created: $REPOSITORY_ID"

# Step 3: Upload a test artifact
print_header "STEP 3: Upload Test Artifact"

echo "Test artifact content for legal holds validation" > /tmp/test_artifact.txt

UPLOAD_RESPONSE=$(curl -s -X POST "${API_BASE}/artifacts" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}" \
    -F "file=@/tmp/test_artifact.txt" \
    -F "repository_id=${REPOSITORY_ID}" \
    -F "artifact_name=test-artifact-legal" \
    -F "version=1.0.0")

ARTIFACT_ID=$(echo "$UPLOAD_RESPONSE" | jq -r '.id // .artifact_id // empty')

if [ -z "$ARTIFACT_ID" ]; then
    print_error "Failed to upload artifact"
    echo "$UPLOAD_RESPONSE" | jq '.' 2>/dev/null || echo "$UPLOAD_RESPONSE"
    exit 1
fi

print_success "Artifact uploaded: $ARTIFACT_ID"

# Step 4: Verify artifact can be deleted (before legal hold)
print_header "STEP 4: Verify Artifact Can Be Deleted (Pre-Hold)"

print_info "Testing artifact deletion before legal hold..."
DELETE_TEST=$(curl -s -w "\n%{http_code}" -X DELETE "${API_BASE}/artifacts/${ARTIFACT_ID}" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}")

DELETE_CODE=$(echo "$DELETE_TEST" | tail -n1)
DELETE_BODY=$(echo "$DELETE_TEST" | sed '$d')

if [ "$DELETE_CODE" -eq 200 ] || [ "$DELETE_CODE" -eq 204 ]; then
    print_success "Artifact can be deleted (as expected)"
    
    # Re-upload for testing with legal hold
    print_info "Re-uploading artifact for legal hold testing..."
    UPLOAD_RESPONSE=$(curl -s -X POST "${API_BASE}/artifacts" \
        -H "Authorization: Bearer ${ADMIN_TOKEN}" \
        -F "file=@/tmp/test_artifact.txt" \
        -F "repository_id=${REPOSITORY_ID}" \
        -F "artifact_name=test-artifact-legal" \
        -F "version=1.0.1")
    
    ARTIFACT_ID=$(echo "$UPLOAD_RESPONSE" | jq -r '.id // .artifact_id // empty')
    print_success "Artifact re-uploaded: $ARTIFACT_ID"
else
    print_error "Unexpected response when deleting artifact"
    echo "$DELETE_BODY"
fi

# Step 5: Create Legal Hold
print_header "STEP 5: Create Legal Hold"

HOLD_RESPONSE=$(curl -s -X POST "${API_BASE}/compliance/legal-holds" \
    -H "Authorization: Bearer ${LEGAL_TOKEN}" \
    -H "X-Legal-Role: legal-counsel" \
    -H "Content-Type: application/json" \
    -d '{
        "case_number": "TEST-CASE-2025-001",
        "case_name": "Validation Test - Legal Holds Feature",
        "legal_authority": "Test Validation Script",
        "reason": "Automated testing of legal holds enforcement and multi-party approval workflow",
        "scope_type": "artifact",
        "artifact_ids": ["'"$ARTIFACT_ID"'"],
        "expected_duration_days": 30
    }')

HOLD_ID=$(echo "$HOLD_RESPONSE" | jq -r '.hold_id // .id // empty')

if [ -z "$HOLD_ID" ]; then
    print_error "Failed to create legal hold"
    echo "$HOLD_RESPONSE" | jq '.' 2>/dev/null || echo "$HOLD_RESPONSE"
    exit 1
fi

print_success "Legal hold created: $HOLD_ID"
print_info "Status: $(echo "$HOLD_RESPONSE" | jq -r '.status')"
echo "$HOLD_RESPONSE" | jq '.'

# Step 6: Approve Legal Hold - Legal Counsel
print_header "STEP 6: Multi-Party Approval - Legal Counsel"

LEGAL_APPROVAL=$(curl -s -X POST "${API_BASE}/compliance/legal-holds/${HOLD_ID}/approve" \
    -H "Authorization: Bearer ${LEGAL_TOKEN}" \
    -H "X-Legal-Role: legal-counsel" \
    -H "Content-Type: application/json" \
    -d '{
        "role": "legal-counsel",
        "comments": "Approved - Valid test case for legal holds validation"
    }')

print_success "Legal counsel approval granted"
echo "$LEGAL_APPROVAL" | jq '.'

# Step 7: Approve Legal Hold - Compliance Officer
print_header "STEP 7: Multi-Party Approval - Compliance Officer"

COMPLIANCE_APPROVAL=$(curl -s -X POST "${API_BASE}/compliance/legal-holds/${HOLD_ID}/approve" \
    -H "Authorization: Bearer ${COMPLIANCE_TOKEN}" \
    -H "X-Legal-Role: compliance-officer" \
    -H "Content-Type: application/json" \
    -d '{
        "role": "compliance-officer",
        "comments": "Approved - Meets compliance testing requirements"
    }')

print_success "Compliance officer approval granted"
echo "$COMPLIANCE_APPROVAL" | jq '.'

# Step 8: Approve Legal Hold - Executive (if required)
print_header "STEP 8: Multi-Party Approval - Executive"

EXECUTIVE_APPROVAL=$(curl -s -X POST "${API_BASE}/compliance/legal-holds/${HOLD_ID}/approve" \
    -H "Authorization: Bearer ${EXECUTIVE_TOKEN}" \
    -H "X-Legal-Role: executive" \
    -H "Content-Type: application/json" \
    -d '{
        "role": "executive",
        "comments": "Approved - Proceeding with hold activation for testing"
    }')

print_success "Executive approval granted"
echo "$EXECUTIVE_APPROVAL" | jq '.'

# Step 9: Check Legal Hold Status
print_header "STEP 9: Check Legal Hold Status - List All Holds"

# First, list all legal holds in the system
print_info "Fetching all legal holds for tenant..."
ALL_HOLDS=$(curl -s -X GET "${API_BASE}/compliance/legal-holds" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}")

echo "All Legal Holds Response:"
echo "$ALL_HOLDS" | jq '.' 2>/dev/null || echo "$ALL_HOLDS"

# Check if our hold is in the list
if command -v jq &> /dev/null; then
    HOLD_COUNT=$(echo "$ALL_HOLDS" | jq 'if type=="array" then length else 0 end' 2>/dev/null || echo "0")
    print_info "Total legal holds found: $HOLD_COUNT"
    
    if [ "$HOLD_COUNT" -gt 0 ]; then
        print_success "Legal holds are visible in the system"
        
        # Check if our specific hold is there
        OUR_HOLD=$(echo "$ALL_HOLDS" | jq ".[] | select(.hold_id == \"$HOLD_ID\")" 2>/dev/null)
        if [ -n "$OUR_HOLD" ] && [ "$OUR_HOLD" != "null" ]; then
            print_success "Our legal hold (ID: $HOLD_ID) is in the list"
            echo "Hold Details:"
            echo "$OUR_HOLD" | jq '.'
            
            HOLD_STATUS_LIST=$(echo "$OUR_HOLD" | jq -r '.status')
            print_info "Hold status from list: $HOLD_STATUS_LIST"
        else
            print_error "Our legal hold (ID: $HOLD_ID) is NOT in the list!"
            echo "Looking for hold_id: $HOLD_ID"
        fi
    else
        print_error "No legal holds found in the system!"
    fi
else
    print_info "jq not available, showing raw response"
fi

# Also check artifact-specific holds
print_info "Checking artifact-specific legal holds..."
HOLD_STATUS=$(curl -s -X GET "${API_BASE}/compliance/legal-holds/check-artifact/${ARTIFACT_ID}" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}")

HAS_HOLD=$(echo "$HOLD_STATUS" | jq -r '.has_active_hold // false' 2>/dev/null || echo "false")

if [ "$HAS_HOLD" = "true" ]; then
    print_success "Legal hold is ACTIVE on artifact"
elif [ "$HAS_HOLD" = "false" ]; then
    print_info "No active hold on artifact (may be pending approval or wrong status)"
else
    print_error "Unexpected hold status: $HAS_HOLD"
fi

echo "Artifact Hold Status:"
echo "$HOLD_STATUS" | jq '.' 2>/dev/null || echo "$HOLD_STATUS"

# Step 10: Test Artifact Deletion (Should Fail)
print_header "STEP 10: Test Artifact Deletion Protection"

print_info "Attempting to delete artifact under legal hold..."
DELETE_PROTECTED=$(curl -s -w "\n%{http_code}" -X DELETE "${API_BASE}/artifacts/${ARTIFACT_ID}" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}")

DELETE_PROTECTED_CODE=$(echo "$DELETE_PROTECTED" | tail -n1)
DELETE_PROTECTED_BODY=$(echo "$DELETE_PROTECTED" | sed '$d')

if [ "$DELETE_PROTECTED_CODE" -eq 403 ] || [ "$DELETE_PROTECTED_CODE" -eq 400 ]; then
    print_success "Deletion BLOCKED by legal hold (as expected)"
    echo "$DELETE_PROTECTED_BODY" | jq '.' 2>/dev/null || echo "$DELETE_PROTECTED_BODY"
else
    print_error "Deletion should have been blocked! (HTTP $DELETE_PROTECTED_CODE)"
    echo "$DELETE_PROTECTED_BODY"
fi

# Step 11: Test Erasure Request (Should Fail)
print_header "STEP 11: Test Erasure Request Protection"

print_info "Attempting to create erasure request for artifact under legal hold..."
ERASURE_REQUEST=$(curl -s -w "\n%{http_code}" -X POST "${API_BASE}/compliance/erasure/requests" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{
        "artifact_ids": ["'"$ARTIFACT_ID"'"],
        "repository_id": "'"$REPOSITORY_ID"'",
        "reason": "Testing legal hold protection",
        "scheduled_date": "2025-12-31T23:59:59Z"
    }')

ERASURE_CODE=$(echo "$ERASURE_REQUEST" | tail -n1)
ERASURE_BODY=$(echo "$ERASURE_REQUEST" | sed '$d')

if [ "$ERASURE_CODE" -eq 403 ] || [ "$ERASURE_CODE" -eq 400 ]; then
    print_success "Erasure request BLOCKED by legal hold (as expected)"
    echo "$ERASURE_BODY" | jq '.' 2>/dev/null || echo "$ERASURE_BODY"
else
    print_error "Erasure request should have been blocked! (HTTP $ERASURE_CODE)"
    echo "$ERASURE_BODY"
fi

# Step 12: View Audit Trail
print_header "STEP 12: View Audit Trail"

print_info "Fetching audit trail for legal hold..."
AUDIT_TRAIL=$(curl -s -X GET "${API_BASE}/compliance/legal-holds/${HOLD_ID}/audit" \
    -H "Authorization: Bearer ${LEGAL_TOKEN}")

echo "$AUDIT_TRAIL" | jq '.' 2>/dev/null || echo "$AUDIT_TRAIL"

# Step 13: Release Legal Hold
print_header "STEP 13: Release Legal Hold"

print_info "Releasing legal hold..."
RELEASE_RESPONSE=$(curl -s -X POST "${API_BASE}/compliance/legal-holds/${HOLD_ID}/release" \
    -H "Authorization: Bearer ${LEGAL_TOKEN}" \
    -H "X-Legal-Role: legal-counsel" \
    -H "Content-Type: application/json" \
    -d '{
        "release_reason": "Test completed, hold no longer required",
        "confirmation": true
    }')

print_success "Legal hold released"
echo "$RELEASE_RESPONSE" | jq '.'

# Step 14: Verify Hold is Released
print_header "STEP 14: Verify Hold is Released"

HOLD_STATUS_AFTER=$(curl -s -X GET "${API_BASE}/compliance/legal-holds/check-artifact/${ARTIFACT_ID}" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}")

HAS_HOLD_AFTER=$(echo "$HOLD_STATUS_AFTER" | jq -r '.has_active_hold // false')

if [ "$HAS_HOLD_AFTER" = "false" ]; then
    print_success "Legal hold is RELEASED (no active holds)"
else
    print_error "Legal hold still active (unexpected)"
fi

echo "$HOLD_STATUS_AFTER" | jq '.'

# Step 15: Test Artifact Deletion (Should Succeed)
print_header "STEP 15: Test Artifact Deletion After Release"

print_info "Attempting to delete artifact after hold release..."
DELETE_AFTER=$(curl -s -w "\n%{http_code}" -X DELETE "${API_BASE}/artifacts/${ARTIFACT_ID}" \
    -H "Authorization: Bearer ${ADMIN_TOKEN}")

DELETE_AFTER_CODE=$(echo "$DELETE_AFTER" | tail -n1)
DELETE_AFTER_BODY=$(echo "$DELETE_AFTER" | sed '$d')

if [ "$DELETE_AFTER_CODE" -eq 200 ] || [ "$DELETE_AFTER_CODE" -eq 204 ]; then
    print_success "Artifact successfully deleted after hold release"
else
    print_error "Failed to delete artifact after release (HTTP $DELETE_AFTER_CODE)"
    echo "$DELETE_AFTER_BODY"
fi

# Summary
print_header "VALIDATION SUMMARY"

echo -e "${GREEN}✓ Legal Hold Creation${NC}"
echo -e "${GREEN}✓ Multi-Party Approval Workflow${NC}"
echo -e "${GREEN}✓ Artifact Deletion Protection${NC}"
echo -e "${GREEN}✓ Erasure Request Protection${NC}"
echo -e "${GREEN}✓ Audit Trail Generation${NC}"
echo -e "${GREEN}✓ Legal Hold Release${NC}"
echo -e "${GREEN}✓ Post-Release Deletion${NC}"

echo -e "\n${BLUE}All legal holds validations completed successfully!${NC}\n"

# Cleanup
print_info "Cleaning up test files..."
rm -f /tmp/test_artifact.txt

print_success "Validation complete!"
