#!/bin/bash

# Property Management API Test Script
# Tests all property endpoints with proper authentication

set -e

BASE_URL="${BASE_URL:-http://localhost}"
API_VERSION="${API_VERSION:-v1}"
TENANT_SLUG="${TENANT_SLUG:-default}"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Test results
PASSED=0
FAILED=0

# Function to print test result
print_result() {
    local test_name=$1
    local result=$2
    local details=$3
    
    if [ "$result" == "PASS" ]; then
        echo -e "${GREEN}✓ PASS${NC}: $test_name"
        ((PASSED++))
    else
        echo -e "${RED}✗ FAIL${NC}: $test_name"
        echo -e "  ${YELLOW}Details:${NC} $details"
        ((FAILED++))
    fi
}

# Function to make authenticated request
api_request() {
    local method=$1
    local endpoint=$2
    local data=$3
    local auth_header=$4
    
    if [ -z "$auth_header" ]; then
        echo -e "${YELLOW}⚠ Warning: No authentication provided${NC}"
    fi
    
    if [ -z "$data" ]; then
        curl -s -X "$method" \
            -H "Content-Type: application/json" \
            -H "X-Tenant-Slug: $TENANT_SLUG" \
            -H "$auth_header" \
            "${BASE_URL}/api/${API_VERSION}${endpoint}"
    else
        curl -s -X "$method" \
            -H "Content-Type: application/json" \
            -H "X-Tenant-Slug: $TENANT_SLUG" \
            -H "$auth_header" \
            -d "$data" \
            "${BASE_URL}/api/${API_VERSION}${endpoint}"
    fi
}

echo "=============================================="
echo "Property Management API Test Suite"
echo "=============================================="
echo "Base URL: $BASE_URL"
echo "Tenant: $TENANT_SLUG"
echo "=============================================="
echo ""

# Step 1: Get authentication token
echo "Step 1: Authenticating..."
echo "Please provide authentication details:"
echo ""
echo "Option 1 - Use API Key:"
read -p "Enter API Key (or press Enter to skip): " API_KEY

if [ -z "$API_KEY" ]; then
    echo ""
    echo "Option 2 - Login with credentials:"
    read -p "Enter username: " USERNAME
    read -sp "Enter password: " PASSWORD
    echo ""
    
    # Attempt to login
    LOGIN_RESPONSE=$(curl -s -X POST \
        -H "Content-Type: application/json" \
        -H "X-Tenant-Slug: $TENANT_SLUG" \
        -d "{\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}" \
        "${BASE_URL}/api/auth/login")
    
    TOKEN=$(echo "$LOGIN_RESPONSE" | jq -r '.token // empty')
    
    if [ -z "$TOKEN" ]; then
        echo -e "${RED}✗ Authentication failed${NC}"
        echo "Response: $LOGIN_RESPONSE"
        exit 1
    fi
    
    AUTH_HEADER="Authorization: Bearer $TOKEN"
    echo -e "${GREEN}✓ Authentication successful${NC}"
else
    AUTH_HEADER="X-API-Key: $API_KEY"
    echo -e "${GREEN}✓ Using API Key${NC}"
fi

echo ""

# Step 2: Get existing artifacts
echo "Step 2: Fetching artifacts..."
ARTIFACTS_RESPONSE=$(api_request "GET" "/artifacts?limit=5" "" "$AUTH_HEADER")
ARTIFACT_ID=$(echo "$ARTIFACTS_RESPONSE" | jq -r '.artifacts[0].id // empty')

if [ -z "$ARTIFACT_ID" ]; then
    echo -e "${RED}✗ No artifacts found in current tenant. Trying to create one...${NC}"
    
    # Create a test artifact
    CREATE_ARTIFACT_DATA='{
      "name": "test-artifact-for-properties",
      "version": "1.0.0",
      "type": "generic",
      "size": 1024,
      "checksum": "sha256:test123",
      "metadata": {}
    }'
    
    CREATE_ARTIFACT_RESPONSE=$(curl -s -X POST \
        -H "Content-Type: application/json" \
        -H "X-Tenant-Slug: $TENANT_SLUG" \
        -H "$AUTH_HEADER" \
        -d "$CREATE_ARTIFACT_DATA" \
        "${BASE_URL}/api/${API_VERSION}/artifacts")
    
    ARTIFACT_ID=$(echo "$CREATE_ARTIFACT_RESPONSE" | jq -r '.id // .artifact_id // empty')
    
    if [ -z "$ARTIFACT_ID" ]; then
        echo -e "${RED}✗ Failed to create artifact${NC}"
        echo "Response: $CREATE_ARTIFACT_RESPONSE"
        exit 1
    fi
    
    echo -e "${GREEN}✓ Created test artifact: $ARTIFACT_ID${NC}"
else
    echo -e "${GREEN}✓ Found artifact: $ARTIFACT_ID${NC}"
fi
echo ""

# Test 1: Get properties for artifact (should be empty initially)
echo "Test 1: Get artifact properties (GET /artifacts/{id}/properties)"
PROPS_RESPONSE=$(api_request "GET" "/artifacts/$ARTIFACT_ID/properties" "" "$AUTH_HEADER")
PROPS_COUNT=$(echo "$PROPS_RESPONSE" | jq -r '.properties | length // 0')
if [ $? -eq 0 ]; then
    print_result "Get artifact properties" "PASS" "Found $PROPS_COUNT properties"
else
    print_result "Get artifact properties" "FAIL" "$PROPS_RESPONSE"
fi
echo ""

# Test 2: Create property
echo "Test 2: Create property (POST /artifacts/{id}/properties)"
CREATE_DATA='{
  "key": "test.environment",
  "value": "production",
  "value_type": "string",
  "description": "Test environment property"
}'
CREATE_RESPONSE=$(api_request "POST" "/artifacts/$ARTIFACT_ID/properties" "$CREATE_DATA" "$AUTH_HEADER")
PROPERTY_ID=$(echo "$CREATE_RESPONSE" | jq -r '.id // empty')

if [ -n "$PROPERTY_ID" ]; then
    print_result "Create property" "PASS" "Property ID: $PROPERTY_ID"
else
    print_result "Create property" "FAIL" "$CREATE_RESPONSE"
fi
echo ""

# Test 3: Create sensitive property
echo "Test 3: Create sensitive property"
SENSITIVE_DATA='{
  "key": "test.api_key",
  "value": "secret-key-12345",
  "value_type": "string",
  "is_sensitive": true,
  "description": "Test sensitive API key"
}'
SENSITIVE_RESPONSE=$(api_request "POST" "/artifacts/$ARTIFACT_ID/properties" "$SENSITIVE_DATA" "$AUTH_HEADER")
SENSITIVE_ID=$(echo "$SENSITIVE_RESPONSE" | jq -r '.id // empty')

if [ -n "$SENSITIVE_ID" ]; then
    print_result "Create sensitive property" "PASS" "Property ID: $SENSITIVE_ID"
else
    print_result "Create sensitive property" "FAIL" "$SENSITIVE_RESPONSE"
fi
echo ""

# Test 4: Get all properties again (should have 2 now)
echo "Test 4: Get all properties again"
PROPS_RESPONSE=$(api_request "GET" "/artifacts/$ARTIFACT_ID/properties" "" "$AUTH_HEADER")
PROPS_COUNT=$(echo "$PROPS_RESPONSE" | jq -r '.properties | length // 0')

if [ "$PROPS_COUNT" -ge 2 ]; then
    print_result "Get all properties" "PASS" "Found $PROPS_COUNT properties"
    echo "$PROPS_RESPONSE" | jq '.properties[] | {key: .key, value: .value, is_sensitive: .is_sensitive}'
else
    print_result "Get all properties" "FAIL" "Expected 2+ properties, found $PROPS_COUNT"
fi
echo ""

# Test 5: Get single property
if [ -n "$PROPERTY_ID" ]; then
    echo "Test 5: Get single property (GET /properties/{id})"
    SINGLE_RESPONSE=$(api_request "GET" "/properties/$PROPERTY_ID" "" "$AUTH_HEADER")
    SINGLE_KEY=$(echo "$SINGLE_RESPONSE" | jq -r '.key // empty')
    
    if [ "$SINGLE_KEY" == "test.environment" ]; then
        print_result "Get single property" "PASS" "Key: $SINGLE_KEY"
    else
        print_result "Get single property" "FAIL" "$SINGLE_RESPONSE"
    fi
    echo ""
fi

# Test 6: Update property
if [ -n "$PROPERTY_ID" ]; then
    echo "Test 6: Update property (PUT /properties/{id})"
    UPDATE_DATA='{
      "value": "staging",
      "description": "Updated to staging environment"
    }'
    UPDATE_RESPONSE=$(api_request "PUT" "/properties/$PROPERTY_ID" "$UPDATE_DATA" "$AUTH_HEADER")
    UPDATED_VALUE=$(echo "$UPDATE_RESPONSE" | jq -r '.value // empty')
    
    if [ "$UPDATED_VALUE" == "staging" ]; then
        print_result "Update property" "PASS" "New value: $UPDATED_VALUE"
    else
        print_result "Update property" "FAIL" "$UPDATE_RESPONSE"
    fi
    echo ""
fi

# Test 7: Search properties
echo "Test 7: Search properties (POST /properties/search)"
SEARCH_DATA='{
  "filters": {
    "artifact_id": "'"$ARTIFACT_ID"'",
    "key_pattern": "test."
  }
}'
SEARCH_RESPONSE=$(api_request "POST" "/properties/search" "$SEARCH_DATA" "$AUTH_HEADER")
SEARCH_COUNT=$(echo "$SEARCH_RESPONSE" | jq -r '.properties | length // 0')

if [ "$SEARCH_COUNT" -ge 1 ]; then
    print_result "Search properties" "PASS" "Found $SEARCH_COUNT matching properties"
else
    print_result "Search properties" "FAIL" "$SEARCH_RESPONSE"
fi
echo ""

# Test 8: Get statistics
echo "Test 8: Get statistics (GET /properties/statistics)"
STATS_RESPONSE=$(api_request "GET" "/properties/statistics" "" "$AUTH_HEADER")
TOTAL_PROPS=$(echo "$STATS_RESPONSE" | jq -r '.total_properties // 0')

if [ "$TOTAL_PROPS" -ge 2 ]; then
    print_result "Get statistics" "PASS" "Total properties: $TOTAL_PROPS"
    echo "$STATS_RESPONSE" | jq '.'
else
    print_result "Get statistics" "FAIL" "$STATS_RESPONSE"
fi
echo ""

# Test 9: Delete property
if [ -n "$PROPERTY_ID" ]; then
    echo "Test 9: Delete property (DELETE /properties/{id})"
    DELETE_RESPONSE=$(api_request "DELETE" "/properties/$PROPERTY_ID" "" "$AUTH_HEADER")
    
    # Verify deletion
    VERIFY_RESPONSE=$(api_request "GET" "/properties/$PROPERTY_ID" "" "$AUTH_HEADER" 2>/dev/null)
    if echo "$VERIFY_RESPONSE" | grep -q "not found"; then
        print_result "Delete property" "PASS" "Property deleted successfully"
    else
        print_result "Delete property" "FAIL" "Property still exists"
    fi
    echo ""
fi

# Clean up sensitive property
if [ -n "$SENSITIVE_ID" ]; then
    echo "Cleaning up test data..."
    api_request "DELETE" "/properties/$SENSITIVE_ID" "" "$AUTH_HEADER" > /dev/null 2>&1
    echo "✓ Test data cleaned up"
    echo ""
fi

# Summary
echo "=============================================="
echo "Test Summary"
echo "=============================================="
echo -e "${GREEN}Passed: $PASSED${NC}"
echo -e "${RED}Failed: $FAILED${NC}"
echo "Total: $((PASSED + FAILED))"
echo "=============================================="

if [ $FAILED -eq 0 ]; then
    echo -e "${GREEN}All tests passed! ✓${NC}"
    exit 0
else
    echo -e "${RED}Some tests failed ✗${NC}"
    exit 1
fi
