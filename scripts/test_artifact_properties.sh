#!/bin/bash

# Artifact Properties Feature - Integration Test Suite
# Tests CRUD operations, search, encryption, batch operations

set -e

echo "==================================="
echo "Artifact Properties Integration Tests"
echo "==================================="
echo ""

# Configuration
DB_HOST=${DB_HOST:-localhost}
DB_PORT=${DB_PORT:-5432}
DB_NAME=${DB_NAME:-securestor}
DB_USER=${DB_USER:-postgres}
DB_PASS=${DB_PASS:-postgres}

API_URL=${API_URL:-http://localhost:8080}
TENANT_ID=${TENANT_ID:-$(uuidgen)}
REPO_ID="test-repo"
ARTIFACT_ID="test-artifact-$(date +%s)"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Test counters
TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

# Helper functions
log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

log_test() {
    echo -e "${YELLOW}[TEST]${NC} $1"
}

pass_test() {
    ((TESTS_PASSED++))
    ((TESTS_RUN++))
    echo -e "${GREEN}✓ PASS${NC}"
}

fail_test() {
    ((TESTS_FAILED++))
    ((TESTS_RUN++))
    echo -e "${RED}✗ FAIL${NC} $1"
}

# Setup test environment
setup() {
    log_info "Setting up test environment..."
    
    # Check if database is accessible
    if ! pg_isready -h $DB_HOST -p $DB_PORT -U $DB_USER > /dev/null 2>&1; then
        log_error "Database is not accessible"
        exit 1
    fi
    
    log_info "Tenant ID: $TENANT_ID"
    log_info "Repository ID: $REPO_ID"
    log_info "Artifact ID: $ARTIFACT_ID"
}

# Cleanup test data
cleanup() {
    log_info "Cleaning up test data..."
    
    PGPASSWORD=$DB_PASS psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME -c \
        "DELETE FROM artifact_properties WHERE artifact_id LIKE 'test-artifact-%';" \
        > /dev/null 2>&1 || true
    
    log_info "Cleanup complete"
}

# Test 1: Create a simple property
test_create_simple_property() {
    log_test "Test 1: Create simple property"
    
    RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "$API_URL/api/v1/artifacts/$ARTIFACT_ID/properties" \
        -H "Content-Type: application/json" \
        -H "X-Tenant-ID: $TENANT_ID" \
        -d '{
            "repository_id": "'$REPO_ID'",
            "property": {
                "key": "custom.version",
                "value": "1.0.0",
                "value_type": "string",
                "is_sensitive": false,
                "tags": ["test", "version"]
            }
        }')
    
    HTTP_CODE=$(echo "$RESPONSE" | tail -n 1)
    BODY=$(echo "$RESPONSE" | head -n -1)
    
    if [[ "$HTTP_CODE" == "201" ]]; then
        pass_test
    else
        fail_test "Expected 201, got $HTTP_CODE - $BODY"
    fi
}

# Test 2: Create a sensitive property
test_create_sensitive_property() {
    log_test "Test 2: Create sensitive (encrypted) property"
    
    RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "$API_URL/api/v1/artifacts/$ARTIFACT_ID/properties" \
        -H "Content-Type: application/json" \
        -H "X-Tenant-ID: $TENANT_ID" \
        -d '{
            "repository_id": "'$REPO_ID'",
            "property": {
                "key": "custom.api-key",
                "value": "secret-key-12345",
                "value_type": "string",
                "is_sensitive": true,
                "tags": ["credentials", "api"]
            }
        }')
    
    HTTP_CODE=$(echo "$RESPONSE" | tail -n 1)
    BODY=$(echo "$RESPONSE" | head -n -1)
    
    if [[ "$HTTP_CODE" == "201" ]]; then
        # Verify value is encrypted in database
        ENCRYPTED=$(PGPASSWORD=$DB_PASS psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME -tAc \
            "SELECT encrypted_value IS NOT NULL FROM artifact_properties WHERE artifact_id = '$ARTIFACT_ID' AND key = 'custom.api-key';")
        
        if [[ "$ENCRYPTED" == "t" ]]; then
            pass_test
        else
            fail_test "Property was not encrypted in database"
        fi
    else
        fail_test "Expected 201, got $HTTP_CODE - $BODY"
    fi
}

# Test 3: Get properties for artifact
test_get_artifact_properties() {
    log_test "Test 3: Get all properties for artifact"
    
    RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "$API_URL/api/v1/artifacts/$ARTIFACT_ID/properties" \
        -H "X-Tenant-ID: $TENANT_ID")
    
    HTTP_CODE=$(echo "$RESPONSE" | tail -n 1)
    BODY=$(echo "$RESPONSE" | head -n -1)
    
    if [[ "$HTTP_CODE" == "200" ]]; then
        # Check if we got at least 2 properties
        COUNT=$(echo "$BODY" | jq '.properties | length')
        if [[ "$COUNT" -ge 2 ]]; then
            pass_test
        else
            fail_test "Expected at least 2 properties, got $COUNT"
        fi
    else
        fail_test "Expected 200, got $HTTP_CODE - $BODY"
    fi
}

# Test 4: Update property
test_update_property() {
    log_test "Test 4: Update property value"
    
    # First, get the property ID
    PROP_RESPONSE=$(curl -s -X GET "$API_URL/api/v1/artifacts/$ARTIFACT_ID/properties" \
        -H "X-Tenant-ID: $TENANT_ID")
    
    PROP_ID=$(echo "$PROP_RESPONSE" | jq -r '.properties[] | select(.key=="custom.version") | .id')
    
    if [[ -z "$PROP_ID" || "$PROP_ID" == "null" ]]; then
        fail_test "Could not find property ID"
        return
    fi
    
    # Update the property
    RESPONSE=$(curl -s -w "\n%{http_code}" -X PUT "$API_URL/api/v1/properties/$PROP_ID" \
        -H "Content-Type: application/json" \
        -H "X-Tenant-ID: $TENANT_ID" \
        -d '{
            "value": "2.0.0",
            "tags": ["test", "version", "updated"]
        }')
    
    HTTP_CODE=$(echo "$RESPONSE" | tail -n 1)
    BODY=$(echo "$RESPONSE" | head -n -1)
    
    if [[ "$HTTP_CODE" == "200" ]]; then
        # Verify the value was updated
        NEW_VALUE=$(echo "$BODY" | jq -r '.value')
        if [[ "$NEW_VALUE" == "2.0.0" ]]; then
            pass_test
        else
            fail_test "Value not updated correctly, got: $NEW_VALUE"
        fi
    else
        fail_test "Expected 200, got $HTTP_CODE - $BODY"
    fi
}

# Test 5: Search properties
test_search_properties() {
    log_test "Test 5: Search properties by key pattern"
    
    RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "$API_URL/api/v1/properties/search" \
        -H "Content-Type: application/json" \
        -H "X-Tenant-ID: $TENANT_ID" \
        -d '{
            "key_pattern": "custom.%",
            "limit": 100
        }')
    
    HTTP_CODE=$(echo "$RESPONSE" | tail -n 1)
    BODY=$(echo "$RESPONSE" | head -n -1)
    
    if [[ "$HTTP_CODE" == "200" ]]; then
        COUNT=$(echo "$BODY" | jq '.results | length')
        if [[ "$COUNT" -ge 1 ]]; then
            pass_test
        else
            fail_test "Expected at least 1 result, got $COUNT"
        fi
    else
        fail_test "Expected 200, got $HTTP_CODE - $BODY"
    fi
}

# Test 6: Batch create properties
test_batch_create() {
    log_test "Test 6: Batch create properties"
    
    ARTIFACT_ID_2="test-artifact-batch-$(date +%s)"
    
    RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "$API_URL/api/v1/properties/batch" \
        -H "Content-Type: application/json" \
        -H "X-Tenant-ID: $TENANT_ID" \
        -d '{
            "repository_id": "'$REPO_ID'",
            "properties": [
                {
                    "artifact_id": "'$ARTIFACT_ID_2'",
                    "request": {
                        "key": "custom.env",
                        "value": "production",
                        "value_type": "string"
                    }
                },
                {
                    "artifact_id": "'$ARTIFACT_ID_2'",
                    "request": {
                        "key": "custom.region",
                        "value": "us-east-1",
                        "value_type": "string"
                    }
                },
                {
                    "artifact_id": "'$ARTIFACT_ID_2'",
                    "request": {
                        "key": "custom.replica-count",
                        "value": "3",
                        "value_type": "number"
                    }
                }
            ]
        }')
    
    HTTP_CODE=$(echo "$RESPONSE" | tail -n 1)
    BODY=$(echo "$RESPONSE" | head -n -1)
    
    if [[ "$HTTP_CODE" == "201" ]]; then
        # Verify all 3 properties were created
        COUNT=$(PGPASSWORD=$DB_PASS psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME -tAc \
            "SELECT COUNT(*) FROM artifact_properties WHERE artifact_id = '$ARTIFACT_ID_2';")
        
        if [[ "$COUNT" == "3" ]]; then
            pass_test
        else
            fail_test "Expected 3 properties, found $COUNT in database"
        fi
    else
        fail_test "Expected 201, got $HTTP_CODE - $BODY"
    fi
}

# Test 7: System property protection
test_system_property_protection() {
    log_test "Test 7: System property cannot be created by users"
    
    RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "$API_URL/api/v1/artifacts/$ARTIFACT_ID/properties" \
        -H "Content-Type: application/json" \
        -H "X-Tenant-ID: $TENANT_ID" \
        -d '{
            "repository_id": "'$REPO_ID'",
            "property": {
                "key": "securestor.internal",
                "value": "test",
                "value_type": "string"
            }
        }')
    
    HTTP_CODE=$(echo "$RESPONSE" | tail -n 1)
    
    # Should be rejected (400 Bad Request)
    if [[ "$HTTP_CODE" == "400" ]]; then
        pass_test
    else
        fail_test "Expected 400, got $HTTP_CODE (system properties should be protected)"
    fi
}

# Test 8: Property validation
test_property_validation() {
    log_test "Test 8: Property key validation"
    
    RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "$API_URL/api/v1/artifacts/$ARTIFACT_ID/properties" \
        -H "Content-Type: application/json" \
        -H "X-Tenant-ID: $TENANT_ID" \
        -d '{
            "repository_id": "'$REPO_ID'",
            "property": {
                "key": "invalid key with spaces!",
                "value": "test",
                "value_type": "string"
            }
        }')
    
    HTTP_CODE=$(echo "$RESPONSE" | tail -n 1)
    
    # Should be rejected (400 Bad Request)
    if [[ "$HTTP_CODE" == "400" ]]; then
        pass_test
    else
        fail_test "Expected 400, got $HTTP_CODE (invalid keys should be rejected)"
    fi
}

# Test 9: Delete property
test_delete_property() {
    log_test "Test 9: Delete property"
    
    # Get property ID
    PROP_RESPONSE=$(curl -s -X GET "$API_URL/api/v1/artifacts/$ARTIFACT_ID/properties" \
        -H "X-Tenant-ID: $TENANT_ID")
    
    PROP_ID=$(echo "$PROP_RESPONSE" | jq -r '.properties[] | select(.key=="custom.version") | .id')
    
    if [[ -z "$PROP_ID" || "$PROP_ID" == "null" ]]; then
        fail_test "Could not find property ID"
        return
    fi
    
    # Delete the property
    RESPONSE=$(curl -s -w "\n%{http_code}" -X DELETE "$API_URL/api/v1/properties/$PROP_ID" \
        -H "X-Tenant-ID: $TENANT_ID")
    
    HTTP_CODE=$(echo "$RESPONSE" | tail -n 1)
    
    if [[ "$HTTP_CODE" == "204" ]]; then
        # Verify deletion
        EXISTS=$(PGPASSWORD=$DB_PASS psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME -tAc \
            "SELECT EXISTS(SELECT 1 FROM artifact_properties WHERE id = '$PROP_ID');")
        
        if [[ "$EXISTS" == "f" ]]; then
            pass_test
        else
            fail_test "Property still exists in database after deletion"
        fi
    else
        fail_test "Expected 204, got $HTTP_CODE"
    fi
}

# Test 10: Get statistics
test_get_statistics() {
    log_test "Test 10: Get property statistics"
    
    RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "$API_URL/api/v1/properties/statistics" \
        -H "X-Tenant-ID: $TENANT_ID")
    
    HTTP_CODE=$(echo "$RESPONSE" | tail -n 1)
    BODY=$(echo "$RESPONSE" | head -n -1)
    
    if [[ "$HTTP_CODE" == "200" ]]; then
        TOTAL=$(echo "$BODY" | jq '.total_properties')
        if [[ "$TOTAL" -ge 0 ]]; then
            pass_test
        else
            fail_test "Invalid statistics response"
        fi
    else
        fail_test "Expected 200, got $HTTP_CODE - $BODY"
    fi
}

# Run all tests
run_all_tests() {
    setup
    
    echo ""
    echo "Running tests..."
    echo ""
    
    test_create_simple_property
    test_create_sensitive_property
    test_get_artifact_properties
    test_update_property
    test_search_properties
    test_batch_create
    test_system_property_protection
    test_property_validation
    test_delete_property
    test_get_statistics
    
    cleanup
    
    echo ""
    echo "==================================="
    echo "Test Summary"
    echo "==================================="
    echo "Tests run:    $TESTS_RUN"
    echo -e "Tests passed: ${GREEN}$TESTS_PASSED${NC}"
    echo -e "Tests failed: ${RED}$TESTS_FAILED${NC}"
    echo ""
    
    if [[ $TESTS_FAILED -eq 0 ]]; then
        echo -e "${GREEN}All tests passed!${NC}"
        exit 0
    else
        echo -e "${RED}Some tests failed.${NC}"
        exit 1
    fi
}

# Main execution
case "${1:-all}" in
    setup)
        setup
        ;;
    cleanup)
        cleanup
        ;;
    all)
        run_all_tests
        ;;
    *)
        echo "Usage: $0 {setup|cleanup|all}"
        echo "  setup   - Setup test environment"
        echo "  cleanup - Clean up test data"
        echo "  all     - Run all tests (default)"
        exit 1
        ;;
esac
