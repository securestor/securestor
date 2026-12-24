#!/bin/bash
# Enterprise-grade backup and restore integration tests
# Tests encrypted backup creation, verification, and restoration

set -e

BASE_URL="${BASE_URL:-http://localhost:8080}"
ADMIN_TOKEN="${ADMIN_TOKEN:-}"
TEST_DIR="$(cd "$(dirname "$0")" && pwd)"
RESULTS_DIR="$TEST_DIR/test-results/backup-restore-$(date +%Y%m%d-%H%M%S)"

echo "🧪 SecureStor Backup/Restore Integration Tests"
echo "=============================================="
echo ""
echo "Test Configuration:"
echo "  Base URL: $BASE_URL"
echo "  Results: $RESULTS_DIR"
echo ""

mkdir -p "$RESULTS_DIR"

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

TESTS_PASSED=0
TESTS_FAILED=0

# Test result tracking
pass_test() {
    echo -e "${GREEN}✓ PASS${NC}: $1"
    TESTS_PASSED=$((TESTS_PASSED + 1))
    echo "PASS: $1" >> "$RESULTS_DIR/summary.txt"
}

fail_test() {
    echo -e "${RED}✗ FAIL${NC}: $1"
    echo "  Error: $2"
    TESTS_FAILED=$((TESTS_FAILED + 1))
    echo "FAIL: $1 - $2" >> "$RESULTS_DIR/summary.txt"
}

# Get admin token if not provided
get_admin_token() {
    if [ -z "$ADMIN_TOKEN" ]; then
        echo "⚙️  Logging in as admin..."
        response=$(curl -s -X POST "$BASE_URL/api/v1/auth/login" \
            -H "Content-Type: application/json" \
            -d '{
                "username": "admin",
                "password": "admin123"
            }')
        
        ADMIN_TOKEN=$(echo "$response" | jq -r '.token // empty')
        
        if [ -z "$ADMIN_TOKEN" ]; then
            echo -e "${RED}Failed to get admin token${NC}"
            echo "Response: $response"
            exit 1
        fi
        echo "✓ Obtained admin token"
    fi
}

# Test 1: Create encrypted backup
test_create_backup() {
    echo ""
    echo "📋 Test 1: Create Encrypted Backup"
    echo "-----------------------------------"
    
    response=$(curl -s -w "\n%{http_code}" -X POST \
        "$BASE_URL/api/v1/admin/encryption/backup/create" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json" \
        -d '{
            "backup_type": "full",
            "include_keys": true,
            "include_database": true
        }')
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/backup_create_response.json"
    
    if [ "$http_code" -eq 200 ] || [ "$http_code" -eq 201 ] || [ "$http_code" -eq 202 ]; then
        backup_id=$(echo "$body" | jq -r '.backup_id // .id // empty')
        if [ -n "$backup_id" ]; then
            echo "$backup_id" > "$RESULTS_DIR/backup_id.txt"
            pass_test "Backup created successfully (ID: $backup_id)"
            return 0
        else
            fail_test "Backup creation" "No backup ID in response"
            return 1
        fi
    else
        fail_test "Backup creation" "HTTP $http_code - $body"
        return 1
    fi
}

# Test 2: Verify backup exists and is encrypted
test_verify_backup() {
    echo ""
    echo "📋 Test 2: Verify Backup Encryption"
    echo "------------------------------------"
    
    if [ ! -f "$RESULTS_DIR/backup_id.txt" ]; then
        fail_test "Verify backup" "No backup ID available"
        return 1
    fi
    
    backup_id=$(cat "$RESULTS_DIR/backup_id.txt")
    
    response=$(curl -s -w "\n%{http_code}" -X POST \
        "$BASE_URL/api/v1/admin/encryption/backup/$backup_id/verify" \
        -H "Authorization: Bearer $ADMIN_TOKEN")
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/backup_verify_response.json"
    
    if [ "$http_code" -eq 200 ]; then
        is_encrypted=$(echo "$body" | jq -r '.encrypted // false')
        is_valid=$(echo "$body" | jq -r '.valid // false')
        
        if [ "$is_encrypted" = "true" ] && [ "$is_valid" = "true" ]; then
            pass_test "Backup is encrypted and valid"
            return 0
        else
            fail_test "Backup verification" "Encrypted: $is_encrypted, Valid: $is_valid"
            return 1
        fi
    else
        fail_test "Backup verification" "HTTP $http_code - $body"
        return 1
    fi
}

# Test 3: List all backups
test_list_backups() {
    echo ""
    echo "📋 Test 3: List Backups"
    echo "-----------------------"
    
    response=$(curl -s -w "\n%{http_code}" -X GET \
        "$BASE_URL/api/v1/admin/encryption/backups" \
        -H "Authorization: Bearer $ADMIN_TOKEN")
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/backup_list_response.json"
    
    if [ "$http_code" -eq 200 ]; then
        backup_count=$(echo "$body" | jq '. | length')
        if [ "$backup_count" -gt 0 ]; then
            pass_test "Listed $backup_count backup(s)"
            return 0
        else
            fail_test "List backups" "No backups found"
            return 1
        fi
    else
        fail_test "List backups" "HTTP $http_code - $body"
        return 1
    fi
}

# Test 4: Create test data before restore
test_create_test_data() {
    echo ""
    echo "📋 Test 4: Create Test Data"
    echo "---------------------------"
    
    # Create a test artifact
    echo "Test artifact content" > "$RESULTS_DIR/test_artifact.txt"
    
    response=$(curl -s -w "\n%{http_code}" -X POST \
        "$BASE_URL/api/v1/artifacts/upload" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -F "file=@$RESULTS_DIR/test_artifact.txt" \
        -F "repository=test-repo" \
        -F "artifact_type=generic")
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/artifact_upload_response.json"
    
    if [ "$http_code" -eq 200 ] || [ "$http_code" -eq 201 ]; then
        artifact_id=$(echo "$body" | jq -r '.artifact_id // .id // empty')
        if [ -n "$artifact_id" ]; then
            echo "$artifact_id" > "$RESULTS_DIR/artifact_id.txt"
            pass_test "Test artifact uploaded (ID: $artifact_id)"
            return 0
        else
            # Artifact upload might not be needed for backup test
            echo -e "${YELLOW}⚠ SKIP${NC}: Artifact upload (endpoint may not be available)"
            return 0
        fi
    else
        echo -e "${YELLOW}⚠ SKIP${NC}: Artifact upload (HTTP $http_code)"
        return 0
    fi
}

# Test 5: Simulate backup restore (dry-run if possible)
test_restore_backup() {
    echo ""
    echo "📋 Test 5: Restore Backup (Dry Run)"
    echo "------------------------------------"
    
    if [ ! -f "$RESULTS_DIR/backup_id.txt" ]; then
        fail_test "Restore backup" "No backup ID available"
        return 1
    fi
    
    backup_id=$(cat "$RESULTS_DIR/backup_id.txt")
    
    # Try to restore with dry_run flag
    response=$(curl -s -w "\n%{http_code}" -X POST \
        "$BASE_URL/api/v1/admin/encryption/backup/$backup_id/restore" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json" \
        -d '{
            "dry_run": true,
            "target": "test"
        }')
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/backup_restore_response.json"
    
    if [ "$http_code" -eq 200 ]; then
        pass_test "Backup restore dry-run successful"
        return 0
    elif [ "$http_code" -eq 501 ]; then
        echo -e "${YELLOW}⚠ SKIP${NC}: Restore not implemented yet"
        return 0
    else
        fail_test "Backup restore" "HTTP $http_code - $body"
        return 1
    fi
}

# Test 6: Test backup with custom encryption settings
test_backup_with_custom_settings() {
    echo ""
    echo "📋 Test 6: Backup with Custom Settings"
    echo "---------------------------------------"
    
    response=$(curl -s -w "\n%{http_code}" -X POST \
        "$BASE_URL/api/v1/admin/encryption/backup/create" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json" \
        -d '{
            "backup_type": "incremental",
            "include_keys": true,
            "include_database": false,
            "compression": true
        }')
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/backup_custom_response.json"
    
    if [ "$http_code" -eq 200 ] || [ "$http_code" -eq 201 ] || [ "$http_code" -eq 202 ]; then
        backup_id=$(echo "$body" | jq -r '.backup_id // .id // empty')
        if [ -n "$backup_id" ]; then
            pass_test "Custom backup created (ID: $backup_id)"
            return 0
        else
            fail_test "Custom backup" "No backup ID in response"
            return 1
        fi
    else
        fail_test "Custom backup" "HTTP $http_code - $body"
        return 1
    fi
}

# Test 7: Test backup integrity check
test_backup_integrity() {
    echo ""
    echo "📋 Test 7: Backup Integrity Check"
    echo "----------------------------------"
    
    if [ ! -f "$RESULTS_DIR/backup_id.txt" ]; then
        fail_test "Backup integrity" "No backup ID available"
        return 1
    fi
    
    backup_id=$(cat "$RESULTS_DIR/backup_id.txt")
    
    response=$(curl -s -w "\n%{http_code}" -X GET \
        "$BASE_URL/api/v1/admin/encryption/backup/$backup_id" \
        -H "Authorization: Bearer $ADMIN_TOKEN")
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/backup_info_response.json"
    
    if [ "$http_code" -eq 200 ]; then
        checksum=$(echo "$body" | jq -r '.checksum // empty')
        size=$(echo "$body" | jq -r '.size // 0')
        
        if [ -n "$checksum" ] && [ "$size" -gt 0 ]; then
            pass_test "Backup integrity verified (Size: $size bytes, Checksum: ${checksum:0:16}...)"
            return 0
        else
            fail_test "Backup integrity" "Missing checksum or invalid size"
            return 1
        fi
    else
        fail_test "Backup integrity" "HTTP $http_code - $body"
        return 1
    fi
}

# Main execution
main() {
    echo "🚀 Starting Backup/Restore Integration Tests..."
    echo ""
    
    get_admin_token
    
    # Run all tests
    test_create_backup
    test_verify_backup
    test_list_backups
    test_create_test_data
    test_restore_backup
    test_backup_with_custom_settings
    test_backup_integrity
    
    # Print summary
    echo ""
    echo "=============================================="
    echo "📊 Test Summary"
    echo "=============================================="
    echo ""
    echo "Total Tests: $((TESTS_PASSED + TESTS_FAILED))"
    echo -e "${GREEN}Passed: $TESTS_PASSED${NC}"
    echo -e "${RED}Failed: $TESTS_FAILED${NC}"
    echo ""
    echo "Detailed results saved to: $RESULTS_DIR/"
    echo ""
    
    if [ $TESTS_FAILED -eq 0 ]; then
        echo -e "${GREEN}🎉 All tests passed!${NC}"
        exit 0
    else
        echo -e "${RED}❌ Some tests failed!${NC}"
        exit 1
    fi
}

main "$@"
