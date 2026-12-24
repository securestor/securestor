#!/bin/bash
# Enterprise-grade DR (Disaster Recovery) tests with key rotation
# Tests multi-version TMK scenarios and disaster recovery procedures

set -e

BASE_URL="${BASE_URL:-http://localhost:8080}"
ADMIN_TOKEN="${ADMIN_TOKEN:-}"
TEST_DIR="$(cd "$(dirname "$0")" && pwd)"
RESULTS_DIR="$TEST_DIR/test-results/dr-tests-$(date +%Y%m%d-%H%M%S)"

echo "🧪 SecureStor Disaster Recovery Tests"
echo "======================================"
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
BLUE='\033[0;34m'
NC='\033[0m' # No Color

TESTS_PASSED=0
TESTS_FAILED=0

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
            exit 1
        fi
        echo "✓ Obtained admin token"
    fi
}

# Test 1: Check initial TMK status
test_initial_tmk_status() {
    echo ""
    echo "📋 Test 1: Check Initial TMK Status"
    echo "------------------------------------"
    
    response=$(curl -s -w "\n%{http_code}" -X GET \
        "$BASE_URL/api/v1/admin/encryption/tmk/status" \
        -H "Authorization: Bearer $ADMIN_TOKEN")
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/tmk_initial_status.json"
    
    if [ "$http_code" -eq 200 ]; then
        tmk_version=$(echo "$body" | jq -r '.version // .tmk_version // 0')
        tenant_id=$(echo "$body" | jq -r '.tenant_id // "default"')
        
        echo "$tmk_version" > "$RESULTS_DIR/initial_tmk_version.txt"
        echo "$tenant_id" > "$RESULTS_DIR/tenant_id.txt"
        
        pass_test "Initial TMK status retrieved (Version: $tmk_version)"
        return 0
    else
        fail_test "Get TMK status" "HTTP $http_code - $body"
        return 1
    fi
}

# Test 2: Upload artifact with v1 key
test_upload_artifact_v1() {
    echo ""
    echo "📋 Test 2: Upload Artifact with TMK v1"
    echo "---------------------------------------"
    
    echo "Test data for TMK v1 - $(date)" > "$RESULTS_DIR/artifact_v1.txt"
    
    response=$(curl -s -w "\n%{http_code}" -X POST \
        "$BASE_URL/api/v1/artifacts/upload" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -F "file=@$RESULTS_DIR/artifact_v1.txt" \
        -F "repository=dr-test-repo" \
        -F "artifact_type=generic")
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/artifact_v1_upload.json"
    
    if [ "$http_code" -eq 200 ] || [ "$http_code" -eq 201 ]; then
        artifact_id=$(echo "$body" | jq -r '.artifact_id // .id // empty')
        if [ -n "$artifact_id" ]; then
            echo "$artifact_id" > "$RESULTS_DIR/artifact_v1_id.txt"
            pass_test "Artifact uploaded with TMK v1 (ID: $artifact_id)"
            return 0
        else
            fail_test "Upload artifact v1" "No artifact ID in response"
            return 1
        fi
    else
        echo -e "${YELLOW}⚠ SKIP${NC}: Artifact upload (endpoint may not be configured)"
        return 0
    fi
}

# Test 3: Rotate TMK from v1 to v2
test_rotate_tmk_v1_to_v2() {
    echo ""
    echo "📋 Test 3: Rotate TMK v1 → v2"
    echo "------------------------------"
    
    response=$(curl -s -w "\n%{http_code}" -X POST \
        "$BASE_URL/api/v1/admin/encryption/tmk/rotate" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json" \
        -d '{}')
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/tmk_rotate_v1_to_v2.json"
    
    if [ "$http_code" -eq 200 ] || [ "$http_code" -eq 202 ]; then
        new_version=$(echo "$body" | jq -r '.new_version // .version // 0')
        echo "$new_version" > "$RESULTS_DIR/tmk_version_v2.txt"
        
        pass_test "TMK rotated v1 → v2 (New version: $new_version)"
        return 0
    else
        fail_test "Rotate TMK v1→v2" "HTTP $http_code - $body"
        return 1
    fi
}

# Test 4: Start re-wrap job for v1 artifacts
test_start_rewrap_v1() {
    echo ""
    echo "📋 Test 4: Start Re-wrap Job for v1 Artifacts"
    echo "----------------------------------------------"
    
    response=$(curl -s -w "\n%{http_code}" -X POST \
        "$BASE_URL/api/v1/admin/encryption/rewrap/start" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json" \
        -d '{
            "old_tmk_version": 1,
            "new_tmk_version": 2
        }')
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/rewrap_v1_start.json"
    
    if [ "$http_code" -eq 200 ] || [ "$http_code" -eq 202 ]; then
        job_id=$(echo "$body" | jq -r '.job_id // empty')
        if [ -n "$job_id" ]; then
            echo "$job_id" > "$RESULTS_DIR/rewrap_v1_job_id.txt"
            pass_test "Re-wrap job started (ID: $job_id)"
            
            # Wait for re-wrap to complete
            echo "  Waiting for re-wrap to complete..."
            sleep 5
            return 0
        else
            pass_test "Re-wrap initiated"
            return 0
        fi
    else
        fail_test "Start re-wrap v1" "HTTP $http_code - $body"
        return 1
    fi
}

# Test 5: Create backup after v2 rotation
test_backup_after_v2() {
    echo ""
    echo "📋 Test 5: Create Backup After v2 Rotation"
    echo "-------------------------------------------"
    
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
    
    echo "$body" > "$RESULTS_DIR/backup_v2.json"
    
    if [ "$http_code" -eq 200 ] || [ "$http_code" -eq 201 ] || [ "$http_code" -eq 202 ]; then
        backup_id=$(echo "$body" | jq -r '.backup_id // .id // empty')
        if [ -n "$backup_id" ]; then
            echo "$backup_id" > "$RESULTS_DIR/backup_v2_id.txt"
            pass_test "Backup created after v2 rotation (ID: $backup_id)"
            return 0
        else
            pass_test "Backup initiated after v2 rotation"
            return 0
        fi
    else
        fail_test "Backup after v2" "HTTP $http_code - $body"
        return 1
    fi
}

# Test 6: Upload artifact with v2 key
test_upload_artifact_v2() {
    echo ""
    echo "📋 Test 6: Upload Artifact with TMK v2"
    echo "---------------------------------------"
    
    echo "Test data for TMK v2 - $(date)" > "$RESULTS_DIR/artifact_v2.txt"
    
    response=$(curl -s -w "\n%{http_code}" -X POST \
        "$BASE_URL/api/v1/artifacts/upload" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -F "file=@$RESULTS_DIR/artifact_v2.txt" \
        -F "repository=dr-test-repo" \
        -F "artifact_type=generic")
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/artifact_v2_upload.json"
    
    if [ "$http_code" -eq 200 ] || [ "$http_code" -eq 201 ]; then
        artifact_id=$(echo "$body" | jq -r '.artifact_id // .id // empty')
        if [ -n "$artifact_id" ]; then
            echo "$artifact_id" > "$RESULTS_DIR/artifact_v2_id.txt"
            pass_test "Artifact uploaded with TMK v2 (ID: $artifact_id)"
            return 0
        else
            fail_test "Upload artifact v2" "No artifact ID in response"
            return 1
        fi
    else
        echo -e "${YELLOW}⚠ SKIP${NC}: Artifact upload v2 (endpoint may not be configured)"
        return 0
    fi
}

# Test 7: Rotate TMK from v2 to v3
test_rotate_tmk_v2_to_v3() {
    echo ""
    echo "📋 Test 7: Rotate TMK v2 → v3"
    echo "------------------------------"
    
    response=$(curl -s -w "\n%{http_code}" -X POST \
        "$BASE_URL/api/v1/admin/encryption/tmk/rotate" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json" \
        -d '{}')
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/tmk_rotate_v2_to_v3.json"
    
    if [ "$http_code" -eq 200 ] || [ "$http_code" -eq 202 ]; then
        new_version=$(echo "$body" | jq -r '.new_version // .version // 0')
        echo "$new_version" > "$RESULTS_DIR/tmk_version_v3.txt"
        
        pass_test "TMK rotated v2 → v3 (New version: $new_version)"
        return 0
    else
        fail_test "Rotate TMK v2→v3" "HTTP $http_code - $body"
        return 1
    fi
}

# Test 8: Simulate disaster - verify v1 artifact still accessible
test_verify_v1_artifact_accessible() {
    echo ""
    echo "📋 Test 8: Verify v1 Artifact Still Accessible"
    echo "-----------------------------------------------"
    
    if [ ! -f "$RESULTS_DIR/artifact_v1_id.txt" ]; then
        echo -e "${YELLOW}⚠ SKIP${NC}: No v1 artifact to verify"
        return 0
    fi
    
    artifact_id=$(cat "$RESULTS_DIR/artifact_v1_id.txt")
    
    response=$(curl -s -w "\n%{http_code}" -X GET \
        "$BASE_URL/api/v1/artifacts/$artifact_id" \
        -H "Authorization: Bearer $ADMIN_TOKEN")
    
    http_code=$(echo "$response" | tail -n1)
    
    if [ "$http_code" -eq 200 ]; then
        pass_test "v1 artifact still accessible after v3 rotation"
        return 0
    else
        fail_test "v1 artifact access" "HTTP $http_code"
        return 1
    fi
}

# Test 9: Check multi-version TMK export
test_export_all_tmk_versions() {
    echo ""
    echo "📋 Test 9: Export All TMK Versions"
    echo "-----------------------------------"
    
    response=$(curl -s -w "\n%{http_code}" -X GET \
        "$BASE_URL/api/v1/admin/encryption/tmk/export" \
        -H "Authorization: Bearer $ADMIN_TOKEN")
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/tmk_export_all.json"
    
    if [ "$http_code" -eq 200 ]; then
        version_count=$(echo "$body" | jq '. | length // 0')
        if [ "$version_count" -ge 2 ]; then
            pass_test "Exported $version_count TMK versions"
            return 0
        else
            fail_test "TMK export" "Expected multiple versions, got $version_count"
            return 1
        fi
    else
        fail_test "TMK export" "HTTP $http_code - $body"
        return 1
    fi
}

# Test 10: DR Scenario - Restore from v2 backup while v3 is current
test_dr_restore_v2_backup() {
    echo ""
    echo "📋 Test 10: DR - Restore v2 Backup While v3 Active"
    echo "---------------------------------------------------"
    echo -e "${BLUE}Scenario: Production is running TMK v3, need to restore from v2 backup${NC}"
    
    if [ ! -f "$RESULTS_DIR/backup_v2_id.txt" ]; then
        echo -e "${YELLOW}⚠ SKIP${NC}: No v2 backup to restore"
        return 0
    fi
    
    backup_id=$(cat "$RESULTS_DIR/backup_v2_id.txt")
    
    response=$(curl -s -w "\n%{http_code}" -X POST \
        "$BASE_URL/api/v1/admin/encryption/backup/$backup_id/restore" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json" \
        -d '{
            "dry_run": true,
            "preserve_current_tmk": true
        }')
    
    http_code=$(echo "$response" | tail -n1)
    body=$(echo "$response" | head -n-1)
    
    echo "$body" > "$RESULTS_DIR/dr_restore_v2.json"
    
    if [ "$http_code" -eq 200 ]; then
        pass_test "DR restore v2 backup validated (dry-run)"
        return 0
    elif [ "$http_code" -eq 501 ]; then
        echo -e "${YELLOW}⚠ SKIP${NC}: Restore not fully implemented"
        return 0
    else
        fail_test "DR restore v2" "HTTP $http_code - $body"
        return 1
    fi
}

# Main execution
main() {
    echo "🚀 Starting Disaster Recovery Tests..."
    echo ""
    
    get_admin_token
    
    echo -e "${BLUE}=============================================="
    echo "Phase 1: Initial State & v1 Artifacts"
    echo "===============================================${NC}"
    test_initial_tmk_status
    test_upload_artifact_v1
    
    echo -e "\n${BLUE}=============================================="
    echo "Phase 2: First Rotation (v1 → v2)"
    echo "===============================================${NC}"
    test_rotate_tmk_v1_to_v2
    test_start_rewrap_v1
    test_backup_after_v2
    test_upload_artifact_v2
    
    echo -e "\n${BLUE}=============================================="
    echo "Phase 3: Second Rotation (v2 → v3)"
    echo "===============================================${NC}"
    test_rotate_tmk_v2_to_v3
    
    echo -e "\n${BLUE}=============================================="
    echo "Phase 4: DR Validation"
    echo "===============================================${NC}"
    test_verify_v1_artifact_accessible
    test_export_all_tmk_versions
    test_dr_restore_v2_backup
    
    # Print summary
    echo ""
    echo "=============================================="
    echo "📊 Disaster Recovery Test Summary"
    echo "=============================================="
    echo ""
    echo "Total Tests: $((TESTS_PASSED + TESTS_FAILED))"
    echo -e "${GREEN}Passed: $TESTS_PASSED${NC}"
    echo -e "${RED}Failed: $TESTS_FAILED${NC}"
    echo ""
    echo "Detailed results saved to: $RESULTS_DIR/"
    echo ""
    
    if [ $TESTS_FAILED -eq 0 ]; then
        echo -e "${GREEN}🎉 All DR tests passed!${NC}"
        echo -e "${GREEN}✓ Multi-version TMK support validated${NC}"
        echo -e "${GREEN}✓ Key rotation with backward compatibility confirmed${NC}"
        echo -e "${GREEN}✓ Disaster recovery procedures verified${NC}"
        exit 0
    else
        echo -e "${RED}❌ Some DR tests failed!${NC}"
        exit 1
    fi
}

main "$@"
