#!/bin/bash

#############################################################################
# Air-Gapped Mode End-to-End Test Script
#
# This script tests the complete air-gapped bundle workflow:
# 1. Create a transfer bundle with artifacts
# 2. Export the bundle
# 3. Verify bundle integrity
# 4. Import bundle into target environment
# 5. Validate imported artifacts
#
# Usage: ./test_air_gapped_mode.sh
#############################################################################

set -e

# Configuration
API_URL="${API_URL:-http://localhost:8080/api/v1}"
AUTH_TOKEN="${AUTH_TOKEN:-}"
TENANT_ID="${TENANT_ID:-tenant-1}"
TEST_DIR="./test_air_gapped"
BUNDLE_DIR="${TEST_DIR}/bundles"
ARTIFACT_DIR="${TEST_DIR}/artifacts"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Test counters
TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

test_result() {
    TESTS_RUN=$((TESTS_RUN + 1))
    if [ $1 -eq 0 ]; then
        TESTS_PASSED=$((TESTS_PASSED + 1))
        log_info "✓ $2"
    else
        TESTS_FAILED=$((TESTS_FAILED + 1))
        log_error "✗ $2"
    fi
}

setup() {
    log_info "Setting up test environment..."
    
    # Create test directories
    mkdir -p "$BUNDLE_DIR"
    mkdir -p "$ARTIFACT_DIR"
    
    # Create test artifacts
    for i in {1..5}; do
        echo "Test artifact $i content" > "${ARTIFACT_DIR}/test-artifact-${i}.txt"
        echo "package.json" > "${ARTIFACT_DIR}/package-${i}.json"
    done
    
    log_info "Test environment ready"
}

cleanup() {
    log_info "Cleaning up test environment..."
    rm -rf "$TEST_DIR"
}

# Test 3: Create a transfer bundle
test_create_bundle() {
    log_info "Test 3: Creating transfer bundle..."
    
    local response=$(curl -s -w "\n%{http_code}" -X POST \
        "${API_URL}/enterprise/air-gapped/bundles/create" \
        -H "Authorization: Bearer ${AUTH_TOKEN}" \
        -H "Content-Type: application/json" \
        -d '{
            "bundle_name": "test-bundle-v1",
            "bundle_type": "selective",
            "artifact_ids": ["artifact-1", "artifact-2", "artifact-3"],
            "include_signatures": true,
            "include_scan_results": true,
            "resolve_dependencies": true
        }')
    
    local http_code=$(echo "$response" | tail -n1)
    local body=$(echo "$response" | sed '$d')
    
    if [ "$http_code" = "200" ]; then
        BUNDLE_ID=$(echo "$body" | jq -r '.bundle_id')
        test_result 0 "Bundle created: $BUNDLE_ID"
        echo "$body" | jq .
    else
        test_result 1 "Failed to create bundle (HTTP $http_code)"
        echo "$body"
    fi
}

# Test 4: List bundles
test_list_bundles() {
    log_info "Test 4: Listing bundles..."
    
    local response=$(curl -s -w "\n%{http_code}" \
        "${API_URL}/enterprise/air-gapped/bundles" \
        -H "Authorization: Bearer ${AUTH_TOKEN}")
    
    local http_code=$(echo "$response" | tail -n1)
    local body=$(echo "$response" | sed '$d')
    
    if [ "$http_code" = "200" ]; then
        local bundle_count=$(echo "$body" | jq -r '.total')
        test_result 0 "Found $bundle_count bundles"
        echo "$body" | jq .
    else
        test_result 1 "Failed to list bundles (HTTP $http_code)"
    fi
}

# Test 5: Get bundle details
test_get_bundle_details() {
    log_info "Test 5: Getting bundle details..."
    
    if [ -z "$BUNDLE_ID" ]; then
        log_warn "Skipping: No bundle ID available"
        return
    fi
    
    local response=$(curl -s -w "\n%{http_code}" \
        "${API_URL}/enterprise/air-gapped/bundles/${BUNDLE_ID}" \
        -H "Authorization: Bearer ${AUTH_TOKEN}")
    
    local http_code=$(echo "$response" | tail -n1)
    local body=$(echo "$response" | sed '$d')
    
    if [ "$http_code" = "200" ]; then
        test_result 0 "Retrieved bundle details"
        echo "$body" | jq .
    else
        test_result 1 "Failed to get bundle details (HTTP $http_code)"
    fi
}

# Test 6: Download bundle
test_download_bundle() {
    log_info "Test 6: Downloading bundle..."
    
    if [ -z "$BUNDLE_ID" ]; then
        log_warn "Skipping: No bundle ID available"
        return
    fi
    
    local output_file="${BUNDLE_DIR}/${BUNDLE_ID}.tar.gz"
    
    curl -s -o "$output_file" \
        "${API_URL}/enterprise/air-gapped/bundles/${BUNDLE_ID}/download" \
        -H "Authorization: Bearer ${AUTH_TOKEN}"
    
    if [ -f "$output_file" ] && [ -s "$output_file" ]; then
        local file_size=$(stat -f%z "$output_file" 2>/dev/null || stat -c%s "$output_file" 2>/dev/null)
        test_result 0 "Bundle downloaded successfully ($file_size bytes)"
        DOWNLOADED_BUNDLE="$output_file"
    else
        test_result 1 "Failed to download bundle"
    fi
}

# Test 7: Verify bundle integrity
test_verify_bundle() {
    log_info "Test 7: Verifying bundle integrity..."
    
    if [ -z "$BUNDLE_ID" ]; then
        log_warn "Skipping: No bundle ID available"
        return
    fi
    
    local response=$(curl -s -w "\n%{http_code}" -X POST \
        "${API_URL}/enterprise/air-gapped/bundles/${BUNDLE_ID}/verify" \
        -H "Authorization: Bearer ${AUTH_TOKEN}")
    
    local http_code=$(echo "$response" | tail -n1)
    local body=$(echo "$response" | sed '$d')
    
    if [ "$http_code" = "200" ]; then
        local verified=$(echo "$body" | jq -r '.verified')
        if [ "$verified" = "true" ]; then
            test_result 0 "Bundle integrity verified"
        else
            test_result 1 "Bundle integrity verification failed"
        fi
        echo "$body" | jq .
    else
        test_result 1 "Failed to verify bundle (HTTP $http_code)"
    fi
}

# Test 8: Extract and inspect bundle
test_extract_bundle() {
    log_info "Test 8: Extracting and inspecting bundle..."
    
    if [ -z "$DOWNLOADED_BUNDLE" ] || [ ! -f "$DOWNLOADED_BUNDLE" ]; then
        log_warn "Skipping: No downloaded bundle available"
        return
    fi
    
    local extract_dir="${BUNDLE_DIR}/extracted"
    mkdir -p "$extract_dir"
    
    tar -xzf "$DOWNLOADED_BUNDLE" -C "$extract_dir"
    
    if [ -f "${extract_dir}/manifest.json" ]; then
        test_result 0 "Bundle extracted successfully"
        log_info "Manifest contents:"
        cat "${extract_dir}/manifest.json" | jq .
    else
        test_result 1 "Failed to extract bundle or manifest not found"
    fi
}

# Test 9: Import bundle (simulation)
test_import_bundle() {
    log_info "Test 9: Importing bundle..."
    
    if [ -z "$DOWNLOADED_BUNDLE" ] || [ ! -f "$DOWNLOADED_BUNDLE" ]; then
        log_warn "Skipping: No downloaded bundle available"
        return
    fi
    
    local response=$(curl -s -w "\n%{http_code}" -X POST \
        "${API_URL}/enterprise/air-gapped/bundles/import" \
        -H "Authorization: Bearer ${AUTH_TOKEN}" \
        -F "bundle=@${DOWNLOADED_BUNDLE}" \
        -F "skip_existing=true" \
        -F "verify_checksum=true" \
        -F "verify_artifacts=true" \
        -F "import_signatures=true")
    
    local http_code=$(echo "$response" | tail -n1)
    local body=$(echo "$response" | sed '$d')
    
    if [ "$http_code" = "200" ]; then
        local success_count=$(echo "$body" | jq -r '.result.success_count // 0')
        test_result 0 "Bundle imported successfully ($success_count artifacts)"
        echo "$body" | jq .
    else
        test_result 1 "Failed to import bundle (HTTP $http_code)"
        echo "$body"
    fi
}

# Test 12: Delete bundle
test_delete_bundle() {
    log_info "Test 12: Deleting bundle..."
    
    if [ -z "$BUNDLE_ID" ]; then
        log_warn "Skipping: No bundle ID available"
        return
    fi
    
    local response=$(curl -s -w "\n%{http_code}" -X DELETE \
        "${API_URL}/enterprise/air-gapped/bundles/${BUNDLE_ID}" \
        -H "Authorization: Bearer ${AUTH_TOKEN}")
    
    local http_code=$(echo "$response" | tail -n1)
    local body=$(echo "$response" | sed '$d')
    
    if [ "$http_code" = "200" ]; then
        test_result 0 "Bundle deleted successfully"
    else
        test_result 1 "Failed to delete bundle (HTTP $http_code)"
    fi
}

# Performance test: Large bundle creation
test_large_bundle_performance() {
    log_info "Performance Test: Creating large bundle..."
    
    local start_time=$(date +%s)
    
    local response=$(curl -s -w "\n%{http_code}" -X POST \
        "${API_URL}/enterprise/air-gapped/bundles/create" \
        -H "Authorization: Bearer ${AUTH_TOKEN}" \
        -H "Content-Type: application/json" \
        -d '{
            "bundle_name": "large-test-bundle",
            "bundle_type": "full",
            "artifact_ids": [],
            "include_signatures": true,
            "include_scan_results": true,
            "resolve_dependencies": true
        }')
    
    local end_time=$(date +%s)
    local duration=$((end_time - start_time))
    
    local http_code=$(echo "$response" | tail -n1)
    
    if [ "$http_code" = "200" ]; then
        test_result 0 "Large bundle created in ${duration}s"
    else
        test_result 1 "Failed to create large bundle"
    fi
}

# Security test: Tamper detection
test_tamper_detection() {
    log_info "Security Test: Testing tamper detection..."
    
    if [ -z "$DOWNLOADED_BUNDLE" ] || [ ! -f "$DOWNLOADED_BUNDLE" ]; then
        log_warn "Skipping: No downloaded bundle available"
        return
    fi
    
    # Create tampered bundle
    local tampered_bundle="${BUNDLE_DIR}/tampered.tar.gz"
    cp "$DOWNLOADED_BUNDLE" "$tampered_bundle"
    echo "tampered data" >> "$tampered_bundle"
    
    # Try to import tampered bundle
    local response=$(curl -s -w "\n%{http_code}" -X POST \
        "${API_URL}/enterprise/air-gapped/bundles/import" \
        -H "Authorization: Bearer ${AUTH_TOKEN}" \
        -F "bundle=@${tampered_bundle}" \
        -F "verify_checksum=true")
    
    local http_code=$(echo "$response" | tail -n1)
    
    # Should fail due to checksum mismatch
    if [ "$http_code" != "200" ]; then
        test_result 0 "Tamper detection working (rejected tampered bundle)"
    else
        test_result 1 "Tamper detection failed (accepted tampered bundle)"
    fi
    
    rm -f "$tampered_bundle"
}

# Main execution
main() {
    echo ""
    echo "=========================================="
    echo "Air-Gapped Mode End-to-End Test Suite"
    echo "=========================================="
    echo ""
    
    # Check dependencies
    command -v curl >/dev/null 2>&1 || { log_error "curl is required but not installed. Aborting."; exit 1; }
    command -v jq >/dev/null 2>&1 || { log_error "jq is required but not installed. Aborting."; exit 1; }
    
    # Setup
    setup
    
    # Run tests
    test_create_bundle
    sleep 1
    test_list_bundles
    sleep 1
    test_get_bundle_details
    sleep 1
    test_download_bundle
    sleep 1
    test_verify_bundle
    sleep 1
    test_extract_bundle
    sleep 1
    test_import_bundle
    sleep 1
    
    # Performance tests
    test_large_bundle_performance
    sleep 1
    
    # Security tests
    test_tamper_detection
    sleep 1
    
    # Cleanup test
    test_delete_bundle
    
    # Cleanup
    cleanup
    
    # Summary
    echo ""
    echo "=========================================="
    echo "Test Summary"
    echo "=========================================="
    echo "Total tests run: $TESTS_RUN"
    echo -e "${GREEN}Tests passed: $TESTS_PASSED${NC}"
    echo -e "${RED}Tests failed: $TESTS_FAILED${NC}"
    echo "=========================================="
    echo ""
    
    if [ $TESTS_FAILED -eq 0 ]; then
        log_info "All tests passed!"
        exit 0
    else
        log_error "Some tests failed!"
        exit 1
    fi
}

# Run main function
main "$@"
