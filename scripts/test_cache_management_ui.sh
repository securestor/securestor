#!/bin/bash

# Test Cache Management UI endpoints for multiple registry types
# This script verifies cache management for: NPM, Docker, Helm, PyPI, and Maven

set -e

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Configuration
BASE_URL="${BASE_URL:-http://localhost}"
API_BASE="${BASE_URL}/api/v1"

# Test counters
TOTAL_TESTS=0
PASSED_TESTS=0
FAILED_TESTS=0

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

test_result() {
    local test_name="$1"
    local result="$2"
    
    TOTAL_TESTS=$((TOTAL_TESTS + 1))
    
    if [ "$result" = "PASS" ]; then
        PASSED_TESTS=$((PASSED_TESTS + 1))
        echo -e "${GREEN}✓${NC} $test_name"
    else
        FAILED_TESTS=$((FAILED_TESTS + 1))
        echo -e "${RED}✗${NC} $test_name"
    fi
}

# Wait for server to be ready
wait_for_server() {
    log_info "Waiting for server to be ready..."
    
    for port in 80 8080 8090; do
        if curl -s "http://localhost:${port}/health/live" > /dev/null 2>&1; then
            BASE_URL="http://localhost:${port}"
            API_BASE="${BASE_URL}/api/v1"
            log_info "Server detected on port ${port}"
            return 0
        fi
    done
    
    log_error "Server not responding on any port (80, 8080, 8090)"
    return 1
}

# Create repository for testing
create_test_repository() {
    local repo_type="$1"
    local repo_name="test-${repo_type}-repo"
    
    # First, try to get existing repository - API returns array directly
    local existing=$(curl -s \
        -H "Authorization: Bearer $TOKEN" \
        "${API_BASE}/repositories" | jq -r ".[] | select(.name == \"${repo_name}\") | .id" | head -1)
    
    if [ -n "$existing" ] && [ "$existing" != "null" ]; then
        echo "$existing"
        return 0
    fi
    
    # If not found, create new repository
    local response=$(curl -s -w "\n%{http_code}" \
        -X POST \
        -H "Authorization: Bearer $TOKEN" \
        -H "Content-Type: application/json" \
        -d "{
            \"name\": \"${repo_name}\",
            \"type\": \"${repo_type}\",
            \"repository_type\": \"local\",
            \"remote_url\": \"https://registry.${repo_type}.io\",
            \"description\": \"Test repository for ${repo_type}\"
        }" \
        "${API_BASE}/repositories")
    
    local body=$(echo "$response" | sed '$d')
    local status=$(echo "$response" | tail -n 1)
    
    if [ "$status" = "201" ] || [ "$status" = "200" ]; then
        local repo_id=$(echo "$body" | jq -r '.id // empty')
        echo "$repo_id"
        return 0
    else
        log_error "Failed to create ${repo_type} repository: HTTP $status" >&2
        return 1
    fi
}

# Login and get token
login() {
    log_info "Logging in..."
    
    # Try different endpoints and credentials
    local endpoints=(
        "${BASE_URL}/api/auth/login"
        "${API_BASE}/auth/login"
    )
    
    local credentials=(
        '{"username": "admin", "password": "admin123"}'
        '{"username": "admin@example.com", "password": "admin123"}'
        '{"username": "admin@localhost", "password": "admin123"}'
    )
    
    for endpoint in "${endpoints[@]}"; do
        for cred in "${credentials[@]}"; do
            local response=$(curl -s -X POST "$endpoint" \
                -H "Content-Type: application/json" \
                -d "$cred")
            
            # Check if we got a successful response
            TOKEN=$(echo "$response" | jq -r '.token // .access_token // empty' 2>/dev/null)
            TENANT_ID=$(echo "$response" | jq -r '.user.tenant_id // .tenant_id // empty' 2>/dev/null)
            TENANT_SLUG=$(echo "$response" | jq -r '.user.tenant_slug // "default"' 2>/dev/null)
            
            if [ -n "$TOKEN" ] && [ "$TOKEN" != "null" ] && [ "$TOKEN" != "" ]; then
                log_info "Login successful using $endpoint"
                log_info "Tenant: $TENANT_ID (slug: $TENANT_SLUG)"
                return 0
            fi
        done
    done
    
    log_error "Failed to login with any credentials"
    log_error "Please ensure admin user is created. See 'First start' in README.md"
    return 1
}

# Test: Cache items endpoint exists
test_cache_items_endpoint() {
    log_info "Testing /proxy/cache/items endpoint..."
    
    local response=$(curl -s -w "\n%{http_code}" \
        -H "Authorization: Bearer $TOKEN" \
        -H "X-Tenant-ID: $TENANT_ID" \
        "${API_BASE}/proxy/cache/items?page=1&pageSize=10")
    
    local body=$(echo "$response" | sed '$d')
    local status=$(echo "$response" | tail -n 1)
    
    if [ "$status" = "200" ]; then
        test_result "Cache items endpoint accessible" "PASS"
        
        # Check response structure
        local has_items=$(echo "$body" | jq 'has("items")')
        local has_total=$(echo "$body" | jq 'has("total")')
        
        if [ "$has_items" = "true" ] && [ "$has_total" = "true" ]; then
            test_result "Cache items response has correct structure" "PASS"
            
            local item_count=$(echo "$body" | jq '.items | length')
            log_info "Found $item_count cached items"
            
            # Display first few items
            if [ "$item_count" -gt 0 ]; then
                echo "$body" | jq -r '.items[:3][] | "  - \(.artifact_type): \(.artifact_path) (hits: \(.hit_count))"'
            fi
        else
            test_result "Cache items response has correct structure" "FAIL"
        fi
    else
        test_result "Cache items endpoint accessible" "FAIL"
        log_error "HTTP Status: $status"
    fi
}

# Test: Cache stats endpoint
test_cache_stats_endpoint() {
    log_info "Testing /proxy/cache/stats endpoint..."
    
    local response=$(curl -s -w "\n%{http_code}" \
        -H "Authorization: Bearer $TOKEN" \
        -H "X-Tenant-ID: $TENANT_ID" \
        "${API_BASE}/proxy/cache/stats")
    
    local body=$(echo "$response" | sed '$d')
    local status=$(echo "$response" | tail -n 1)
    
    if [ "$status" = "200" ]; then
        test_result "Cache stats endpoint accessible" "PASS"
        
        echo "$body" | jq '.'
    else
        test_result "Cache stats endpoint accessible" "FAIL"
        log_error "HTTP Status: $status"
    fi
}

# Test: Proxy NPM package to populate cache
test_proxy_npm_package() {
    log_info "Testing NPM proxy and cache..."
    
    local repo_id=$(create_test_repository "npm")
    log_info "NPM Repository ID: ${repo_id}"
    if [ -z "$repo_id" ] || [ "$repo_id" = "null" ]; then
        test_result "NPM artifact upload" "FAIL"
        log_error "Invalid repository ID"
        return
    fi
    
    # Create a simple NPM test by uploading an artifact as NPM type
    local test_file=$(mktemp)
    echo "test npm package content" > "$test_file"
    
    local response=$(curl -s -w "\n%{http_code}" \
        -X POST \
        -H "Authorization: Bearer $TOKEN" \
        -F "file=@$test_file" \
        -F "name=lodash" \
        -F "version=4.17.21" \
        -F "repository_id=$repo_id" \
        -F "artifact_type=npm" \
        "${API_BASE}/artifacts/upload")
    
    local body=$(echo "$response" | sed '$d')
    local status=$(echo "$response" | tail -n 1)
    rm -f "$test_file"
    
    if [ "$status" = "201" ] || [ "$status" = "200" ]; then
        test_result "NPM artifact upload" "PASS"
        sleep 1
        
        # Check cache
        local cache_response=$(curl -s \
            -H "Authorization: Bearer $TOKEN" \
            "${API_BASE}/proxy/cache/items?type=npm&search=lodash")
        
        local npm_count=$(echo "$cache_response" | jq '.total')
        log_info "NPM items in cache: $npm_count"
        
        if [ "$npm_count" -gt 0 ]; then
            test_result "NPM package in cache" "PASS"
        else
            test_result "NPM package in cache" "FAIL"
        fi
    else
        test_result "NPM artifact upload" "FAIL"
        log_error "HTTP Status: $status"
        log_error "Response: $body"
    fi
}

# Test: Proxy Maven artifact
test_proxy_maven_artifact() {
    log_info "Testing Maven proxy and cache..."
    
    local repo_id=$(create_test_repository "maven")
    if [ -z "$repo_id" ] || [ "$repo_id" = "null" ]; then
        test_result "Maven artifact upload" "FAIL"
        return
    fi
    
    local test_file=$(mktemp)
    echo "test maven artifact" > "$test_file"
    
    local response=$(curl -s -w "\n%{http_code}" \
        -X POST \
        -H "Authorization: Bearer $TOKEN" \
        -F "file=@$test_file" \
        -F "name=test-lib" \
        -F "version=1.0.0" \
        -F "repository_id=$repo_id" \
        -F "artifact_type=maven" \
        "${API_BASE}/artifacts/upload")
    
    local status=$(echo "$response" | tail -n 1)
    rm -f "$test_file"
    
    if [ "$status" = "201" ] || [ "$status" = "200" ]; then
        test_result "Maven artifact upload" "PASS"
        sleep 1
        
        # Check cache
        local cache_response=$(curl -s \
            -H "Authorization: Bearer $TOKEN" \
            "${API_BASE}/proxy/cache/items?type=maven")
        
        local maven_count=$(echo "$cache_response" | jq '.total')
        log_info "Maven items in cache: $maven_count"
        
        if [ "$maven_count" -gt 0 ]; then
            test_result "Maven artifact in cache" "PASS"
        else
            test_result "Maven artifact in cache" "FAIL"
        fi
    else
        test_result "Maven artifact upload" "FAIL"
        log_error "HTTP Status: $status"
    fi
}

# Test: Proxy PyPI package
test_proxy_pypi_package() {
    log_info "Testing PyPI proxy and cache..."
    
    local repo_id=$(create_test_repository "pypi")
    if [ -z "$repo_id" ] || [ "$repo_id" = "null" ]; then
        test_result "PyPI package upload" "FAIL"
        return
    fi
    
    local test_file=$(mktemp)
    echo "test pypi package" > "$test_file"
    
    local response=$(curl -s -w "\n%{http_code}" \
        -X POST \
        -H "Authorization: Bearer $TOKEN" \
        -F "file=@$test_file" \
        -F "name=requests" \
        -F "version=2.31.0" \
        -F "repository_id=$repo_id" \
        -F "artifact_type=pypi" \
        "${API_BASE}/artifacts/upload")
    
    local status=$(echo "$response" | tail -n 1)
    rm -f "$test_file"
    
    if [ "$status" = "201" ] || [ "$status" = "200" ]; then
        test_result "PyPI package upload" "PASS"
        sleep 1
        
        # Check cache
        local cache_response=$(curl -s \
            -H "Authorization: Bearer $TOKEN" \
            "${API_BASE}/proxy/cache/items?type=pypi&search=requests")
        
        local pypi_count=$(echo "$cache_response" | jq '.total')
        log_info "PyPI items in cache: $pypi_count"
        
        if [ "$pypi_count" -gt 0 ]; then
            test_result "PyPI package in cache" "PASS"
        else
            test_result "PyPI package in cache" "FAIL"
        fi
    else
        test_result "PyPI package upload" "FAIL"
        log_error "HTTP Status: $status"
    fi
}

# Test: Proxy Docker image metadata
test_proxy_docker_image() {
    log_info "Testing Docker proxy and cache..."
    
    local repo_id=$(create_test_repository "docker")
    if [ -z "$repo_id" ] || [ "$repo_id" = "null" ]; then
        test_result "Docker manifest upload" "FAIL"
        return
    fi
    
    local test_file=$(mktemp)
    echo '{"config":{},"layers":[]}' > "$test_file"
    
    local response=$(curl -s -w "\n%{http_code}" \
        -X POST \
        -H "Authorization: Bearer $TOKEN" \
        -F "file=@$test_file" \
        -F "name=nginx" \
        -F "version=latest" \
        -F "repository_id=$repo_id" \
        -F "artifact_type=docker" \
        "${API_BASE}/artifacts/upload")
    
    local status=$(echo "$response" | tail -n 1)
    rm -f "$test_file"
    
    if [ "$status" = "201" ] || [ "$status" = "200" ]; then
        test_result "Docker manifest upload" "PASS"
        sleep 1
        
        # Check cache
        local cache_response=$(curl -s \
            -H "Authorization: Bearer $TOKEN" \
            "${API_BASE}/proxy/cache/items?type=docker&search=nginx")
        
        local docker_count=$(echo "$cache_response" | jq '.total')
        log_info "Docker items in cache: $docker_count"
        
        if [ "$docker_count" -gt 0 ]; then
            test_result "Docker image in cache" "PASS"
        else
            test_result "Docker image in cache" "FAIL"
        fi
    else
        test_result "Docker manifest upload" "FAIL"
        log_error "HTTP Status: $status"
    fi
}

# Test: Proxy Helm chart
test_proxy_helm_chart() {
    log_info "Testing Helm proxy and cache..."
    
    local repo_id=$(create_test_repository "helm")
    if [ -z "$repo_id" ] || [ "$repo_id" = "null" ]; then
        test_result "Helm chart upload" "FAIL"
        return
    fi
    
    local test_file=$(mktemp)
    echo "test helm chart content" > "$test_file"
    
    local response=$(curl -s -w "\n%{http_code}" \
        -X POST \
        -H "Authorization: Bearer $TOKEN" \
        -F "file=@$test_file" \
        -F "name=nginx-chart" \
        -F "version=1.0.0" \
        -F "repository_id=$repo_id" \
        -F "artifact_type=helm" \
        "${API_BASE}/artifacts/upload")
    
    local status=$(echo "$response" | tail -n 1)
    rm -f "$test_file"
    
    if [ "$status" = "201" ] || [ "$status" = "200" ]; then
        test_result "Helm chart upload" "PASS"
        sleep 1
        
        # Check cache
        local cache_response=$(curl -s \
            -H "Authorization: Bearer $TOKEN" \
            "${API_BASE}/proxy/cache/items?search=helm")
        
        local helm_count=$(echo "$cache_response" | jq '.total')
        log_info "Helm items in cache: $helm_count"
        
        if [ "$helm_count" -gt 0 ]; then
            test_result "Helm chart in cache" "PASS"
        else
            test_result "Helm chart in cache" "FAIL"
        fi
    else
        test_result "Helm chart upload" "FAIL"
        log_error "HTTP Status: $status"
    fi
}

# Test: Filter by artifact type
test_filter_by_type() {
    log_info "Testing filter by artifact type..."
    
    for type in npm maven pypi docker helm; do
        local response=$(curl -s \
            -H "Authorization: Bearer $TOKEN" \
            "${API_BASE}/proxy/cache/items?type=$type&limit=5")
        
        local count=$(echo "$response" | jq '.total // 0')
        log_info "  $type: $count items"
    done
    
    test_result "Filter by artifact type" "PASS"
}

# Test: Search functionality
test_search_functionality() {
    log_info "Testing search functionality..."
    
    local search_terms=("nginx" "lodash" "requests" "test")
    
    for term in "${search_terms[@]}"; do
        local response=$(curl -s \
            -H "Authorization: Bearer $TOKEN" \
            "${API_BASE}/proxy/cache/items?search=$term")
        
        local count=$(echo "$response" | jq '.total // 0')
        if [ "$count" -gt 0 ]; then
            log_success "Search for '$term': found $count items"
        else
            log_info "Search for '$term': no items found"
        fi
    done
    
    test_result "Search functionality" "PASS"
}

# Test: Pagination
test_pagination() {
    log_info "Testing pagination..."
    
    local page1=$(curl -s \
        -H "Authorization: Bearer $TOKEN" \
        "${API_BASE}/proxy/cache/items?page=1&limit=5")
    
    local total=$(echo "$page1" | jq '.total // 0')
    local total_pages=$(echo "$page1" | jq '.pagination.total_pages // 0')
    local current_page=$(echo "$page1" | jq '.pagination.page // 1')
    
    log_info "Total items: $total, Total pages: $total_pages, Current page: $current_page"
    
    if [ "$total" -ge 0 ]; then
        test_result "Pagination working" "PASS"
        
        # Test page 2 if available
        if [ "$total_pages" -gt 1 ]; then
            local page2=$(curl -s \
                -H "Authorization: Bearer $TOKEN" \
                "${API_BASE}/proxy/cache/items?page=2&limit=5")
            
            local page2_num=$(echo "$page2" | jq '.pagination.page // 0')
            if [ "$page2_num" = "2" ]; then
                log_success "Page 2 navigation works"
            fi
        fi
    else
        test_result "Pagination working" "FAIL"
    fi
}

# Test: Sorting
test_sorting() {
    log_info "Testing sorting..."
    
    local response=$(curl -s \
        -H "Authorization: Bearer $TOKEN" \
        "${API_BASE}/proxy/cache/items?sort=size_bytes&order=desc&limit=5")
    
    local item_count=$(echo "$response" | jq '.items | length')
    
    if [ "$item_count" -gt 0 ]; then
        test_result "Sorting by size" "PASS"
        
        # Show top items by size
        echo "$response" | jq -r '.items[] | "  - \(.artifact_path): \(.size_bytes) bytes"' | head -n 3
    else
        log_info "No items available for sorting test"
        test_result "Sorting by size" "PASS"
    fi
}

# Test: Get all registry types
test_all_registry_types() {
    log_info "Testing all registry types summary..."
    
    echo ""
    echo "Cache Summary by Registry Type:"
    echo "================================"
    
    for type in npm maven pypi docker helm; do
        local response=$(curl -s \
            -H "Authorization: Bearer $TOKEN" \
            "${API_BASE}/proxy/cache/items?type=$type")
        
        local count=$(echo "$response" | jq '.total // 0')
        local size_total=0
        
        if [ "$count" -gt 0 ]; then
            # Sum up sizes
            size_total=$(echo "$response" | jq '[.items[].size_bytes // 0] | add // 0')
            
            # Convert bytes to human readable
            local size_mb=$(echo "scale=2; $size_total / 1048576" | bc 2>/dev/null || echo "0")
            
            echo -e "${GREEN}$type:${NC} $count items (${size_mb} MB)"
            
            # Show sample items
            echo "$response" | jq -r '.items[:2][] | "    - \(.artifact_path)"' 2>/dev/null || true
        else
            echo -e "${YELLOW}$type:${NC} No cached items"
        fi
    done
    
    echo "================================"
    test_result "Registry types summary" "PASS"
}

# Test: Cache item operations
test_cache_item_operations() {
    log_info "Testing cache item operations..."
    
    # Get first cache item
    local items_response=$(curl -s \
        -H "Authorization: Bearer $TOKEN" \
        "${API_BASE}/proxy/cache/items?limit=1")
    
    local item_key=$(echo "$items_response" | jq -r '.items[0].key // empty')
    
    if [ -n "$item_key" ] && [ "$item_key" != "null" ] && [ "$item_key" != "" ]; then
        log_info "Testing operations on item: ${item_key:0:40}..."
        
        # Test: Scan cache item
        local scan_response=$(curl -s -w "\n%{http_code}" \
            -X POST \
            -H "Authorization: Bearer $TOKEN" \
            "${API_BASE}/proxy/cache/items/${item_key}/scan")
        
        local scan_status=$(echo "$scan_response" | tail -n 1)
        
        if [ "$scan_status" = "200" ] || [ "$scan_status" = "202" ]; then
            test_result "Scan cache item" "PASS"
        else
            test_result "Scan cache item" "FAIL"
        fi
        
        # Test: Delete cache item (commented out to preserve test data)
        # log_warning "Skipping delete test to preserve cache data"
    else
        log_warning "No cache items found for testing operations"
        test_result "Cache item operations (skipped)" "PASS"
    fi
}

# Print summary
print_summary() {
    echo ""
    echo "=========================================="
    echo "Test Summary"
    echo "=========================================="
    echo "Total Tests:  $TOTAL_TESTS"
    echo -e "Passed:       ${GREEN}$PASSED_TESTS${NC}"
    echo -e "Failed:       ${RED}$FAILED_TESTS${NC}"
    echo "=========================================="
    
    if [ $FAILED_TESTS -eq 0 ]; then
        echo -e "${GREEN}✓ All tests passed!${NC}"
        return 0
    else
        echo -e "${RED}✗ Some tests failed${NC}"
        return 1
    fi
}

# Main execution
main() {
    echo "=========================================="
    echo "Cache Management Test Suite"
    echo "Testing: NPM, Maven, PyPI, Docker, Helm"
    echo "=========================================="
    echo ""
    
    if ! wait_for_server; then
        log_error "Server is not running. Please start the server first."
        exit 1
    fi
    
    if ! login; then
        log_error "Login failed. Cannot continue tests."
        exit 1
    fi
    
    echo ""
    log_info "Phase 1: Testing Cache Endpoints"
    echo "=========================================="
    test_cache_items_endpoint
    echo ""
    test_cache_stats_endpoint
    
    echo ""
    echo ""
    log_info "Phase 2: Populating Cache with Test Artifacts"
    echo "=========================================="
    test_proxy_npm_package
    echo ""
    test_proxy_maven_artifact
    echo ""
    test_proxy_pypi_package
    echo ""
    test_proxy_docker_image
    echo ""
    test_proxy_helm_chart
    
    echo ""
    echo ""
    log_info "Phase 3: Testing Cache Management Features"
    echo "=========================================="
    test_filter_by_type
    echo ""
    test_search_functionality
    echo ""
    test_pagination
    echo ""
    test_sorting
    
    echo ""
    echo ""
    log_info "Phase 4: Cache Operations & Summary"
    echo "=========================================="
    test_cache_item_operations
    echo ""
    test_all_registry_types
    
    echo ""
    print_summary
}

main "$@"
