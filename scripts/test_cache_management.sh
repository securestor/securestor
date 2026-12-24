#!/bin/bash

# ========================================
# Cache Management API Testing Script
# ========================================
# Tests all 5 cache management endpoints
# Requires: running SecureStor instance
# ========================================

BASE_URL="http://localhost"
API_URL="${BASE_URL}/api/v1"

# Get JWT token for authentication
if [ -f ".jwt_token" ]; then
    JWT_TOKEN=$(cat .jwt_token)
    AUTH_HEADER="Authorization: Bearer ${JWT_TOKEN}"
else
    echo "Error: .jwt_token file not found. Please run login script first."
    exit 1
fi

COLOR_GREEN='\033[0;32m'
COLOR_RED='\033[0;31m'
COLOR_YELLOW='\033[1;33m'
COLOR_BLUE='\033[0;34m'
COLOR_RESET='\033[0m'

PASSED=0
FAILED=0

echo -e "${COLOR_BLUE}========================================${COLOR_RESET}"
echo -e "${COLOR_BLUE}Cache Management API Test Suite${COLOR_RESET}"
echo -e "${COLOR_BLUE}========================================${COLOR_RESET}"
echo ""

# Helper function to print test results
print_result() {
    if [ $1 -eq 0 ]; then
        echo -e "${COLOR_GREEN}✓ PASS${COLOR_RESET}: $2"
        ((PASSED++))
    else
        echo -e "${COLOR_RED}✗ FAIL${COLOR_RESET}: $2"
        ((FAILED++))
    fi
}

# Helper function to extract item ID from JSON
extract_item_id() {
    echo "$1" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4
}

# ========================================
# Test 0: Prerequisites
# ========================================
echo -e "${COLOR_YELLOW}Test 0: Checking Prerequisites${COLOR_RESET}"

# Check if services are running
if curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" ${BASE_URL}/api/v1/health/live | grep -q "200"; then
    print_result 0 "Backend API is running"
else
    print_result 1 "Backend API is not accessible"
    echo -e "${COLOR_RED}Error: Please start services with 'docker compose --profile ha up -d'${COLOR_RESET}"
    exit 1
fi

echo -e "${COLOR_YELLOW}Note: Run './scripts/setup_remote_proxies.sh' to set up remote proxy repositories${COLOR_RESET}"
echo -e "${COLOR_YELLOW}Testing cache management endpoints${COLOR_RESET}"
echo ""

# ========================================
# Test 1: List Cached Items (Basic)
# ========================================
echo -e "${COLOR_YELLOW}Test 1: List Cached Items (Basic)${COLOR_RESET}"

HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" -H "${AUTH_HEADER}" --max-time 5 ${API_URL}/cache/items 2>/dev/null || echo "000")

if [ "$HTTP_CODE" = "200" ]; then
    RESPONSE=$(curl -s -H "${AUTH_HEADER}" -H "${AUTH_HEADER}" --max-time 5 ${API_URL}/cache/items 2>/dev/null)
    print_result 0 "GET /cache/items returns 200"
    
    # Check response structure
    if echo "$RESPONSE" | grep -q '"items"' && echo "$RESPONSE" | grep -q '"total"'; then
        print_result 0 "Response has correct structure (items, total)"
    else
        print_result 1 "Response missing required fields"
    fi
    
    # Extract and save an item ID for later tests
    ITEM_ID=$(extract_item_id "$RESPONSE")
    if [ -n "$ITEM_ID" ]; then
        print_result 0 "Successfully extracted item ID: ${ITEM_ID:0:8}..."
        echo "$ITEM_ID" > /tmp/cache_test_item_id.txt
    else
        print_result 1 "No items found in cache"
    fi
elif [ "$HTTP_CODE" = "404" ]; then
    print_result 1 "Cache management endpoints not implemented (404)"
    echo -e "${COLOR_YELLOW}Note: Cache management API endpoints need to be implemented in the backend${COLOR_RESET}"
    echo -e "${COLOR_YELLOW}Skipping remaining tests...${COLOR_RESET}"
    exit 1
else
    print_result 1 "GET /cache/items failed with HTTP $HTTP_CODE"
fi

echo ""

# ========================================
# Test 2: List with Pagination
# ========================================
echo -e "${COLOR_YELLOW}Test 2: Pagination Tests${COLOR_RESET}"

# Test page 1 with small page size
RESPONSE=$(curl -s -H "${AUTH_HEADER}" "${API_URL}/cache/items?page=1&pageSize=5")
HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" "${API_URL}/cache/items?page=1&pageSize=5")

if [ "$HTTP_CODE" = "200" ]; then
    print_result 0 "Pagination parameters accepted"
    
    if echo "$RESPONSE" | grep -q '"page":1' && echo "$RESPONSE" | grep -q '"page_size":5'; then
        print_result 0 "Pagination metadata correct"
    else
        print_result 1 "Pagination metadata incorrect"
    fi
else
    print_result 1 "Pagination failed with HTTP $HTTP_CODE"
fi

echo ""

# ========================================
# Test 3: Filtering Tests
# ========================================
echo -e "${COLOR_YELLOW}Test 3: Filtering Tests${COLOR_RESET}"

# Test filter by type
HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" "${API_URL}/cache/items?type=npm")
if [ "$HTTP_CODE" = "200" ]; then
    print_result 0 "Filter by type=npm accepted"
else
    print_result 1 "Filter by type failed with HTTP $HTTP_CODE"
fi

# Test filter by cache level
HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" "${API_URL}/cache/items?level=l2")
if [ "$HTTP_CODE" = "200" ]; then
    print_result 0 "Filter by level=l2 accepted"
else
    print_result 1 "Filter by level failed with HTTP $HTTP_CODE"
fi

# Test search
HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" "${API_URL}/cache/items?search=express")
if [ "$HTTP_CODE" = "200" ]; then
    print_result 0 "Search parameter accepted"
else
    print_result 1 "Search failed with HTTP $HTTP_CODE"
fi

echo ""

# ========================================
# Test 4: Sorting Tests
# ========================================
echo -e "${COLOR_YELLOW}Test 4: Sorting Tests${COLOR_RESET}"

# Test sort by size descending
HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" "${API_URL}/cache/items?sort=size_bytes&order=desc")
if [ "$HTTP_CODE" = "200" ]; then
    print_result 0 "Sort by size_bytes DESC accepted"
else
    print_result 1 "Sort failed with HTTP $HTTP_CODE"
fi

# Test sort by hit_count ascending
HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" "${API_URL}/cache/items?sort=hit_count&order=asc")
if [ "$HTTP_CODE" = "200" ]; then
    print_result 0 "Sort by hit_count ASC accepted"
else
    print_result 1 "Sort failed with HTTP $HTTP_CODE"
fi

echo ""

# ========================================
# Test 5: Get Single Item
# ========================================
echo -e "${COLOR_YELLOW}Test 5: Get Single Item Details${COLOR_RESET}"

if [ -f /tmp/cache_test_item_id.txt ]; then
    ITEM_ID=$(cat /tmp/cache_test_item_id.txt)
    
    RESPONSE=$(curl -s -H "${AUTH_HEADER}" ${API_URL}/cache/items/${ITEM_ID})
    HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" ${API_URL}/cache/items/${ITEM_ID})
    
    if [ "$HTTP_CODE" = "200" ]; then
        print_result 0 "GET /cache/items/{id} returns 200"
        
        # Check for detailed fields
        if echo "$RESPONSE" | grep -q '"artifact_path"' && \
           echo "$RESPONSE" | grep -q '"cache_level"' && \
           echo "$RESPONSE" | grep -q '"hit_count"'; then
            print_result 0 "Response contains detailed item information"
        else
            print_result 1 "Response missing detailed fields"
        fi
    else
        print_result 1 "GET /cache/items/{id} failed with HTTP $HTTP_CODE"
    fi
else
    print_result 1 "No item ID available for testing"
fi

echo ""

# ========================================
# Test 6: Queue Security Scan
# ========================================
echo -e "${COLOR_YELLOW}Test 6: Queue Security Scan${COLOR_RESET}"

if [ -f /tmp/cache_test_item_id.txt ]; then
    ITEM_ID=$(cat /tmp/cache_test_item_id.txt)
    
    RESPONSE=$(curl -s -H "${AUTH_HEADER}" -X POST ${API_URL}/cache/items/${ITEM_ID}/scan \
        -H "Content-Type: application/json" \
        -d '{"priority": 80, "scan_type": "full"}')
    HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" -X POST ${API_URL}/cache/items/${ITEM_ID}/scan \
        -H "Content-Type: application/json" \
        -d '{"priority": 80, "scan_type": "full"}')
    
    if [ "$HTTP_CODE" = "202" ]; then
        print_result 0 "POST /cache/items/{id}/scan returns 202 Accepted"
        
        if echo "$RESPONSE" | grep -q '"scan_id"' && echo "$RESPONSE" | grep -q '"status":"queued"'; then
            print_result 0 "Scan queued successfully with scan_id"
        else
            print_result 1 "Scan response missing required fields"
        fi
    else
        print_result 1 "POST /cache/items/{id}/scan failed with HTTP $HTTP_CODE"
    fi
else
    print_result 1 "No item ID available for testing"
fi

echo ""

# ========================================
# Test 7: Download Cached Item
# ========================================
echo -e "${COLOR_YELLOW}Test 7: Download Cached Item${COLOR_RESET}"

if [ -f /tmp/cache_test_item_id.txt ]; then
    ITEM_ID=$(cat /tmp/cache_test_item_id.txt)
    
    HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" ${API_URL}/cache/items/${ITEM_ID}/download)
    
    if [ "$HTTP_CODE" = "200" ]; then
        print_result 0 "GET /cache/items/{id}/download returns 200"
        
        # Check response headers
        HEADERS=$(curl -s -H "${AUTH_HEADER}" -I ${API_URL}/cache/items/${ITEM_ID}/download)
        
        if echo "$HEADERS" | grep -q "Content-Disposition"; then
            print_result 0 "Response has Content-Disposition header"
        else
            print_result 1 "Response missing Content-Disposition header"
        fi

        # No X-Cache-Source check: cache status headers are off by default (R13)
    else
        print_result 1 "GET /cache/items/{id}/download failed with HTTP $HTTP_CODE"
    fi
else
    print_result 1 "No item ID available for testing"
fi

echo ""

# ========================================
# Test 8: Input Validation Tests
# ========================================
echo -e "${COLOR_YELLOW}Test 8: Input Validation${COLOR_RESET}"

# Test invalid page number
HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" "${API_URL}/cache/items?page=-1")
if [ "$HTTP_CODE" = "200" ]; then
    print_result 0 "Invalid page number handled (defaults to 1)"
else
    print_result 1 "Invalid page number not handled properly"
fi

# Test excessive page size
HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" "${API_URL}/cache/items?pageSize=10000")
if [ "$HTTP_CODE" = "200" ]; then
    RESPONSE=$(curl -s -H "${AUTH_HEADER}" "${API_URL}/cache/items?pageSize=10000")
    if echo "$RESPONSE" | grep -q '"page_size":50'; then
        print_result 0 "Excessive page size capped to maximum"
    else
        print_result 1 "Page size validation failed"
    fi
else
    print_result 1 "Page size validation test failed"
fi

# Test invalid sort column (should default to last_accessed)
HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" "${API_URL}/cache/items?sort=invalid_column")
if [ "$HTTP_CODE" = "200" ]; then
    print_result 0 "Invalid sort column handled safely"
else
    print_result 1 "Invalid sort column caused error"
fi

echo ""

# ========================================
# Test 9: Error Handling
# ========================================
echo -e "${COLOR_YELLOW}Test 9: Error Handling${COLOR_RESET}"

# Test get non-existent item
HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" ${API_URL}/cache/items/00000000-0000-0000-0000-000000000000)
if [ "$HTTP_CODE" = "404" ]; then
    print_result 0 "Non-existent item returns 404"
else
    print_result 1 "Non-existent item should return 404, got $HTTP_CODE"
fi

# Test delete non-existent item
HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" -X DELETE ${API_URL}/cache/items/00000000-0000-0000-0000-000000000000)
if [ "$HTTP_CODE" = "404" ]; then
    print_result 0 "Delete non-existent item returns 404"
else
    print_result 1 "Delete non-existent item should return 404, got $HTTP_CODE"
fi

# Test scan with invalid priority
RESPONSE=$(curl -s -H "${AUTH_HEADER}" -X POST ${API_URL}/cache/items/${ITEM_ID}/scan \
    -H "Content-Type: application/json" \
    -d '{"priority": 200, "scan_type": "full"}')

if echo "$RESPONSE" | grep -q '"priority":50'; then
    print_result 0 "Invalid priority capped to valid range"
else
    print_result 1 "Invalid priority not handled"
fi

echo ""

# ========================================
# Test 10: Cache Statistics (Bonus)
# ========================================
echo -e "${COLOR_YELLOW}Test 10: Cache Statistics Endpoint${COLOR_RESET}"

HTTP_CODE=$(curl -s -H "${AUTH_HEADER}" -o /dev/null -w "%{http_code}" ${API_URL}/cache/stats)
if [ "$HTTP_CODE" = "200" ]; then
    print_result 0 "GET /cache/stats returns 200"
    
    RESPONSE=$(curl -s -H "${AUTH_HEADER}" ${API_URL}/cache/stats)
    if echo "$RESPONSE" | grep -q '"l1"' && echo "$RESPONSE" | grep -q '"l2"'; then
        print_result 0 "Stats contain multi-tier metrics"
    else
        print_result 1 "Stats missing tier information"
    fi
else
    print_result 1 "GET /cache/stats failed with HTTP $HTTP_CODE"
fi

echo ""

# ========================================
# Test 11: Database Verification
# ========================================
echo -e "${COLOR_YELLOW}Test 11: Database Verification${COLOR_RESET}"

# Check if tables exist
echo -e "${COLOR_BLUE}Checking database tables...${COLOR_RESET}"
TABLES=(
    "cached_artifacts"
    "cache_access_logs"
    "scan_queue"
    "scan_history"
    "quarantine_records"
    "cache_policies"
    "cache_audit_logs"
)

DB_OK=true
# Detect postgres container name (support both default and HA modes)
POSTGRES_CONTAINER=$(docker ps --filter "name=postgres" --filter "name=securestor" --format "{{.Names}}" | grep -E "(postgres-primary|postgres-1)" | head -1)
if [ -z "$POSTGRES_CONTAINER" ]; then
    echo -e "  ${COLOR_RED}✗${COLOR_RESET} No PostgreSQL container found"
    DB_OK=false
else
    for table in "${TABLES[@]}"; do
        if docker exec -i "$POSTGRES_CONTAINER" psql -U securestor -d securestor -tAc "SELECT 1 FROM information_schema.tables WHERE table_name='$table'" 2>/dev/null | grep -q "1"; then
            echo -e "  ${COLOR_GREEN}✓${COLOR_RESET} Table '$table' exists"
        else
            echo -e "  ${COLOR_RED}✗${COLOR_RESET} Table '$table' missing"
            DB_OK=false
        fi
    done
fi

if [ "$DB_OK" = true ]; then
    print_result 0 "All cache management tables exist"
else
    print_result 1 "Some cache management tables are missing"
fi

echo ""

# ========================================
# Summary
# ========================================
echo -e "${COLOR_BLUE}========================================${COLOR_RESET}"
echo -e "${COLOR_BLUE}Test Summary${COLOR_RESET}"
echo -e "${COLOR_BLUE}========================================${COLOR_RESET}"
TOTAL=$((PASSED + FAILED))
echo -e "Total Tests: ${TOTAL}"
echo -e "${COLOR_GREEN}Passed: ${PASSED}${COLOR_RESET}"
echo -e "${COLOR_RED}Failed: ${FAILED}${COLOR_RESET}"

if [ $FAILED -eq 0 ]; then
    echo -e "${COLOR_GREEN}✓ All tests passed!${COLOR_RESET}"
    exit 0
else
    echo -e "${COLOR_RED}✗ Some tests failed${COLOR_RESET}"
    exit 1
fi
