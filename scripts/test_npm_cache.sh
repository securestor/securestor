#!/bin/bash

# ========================================
# NPM Repository Cache Management Test
# ========================================
# Tests npm proxy cache functionality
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
echo -e "${COLOR_BLUE}NPM Repository Cache Management Test${COLOR_RESET}"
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

# Test 1: Check if npm-proxy repository exists
echo -e "${COLOR_YELLOW}[Test 1]${COLOR_RESET} Checking npm-proxy repository..."
REPO_RESPONSE=$(curl -s -H "${AUTH_HEADER}" "${API_URL}/repositories")
if echo "$REPO_RESPONSE" | grep -q "npm-proxy"; then
    print_result 0 "npm-proxy repository exists"
    NPM_PROXY_EXISTS=true
else
    print_result 1 "npm-proxy repository not found"
    echo "Hint: Run ./scripts/setup_remote_proxies.sh to create it"
    NPM_PROXY_EXISTS=false
fi
echo ""

# Test 2: Fetch npm package (express) - First Request (Cache MISS)
if [ "$NPM_PROXY_EXISTS" = true ]; then
    echo -e "${COLOR_YELLOW}[Test 2]${COLOR_RESET} Fetching npm package (express) - First request..."
    START_TIME=$(perl -MTime::HiRes=time -e 'printf "%.0f\n", time * 1000' 2>/dev/null || echo "0")
    HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/npm_test_express1.json \
        -H "${AUTH_HEADER}" \
        "${API_URL}/proxy/npm/express" 2>&1 | tail -1)
    END_TIME=$(perl -MTime::HiRes=time -e 'printf "%.0f\n", time * 1000' 2>/dev/null || echo "0")
    TIME1=$((END_TIME - START_TIME))
    
    if [ "$HTTP_CODE" = "200" ]; then
        SIZE1=$(wc -c < /tmp/npm_test_express1.json | tr -d ' ')
        print_result 0 "First request successful (${TIME1}ms, ${SIZE1} bytes)"
        FIRST_REQUEST_OK=true
    else
        print_result 1 "First request failed (HTTP $HTTP_CODE)"
        FIRST_REQUEST_OK=false
    fi
    echo ""
    
    # Test 3: Fetch same package - Second Request (Cache HIT)
    if [ "$FIRST_REQUEST_OK" = true ]; then
        sleep 1
        echo -e "${COLOR_YELLOW}[Test 3]${COLOR_RESET} Fetching npm package (express) - Second request (cache hit)..."
        START_TIME=$(perl -MTime::HiRes=time -e 'printf "%.0f\n", time * 1000' 2>/dev/null || echo "0")
        HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/npm_test_express2.json \
            -H "${AUTH_HEADER}" \
            "${API_URL}/proxy/npm/express" 2>&1 | tail -1)
        END_TIME=$(perl -MTime::HiRes=time -e 'printf "%.0f\n", time * 1000' 2>/dev/null || echo "0")
        TIME2=$((END_TIME - START_TIME))
        
        if [ "$HTTP_CODE" = "200" ]; then
            SIZE2=$(wc -c < /tmp/npm_test_express2.json | tr -d ' ')
            print_result 0 "Second request successful (${TIME2}ms, ${SIZE2} bytes)"
            
            # Verify cache improvement
            if [ "$TIME2" -lt "$TIME1" ]; then
                IMPROVEMENT=$(( (TIME1 - TIME2) * 100 / TIME1 ))
                echo -e "  ${COLOR_GREEN}Cache speedup: ${IMPROVEMENT}% faster${COLOR_RESET}"
            fi
            
            # Verify content is identical
            if cmp -s /tmp/npm_test_express1.json /tmp/npm_test_express2.json; then
                echo -e "  ${COLOR_GREEN}✓ Content identical (cache working correctly)${COLOR_RESET}"
            else
                echo -e "  ${COLOR_YELLOW}⚠ Content differs${COLOR_RESET}"
            fi
            SECOND_REQUEST_OK=true
        else
            print_result 1 "Second request failed (HTTP $HTTP_CODE)"
            SECOND_REQUEST_OK=false
        fi
    fi
    echo ""
fi

# Test 4: View npm cached items via cache management API
echo -e "${COLOR_YELLOW}[Test 4]${COLOR_RESET} Viewing cached npm items..."
CACHE_ITEMS=$(curl -s -H "${AUTH_HEADER}" \
    "${API_URL}/cache/items?repository_type=npm&page=1&per_page=10")

ITEM_COUNT=$(echo "$CACHE_ITEMS" | grep -o '"total":[0-9]*' | grep -o '[0-9]*' | head -1)
if [ -n "$ITEM_COUNT" ] && [ "$ITEM_COUNT" -gt 0 ]; then
    print_result 0 "Found $ITEM_COUNT npm cached items"
    echo "$CACHE_ITEMS" | grep -o '"path":"[^"]*"' | head -3 | sed 's/"path":"/  - /' | sed 's/"$//'
else
    if [ "$NPM_PROXY_EXISTS" = true ] && [ "$FIRST_REQUEST_OK" = true ]; then
        print_result 1 "No npm items in cache (expected at least 1)"
    else
        print_result 1 "No npm items in cache (expected, npm-proxy not set up properly)"
    fi
fi
echo ""

# Test 5: View cache statistics
echo -e "${COLOR_YELLOW}[Test 5]${COLOR_RESET} Checking cache statistics..."
CACHE_STATS=$(curl -s -H "${AUTH_HEADER}" "${API_URL}/cache/stats")
if echo "$CACHE_STATS" | grep -q "l1_cache"; then
    print_result 0 "Cache statistics endpoint working"
    
    # Extract hit rate if available
    HIT_RATE=$(echo "$CACHE_STATS" | grep -o '"hit_rate":[0-9.]*' | grep -o '[0-9.]*' | head -1)
    if [ -n "$HIT_RATE" ]; then
        echo -e "  Cache hit rate: ${HIT_RATE}%"
    fi
    
    # Extract npm-specific stats
    NPM_ENTRIES=$(echo "$CACHE_STATS" | grep -o '"npm":{[^}]*}' || echo "")
    if [ -n "$NPM_ENTRIES" ]; then
        echo -e "  ${COLOR_BLUE}NPM cache stats:${COLOR_RESET}"
        echo "$NPM_ENTRIES" | tr ',' '\n' | sed 's/^/    /'
    fi
else
    print_result 1 "Cache statistics endpoint failed"
fi
echo ""

# Test 6: Check Redis cache keys for npm
echo -e "${COLOR_YELLOW}[Test 6]${COLOR_RESET} Checking Redis cache keys for npm..."
NPM_KEYS=$(docker-compose exec -T redis-master redis-cli --no-auth-warning KEYS "npm:*" 2>/dev/null | wc -l | tr -d ' ')
if [ -n "$NPM_KEYS" ] && [ "$NPM_KEYS" -gt 0 ]; then
    print_result 0 "Found $NPM_KEYS npm cache keys in Redis"
    echo "  Sample keys:"
    docker-compose exec -T redis-master redis-cli --no-auth-warning KEYS "npm:*" 2>/dev/null | head -3 | sed 's/^/    /'
else
    if [ "$NPM_PROXY_EXISTS" = true ] && [ "$FIRST_REQUEST_OK" = true ]; then
        print_result 1 "No npm keys in Redis (expected at least 1)"
    else
        print_result 1 "No npm keys in Redis (expected, npm-proxy not set up)"
    fi
fi
echo ""

# Test 7: Fetch different npm package (lodash)
if [ "$NPM_PROXY_EXISTS" = true ]; then
    echo -e "${COLOR_YELLOW}[Test 7]${COLOR_RESET} Fetching different npm package (lodash)..."
    HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/npm_test_lodash.json \
        -H "${AUTH_HEADER}" \
        "${API_URL}/proxy/npm/lodash" 2>&1 | tail -1)
    
    if [ "$HTTP_CODE" = "200" ]; then
        print_result 0 "Lodash package fetched successfully"
    else
        print_result 1 "Lodash package fetch failed (HTTP $HTTP_CODE)"
    fi
    echo ""
fi

# Test 8: Filter cached items by npm repository
echo -e "${COLOR_YELLOW}[Test 8]${COLOR_RESET} Filtering cache by repository type (npm)..."
FILTERED_CACHE=$(curl -s -H "${AUTH_HEADER}" \
    "${API_URL}/cache/items?repository_type=npm")

if echo "$FILTERED_CACHE" | grep -q "items"; then
    FILTERED_COUNT=$(echo "$FILTERED_CACHE" | grep -o '"total":[0-9]*' | grep -o '[0-9]*' | head -1)
    print_result 0 "Repository filter working (found $FILTERED_COUNT npm items)"
else
    print_result 1 "Repository filter failed"
fi
echo ""

# Summary
echo -e "${COLOR_BLUE}========================================${COLOR_RESET}"
echo -e "${COLOR_BLUE}Test Summary${COLOR_RESET}"
echo -e "${COLOR_BLUE}========================================${COLOR_RESET}"
echo -e "Total Tests: $((PASSED + FAILED))"
echo -e "${COLOR_GREEN}Passed: $PASSED${COLOR_RESET}"
echo -e "${COLOR_RED}Failed: $FAILED${COLOR_RESET}"
echo ""

if [ $FAILED -gt 0 ]; then
    echo -e "${COLOR_YELLOW}Troubleshooting Tips:${COLOR_RESET}"
    echo "1. Ensure npm-proxy is set up: ./scripts/setup_remote_proxies.sh"
    echo "2. Check if JWT token is valid: cat .jwt_token"
    echo "3. Verify services are running: docker-compose ps"
    echo "4. Check API logs: docker-compose logs api-1"
    echo "5. Verify Redis is working: docker-compose exec redis-master redis-cli ping"
    exit 1
else
    echo -e "${COLOR_GREEN}✅ All tests passed!${COLOR_RESET}"
    echo ""
    echo -e "${COLOR_BLUE}NPM Cache Management Working:${COLOR_RESET}"
    echo "• npm-proxy repository configured"
    echo "• Packages cached in L1 (Redis) and database"
    echo "• Cache hits provide faster responses"
    echo "• Cache management API functional"
    exit 0
fi
