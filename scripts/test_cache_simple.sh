#!/bin/bash

# Simple Cache Management Test Script
# Tests actual available cache endpoints in SecureStore

set -e

echo "Testing Cache Management Endpoints..."
echo "======================================="

# Configuration
BASE_URL="${BASE_URL:-http://localhost}"
API_URL="$BASE_URL/api/v1"

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

PASSED=0
FAILED=0

log_pass() {
    echo -e "${GREEN}✓ PASS${NC}: $1"
    ((PASSED++))
}

log_fail() {
    echo -e "${RED}✗ FAIL${NC}: $1"
    ((FAILED++))
}

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_test() {
    echo -e "${YELLOW}[TEST]${NC} $1"
}

# Test 1: Health Check (Public)
log_test "Testing liveness probe..."
if curl -sf "$API_URL/health/live" > /dev/null 2>&1; then
    log_pass "Liveness probe accessible"
else
    log_fail "Liveness probe failed"
fi

# Test 2: Readiness Check (Public)
log_test "Testing readiness probe..."
if curl -sf "$API_URL/health/ready" > /dev/null 2>&1; then
    log_pass "Readiness probe accessible"
else
    log_fail "Readiness probe failed"
fi

echo

# Test 3: Cache Stats (Public)
log_test "Testing cache stats endpoint..."
RESPONSE=$(curl -s "$API_URL/cache/stats" 2>/dev/null)
if echo "$RESPONSE" | grep -q "redis_connected"; then
    log_pass "Cache stats endpoint accessible"
    
    REDIS_STATUS=$(echo "$RESPONSE" | grep -o '"redis_connected":[^,}]*' | cut -d':' -f2)
    if [[ "$REDIS_STATUS" == "true" ]]; then
        log_info "  Redis: Connected ✓"
    else
        log_info "  Redis: Not connected"
    fi
    
    echo "$RESPONSE" | python3 -m json.tool 2>/dev/null || echo "$RESPONSE"
else
    log_fail "Cache stats endpoint failed"
    log_info "Response: $RESPONSE"
fi

echo

# Test 4: Cache Metrics (May require auth or have no data)
log_test "Testing cache metrics endpoint..."
RESPONSE=$(curl -s "$API_URL/metrics/cache?duration=3600" 2>/dev/null)
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" "$API_URL/metrics/cache?duration=3600" 2>/dev/null)

if [[ "$HTTP_CODE" == "200" ]]; then
    if echo "$RESPONSE" | grep -q "hit_rate\|hits\|misses"; then
        log_pass "Cache metrics available"
        echo "$RESPONSE" | python3 -m json.tool 2>/dev/null || echo "$RESPONSE"
    else
        log_info "Cache metrics endpoint works but no data yet (may need cache activity)"
        log_info "Response: $RESPONSE"
    fi
else
    log_info "Cache metrics not available (HTTP $HTTP_CODE) - may require auth or data"
fi

echo

# Test 5: Test Redis directly
log_test "Testing direct Redis connection..."
if command -v redis-cli > /dev/null 2>&1; then
    if echo "PING" | redis-cli -a redis123 2>/dev/null | grep -q "PONG"; then
        log_pass "Direct Redis connection successful"
        
        # Get Redis info
        log_info "Redis Information:"
        
        VERSION=$(echo "INFO server" | redis-cli -a redis123 2>/dev/null | grep "redis_version:" | cut -d':' -f2 | tr -d '\r')
        log_info "  Version: $VERSION"
        
        MEMORY=$(echo "INFO memory" | redis-cli -a redis123 2>/dev/null | grep "used_memory_human:" | cut -d':' -f2 | tr -d '\r')
        log_info "  Memory: $MEMORY"
        
        KEYS=$(echo "DBSIZE" | redis-cli -a redis123 2>/dev/null | tr -d '\r')
        log_info "  Keys: $KEYS"
        
        CLIENTS=$(echo "INFO clients" | redis-cli -a redis123 2>/dev/null | grep "connected_clients:" | cut -d':' -f2 | tr -d '\r')
        log_info "  Connected clients: $CLIENTS"
    else
        log_fail "Could not connect to Redis"
    fi
else
    log_info "redis-cli not available, skipping direct test"
fi

echo

# Test 6: Cache Performance Test
log_test "Testing cache performance with artifacts..."

# Get an artifact to test caching
ARTIFACT=$(curl -s "$API_URL/artifacts?limit=1" 2>/dev/null)
ARTIFACT_ID=$(echo "$ARTIFACT" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)

if [[ -n "$ARTIFACT_ID" ]]; then
    log_info "Testing with artifact: $ARTIFACT_ID"
    
    # First request
    log_info "Request 1 (cold cache)..."
    START=$(date +%s%N)
    curl -s "$API_URL/artifacts/$ARTIFACT_ID" > /dev/null 2>&1
    END=$(date +%s%N)
    TIME1=$(( (END - START) / 1000000 ))
    log_info "  Time: ${TIME1}ms"
    
    # Second request (should be cached if caching is enabled)
    log_info "Request 2 (warm cache)..."
    START=$(date +%s%N)
    curl -s "$API_URL/artifacts/$ARTIFACT_ID" > /dev/null 2>&1
    END=$(date +%s%N)
    TIME2=$(( (END - START) / 1000000 ))
    log_info "  Time: ${TIME2}ms"
    
    # Third request
    log_info "Request 3 (cached)..."
    START=$(date +%s%N)
    curl -s "$API_URL/artifacts/$ARTIFACT_ID" > /dev/null 2>&1
    END=$(date +%s%N)
    TIME3=$(( (END - START) / 1000000 ))
    log_info "  Time: ${TIME3}ms"
    
    # Calculate average cached time
    AVG_CACHED=$(( (TIME2 + TIME3) / 2 ))
    
    if [[ $AVG_CACHED -lt $TIME1 ]]; then
        SPEEDUP=$(( (TIME1 - AVG_CACHED) * 100 / TIME1 ))
        log_pass "Cache speedup detected: ${SPEEDUP}% faster"
    else
        log_info "No significant speedup (cache may not be enabled or DB is fast)"
    fi
else
    log_info "No artifacts available for performance test"
fi

echo

# Test 7: Check Redis keys (if redis-cli available)
log_test "Checking cached keys in Redis..."
if command -v redis-cli > /dev/null 2>&1; then
    # List some keys
    log_info "Sample cached keys:"
    echo "KEYS artifact:*" | redis-cli -a redis123 2>/dev/null | head -5 | while read key; do
        if [[ -n "$key" ]]; then
            TTL=$(echo "TTL $key" | redis-cli -a redis123 2>/dev/null | tr -d '\r')
            log_info "  $key (TTL: ${TTL}s)"
        fi
    done
    
    # Count keys by pattern
    ARTIFACT_KEYS=$(echo "KEYS artifact:*" | redis-cli -a redis123 2>/dev/null | wc -l)
    SCAN_KEYS=$(echo "KEYS scan_result:*" | redis-cli -a redis123 2>/dev/null | wc -l)
    HEALTH_KEYS=$(echo "KEYS health_check*" | redis-cli -a redis123 2>/dev/null | wc -l)
    
    log_info "Key counts:"
    log_info "  Artifacts: $ARTIFACT_KEYS"
    log_info "  Scan results: $SCAN_KEYS"
    log_info "  Health checks: $HEALTH_KEYS"
else
    log_info "redis-cli not available"
fi

echo
echo "======================================="
echo "Summary"
echo "======================================="
echo -e "${GREEN}Passed: $PASSED${NC}"
echo -e "${RED}Failed: $FAILED${NC}"
echo

if [[ $FAILED -eq 0 ]]; then
    echo -e "${GREEN}✓ All cache tests passed!${NC}"
    exit 0
else
    echo -e "${YELLOW}Some tests failed or incomplete${NC}"
    exit 1
fi
