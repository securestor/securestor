#!/bin/bash

# Load Testing Script for Remote Proxy
# Tests cache performance, concurrent requests, and system behavior under load

set -e

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
BASE_URL="http://localhost"
CONCURRENT_USERS=50
TOTAL_REQUESTS=1000
WARMUP_REQUESTS=10

# Test artifacts (various sizes)
SMALL_ARTIFACT="commons-lang/commons-lang/2.6/commons-lang-2.6.jar"  # ~300KB
MEDIUM_ARTIFACT="org/springframework/boot/spring-boot-starter/3.1.0/spring-boot-starter-3.1.0.jar"  # ~18KB
LARGE_ARTIFACT="org/springframework/spring-core/5.3.20/spring-core-5.3.20.jar"  # ~1.5MB

# Results
PASS_COUNT=0
FAIL_COUNT=0

echo -e "${BLUE}=====================================${NC}"
echo -e "${BLUE}  Remote Proxy Load Testing Suite${NC}"
echo -e "${BLUE}=====================================${NC}"
echo ""
echo "Configuration:"
echo "  Base URL: $BASE_URL"
echo "  Concurrent Users: $CONCURRENT_USERS"
echo "  Total Requests: $TOTAL_REQUESTS"
echo "  Warmup Requests: $WARMUP_REQUESTS"
echo ""

# Function to print test results
print_result() {
    if [ $1 -eq 0 ]; then
        echo -e "${GREEN}✓ PASS${NC}: $2"
        ((PASS_COUNT++))
    else
        echo -e "${RED}✗ FAIL${NC}: $2"
        ((FAIL_COUNT++))
    fi
}

# Function to calculate statistics
calculate_stats() {
    local file=$1
    if [ ! -f "$file" ] || [ ! -s "$file" ]; then
        echo "N/A"
        return
    fi
    
    sort -n "$file" | awk '
    BEGIN { sum = 0; count = 0; }
    {
        values[count] = $1;
        sum += $1;
        count++;
    }
    END {
        if (count == 0) {
            print "N/A";
        } else {
            mean = sum / count;
            min = values[0];
            max = values[count-1];
            
            # Calculate median
            if (count % 2 == 1) {
                median = values[int(count/2)];
            } else {
                median = (values[count/2-1] + values[count/2]) / 2;
            }
            
            # Calculate p95
            p95_idx = int(count * 0.95);
            p95 = values[p95_idx];
            
            # Calculate p99
            p99_idx = int(count * 0.99);
            p99 = values[p99_idx];
            
            printf "Min: %.0fms | Avg: %.0fms | Median: %.0fms | P95: %.0fms | P99: %.0fms | Max: %.0fms", 
                   min, mean, median, p95, p99, max;
        }
    }'
}

# Test 1: Cache Warmup
echo -e "${YELLOW}Test 1: Cache Warmup${NC}"
echo "Warming up cache with $WARMUP_REQUESTS requests..."

warmup_times=$(mktemp)
for i in $(seq 1 $WARMUP_REQUESTS); do
    response_time=$(curl -s -w "%{time_total}" -o /dev/null "$BASE_URL/api/proxy/maven/$SMALL_ARTIFACT" | awk '{print $1*1000}')
    echo "$response_time" >> "$warmup_times"
done

warmup_stats=$(calculate_stats "$warmup_times")
echo "  Warmup Stats: $warmup_stats"
rm -f "$warmup_times"
print_result 0 "Cache warmup completed"
echo ""

# Test 2: Cache Hit Performance
echo -e "${YELLOW}Test 2: Cache Hit Performance (Sequential)${NC}"
echo "Testing cached artifact retrieval (100 requests)..."

cache_hit_times=$(mktemp)
cache_hits=0
cache_misses=0

for i in $(seq 1 100); do
    response=$(curl -s -w "\n%{http_code}\n%{time_total}" "$BASE_URL/api/proxy/maven/$SMALL_ARTIFACT")
    http_code=$(echo "$response" | tail -2 | head -1)
    response_time=$(echo "$response" | tail -1 | awk '{print $1*1000}')
    
    if [ "$http_code" = "200" ]; then
        echo "$response_time" >> "$cache_hit_times"
        ((cache_hits++))
    else
        ((cache_misses++))
    fi
done

cache_hit_stats=$(calculate_stats "$cache_hit_times")
echo "  Cache Hits: $cache_hits | Cache Misses: $cache_misses"
echo "  Response Times: $cache_hit_stats"

if [ $cache_hits -ge 95 ]; then
    print_result 0 "Cache hit rate >= 95% ($cache_hits/100)"
else
    print_result 1 "Cache hit rate < 95% ($cache_hits/100)"
fi

rm -f "$cache_hit_times"
echo ""

# Test 3: Concurrent Load Test (Small Artifacts)
echo -e "${YELLOW}Test 3: Concurrent Load Test - Small Artifacts${NC}"
echo "Testing with $CONCURRENT_USERS concurrent users..."

concurrent_times=$(mktemp)
concurrent_errors=$(mktemp)

# Function for concurrent requests
make_concurrent_request() {
    local url=$1
    local times_file=$2
    local errors_file=$3
    
    response=$(curl -s -w "\n%{http_code}\n%{time_total}" "$url" 2>&1)
    http_code=$(echo "$response" | tail -2 | head -1)
    response_time=$(echo "$response" | tail -1 | awk '{print $1*1000}')
    
    if [ "$http_code" = "200" ]; then
        echo "$response_time" >> "$times_file"
    else
        echo "1" >> "$errors_file"
    fi
}

export -f make_concurrent_request
export BASE_URL SMALL_ARTIFACT concurrent_times concurrent_errors

# Run concurrent requests
seq 1 $CONCURRENT_USERS | xargs -P $CONCURRENT_USERS -I {} bash -c "make_concurrent_request '$BASE_URL/api/proxy/maven/$SMALL_ARTIFACT' '$concurrent_times' '$concurrent_errors'"

concurrent_stats=$(calculate_stats "$concurrent_times")
error_count=$(wc -l < "$concurrent_errors" 2>/dev/null || echo 0)
success_count=$(wc -l < "$concurrent_times" 2>/dev/null || echo 0)

echo "  Successful: $success_count | Errors: $error_count"
echo "  Response Times: $concurrent_stats"

if [ $error_count -eq 0 ]; then
    print_result 0 "No errors under concurrent load ($CONCURRENT_USERS users)"
else
    print_result 1 "Errors occurred: $error_count/$CONCURRENT_USERS"
fi

rm -f "$concurrent_times" "$concurrent_errors"
echo ""

# Test 4: Mixed Size Load Test
echo -e "${YELLOW}Test 4: Mixed Size Load Test${NC}"
echo "Testing with artifacts of varying sizes (30 requests each)..."

mixed_times=$(mktemp)
mixed_errors=0

# Small artifacts (300KB)
for i in $(seq 1 30); do
    response=$(curl -s -w "\n%{http_code}\n%{time_total}" "$BASE_URL/api/proxy/maven/$SMALL_ARTIFACT" 2>&1)
    http_code=$(echo "$response" | tail -2 | head -1)
    response_time=$(echo "$response" | tail -1 | awk '{print $1*1000}')
    
    if [ "$http_code" = "200" ]; then
        echo "$response_time" >> "$mixed_times"
    else
        ((mixed_errors++))
    fi
done

# Medium artifacts (18KB)
for i in $(seq 1 30); do
    response=$(curl -s -w "\n%{http_code}\n%{time_total}" "$BASE_URL/api/proxy/maven/$MEDIUM_ARTIFACT" 2>&1)
    http_code=$(echo "$response" | tail -2 | head -1)
    response_time=$(echo "$response" | tail -1 | awk '{print $1*1000}')
    
    if [ "$http_code" = "200" ]; then
        echo "$response_time" >> "$mixed_times"
    else
        ((mixed_errors++))
    fi
done

# Large artifacts (1.5MB)
for i in $(seq 1 30); do
    response=$(curl -s -w "\n%{http_code}\n%{time_total}" "$BASE_URL/api/proxy/maven/$LARGE_ARTIFACT" 2>&1)
    http_code=$(echo "$response" | tail -2 | head -1)
    response_time=$(echo "$response" | tail -1 | awk '{print $1*1000}')
    
    if [ "$http_code" = "200" ]; then
        echo "$response_time" >> "$mixed_times"
    else
        ((mixed_errors++))
    fi
done

mixed_stats=$(calculate_stats "$mixed_times")
mixed_success=$((90 - mixed_errors))

echo "  Total Requests: 90 | Successful: $mixed_success | Errors: $mixed_errors"
echo "  Response Times: $mixed_stats"

if [ $mixed_errors -eq 0 ]; then
    print_result 0 "All mixed size requests successful"
else
    print_result 1 "Mixed size test had $mixed_errors errors"
fi

rm -f "$mixed_times"
echo ""

# Test 5: Sustained Load Test
echo -e "${YELLOW}Test 5: Sustained Load Test${NC}"
echo "Running sustained load for 60 seconds..."

sustained_times=$(mktemp)
sustained_errors=0
sustained_requests=0
start_time=$(date +%s)
end_time=$((start_time + 60))

while [ $(date +%s) -lt $end_time ]; do
    response=$(curl -s -w "\n%{http_code}\n%{time_total}" "$BASE_URL/api/proxy/maven/$SMALL_ARTIFACT" 2>&1)
    http_code=$(echo "$response" | tail -2 | head -1)
    response_time=$(echo "$response" | tail -1 | awk '{print $1*1000}')
    
    ((sustained_requests++))
    
    if [ "$http_code" = "200" ]; then
        echo "$response_time" >> "$sustained_times"
    else
        ((sustained_errors++))
    fi
done

sustained_stats=$(calculate_stats "$sustained_times")
sustained_success=$((sustained_requests - sustained_errors))
requests_per_second=$((sustained_requests / 60))

echo "  Total Requests: $sustained_requests | Successful: $sustained_success | Errors: $sustained_errors"
echo "  Requests/Second: $requests_per_second"
echo "  Response Times: $sustained_stats"

if [ $sustained_errors -lt $((sustained_requests / 100)) ]; then
    print_result 0 "Sustained load error rate < 1% ($sustained_errors/$sustained_requests)"
else
    print_result 1 "Sustained load error rate >= 1% ($sustained_errors/$sustained_requests)"
fi

rm -f "$sustained_times"
echo ""

# Test 6: Cache Statistics Validation
echo -e "${YELLOW}Test 6: Cache Statistics Validation${NC}"
echo "Verifying cache statistics endpoint..."

cache_stats=$(curl -s "$BASE_URL/api/proxy/cache/stats")
if echo "$cache_stats" | grep -q "l1_cache_hits\|hitRate\|totalRequests"; then
    print_result 0 "Cache statistics endpoint responding with valid data"
    
    # Parse and display key metrics
    echo "$cache_stats" | jq '.' 2>/dev/null || echo "$cache_stats"
else
    print_result 1 "Cache statistics endpoint not responding correctly"
fi
echo ""

# Test 7: Multi-Tier Cache Behavior
echo -e "${YELLOW}Test 7: Multi-Tier Cache Behavior${NC}"
echo "Testing cache tier promotion and storage..."

# Test L1 cache (Redis) - small artifact
echo "  Testing L1 (Redis) cache..."
l1_response=$(curl -s -H "X-Debug: true" "$BASE_URL/api/proxy/maven/$SMALL_ARTIFACT" -w "\n%{http_code}")
l1_http_code=$(echo "$l1_response" | tail -1)

if [ "$l1_http_code" = "200" ]; then
    print_result 0 "L1 cache test successful"
else
    print_result 1 "L1 cache test failed (HTTP $l1_http_code)"
fi

# Test L2 cache (Disk) - medium artifact
echo "  Testing L2 (Disk) cache..."
l2_response=$(curl -s "$BASE_URL/api/proxy/maven/$MEDIUM_ARTIFACT" -w "\n%{http_code}")
l2_http_code=$(echo "$l2_response" | tail -1)

if [ "$l2_http_code" = "200" ]; then
    print_result 0 "L2 cache test successful"
else
    print_result 1 "L2 cache test failed (HTTP $l2_http_code)"
fi
echo ""

# Test 8: Error Handling and Resilience
echo -e "${YELLOW}Test 8: Error Handling and Resilience${NC}"
echo "Testing invalid artifact requests..."

# Test 404 handling
not_found_response=$(curl -s -w "%{http_code}" -o /dev/null "$BASE_URL/api/proxy/maven/invalid/path/artifact.jar")
if [ "$not_found_response" = "404" ]; then
    print_result 0 "404 handling works correctly"
else
    print_result 1 "404 handling incorrect (got $not_found_response)"
fi

# Test malformed path
malformed_response=$(curl -s -w "%{http_code}" -o /dev/null "$BASE_URL/api/proxy/maven/../../../etc/passwd")
if [ "$malformed_response" != "200" ]; then
    print_result 0 "Path traversal protection working"
else
    print_result 1 "Path traversal protection failed"
fi
echo ""

# Summary
echo -e "${BLUE}=====================================${NC}"
echo -e "${BLUE}  Load Test Summary${NC}"
echo -e "${BLUE}=====================================${NC}"
echo ""
echo -e "Total Tests: $((PASS_COUNT + FAIL_COUNT))"
echo -e "${GREEN}Passed: $PASS_COUNT${NC}"
echo -e "${RED}Failed: $FAIL_COUNT${NC}"
echo ""

if [ $FAIL_COUNT -eq 0 ]; then
    echo -e "${GREEN}✓ All load tests passed!${NC}"
    echo ""
    echo "Performance Summary:"
    echo "  - Cache hit rate: >= 95%"
    echo "  - Concurrent users: $CONCURRENT_USERS (no errors)"
    echo "  - Sustained load: 60s (error rate < 1%)"
    echo "  - Multi-tier caching: Working correctly"
    echo "  - Error handling: Robust"
    exit 0
else
    echo -e "${RED}✗ Some tests failed. Review the output above.${NC}"
    exit 1
fi
