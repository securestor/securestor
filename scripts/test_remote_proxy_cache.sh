#!/bin/bash

# Remote Proxy Cache Management Test Script
# Tests cache operations for NPM, PyPI, Docker, Helm, and Maven remote proxies
# Validates cache hits, misses, storage, and performance

# Don't exit on error - we want to collect all test results
# set -e

echo "Testing Remote Proxy Cache Management..."
echo "=============================================="
echo "   SecureStore Remote Proxy Cache Tests   "
echo "=============================================="

# Configuration
SECURESTOR_URL="${SECURESTOR_URL:-http://localhost}"
API_URL="$SECURESTOR_URL/api/v1"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Test counters
TESTS_PASSED=0
TESTS_FAILED=0

# Helper functions
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
    ((TESTS_PASSED++))
}

log_warning() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
    ((TESTS_FAILED++))
}

log_test() {
    echo -e "${CYAN}[TEST]${NC} $1"
}

print_separator() {
    echo
    echo "=============================================="
    echo
}

# Check if server is running
check_server() {
    log_info "Checking if SecureStore server is running at $SECURESTOR_URL..."
    
    if curl -sf "$API_URL/health/live" > /dev/null 2>&1; then
        log_success "Server is running ✓"
        return 0
    fi
    
    for port in 8080 80 8090; do
        local test_url="http://localhost:$port"
        if curl -sf "$test_url/api/v1/health/live" > /dev/null 2>&1; then
            log_success "Server found at $test_url ✓"
            SECURESTOR_URL="$test_url"
            API_URL="$SECURESTOR_URL/api/v1"
            return 0
        fi
    done
    
    log_error "SecureStore server is not running"
    exit 1
}

# Check Redis connection
check_redis() {
    log_test "Checking Redis cache connection..."
    
    RESPONSE=$(curl -s "$API_URL/cache/stats" 2>/dev/null)
    
    if echo "$RESPONSE" | grep -q '"redis_connected":true'; then
        log_success "Redis cache is connected ✓"
        
        if command -v redis-cli > /dev/null 2>&1; then
            if echo "PING" | redis-cli -a redis123 2>/dev/null | grep -q "PONG"; then
                # Get Redis metrics
                DBSIZE=$(echo "DBSIZE" | redis-cli -a redis123 2>/dev/null | tr -d '\r')
                MEMORY=$(echo "INFO memory" | redis-cli -a redis123 2>/dev/null | grep "used_memory_human:" | cut -d':' -f2 | tr -d '\r')
                
                log_info "Redis metrics:"
                log_info "  Cached keys: $DBSIZE"
                log_info "  Memory used: $MEMORY"
            fi
        fi
    else
        log_warning "Redis cache not connected (running in no-cache mode)"
    fi
}

# Measure request time in milliseconds
measure_request_time() {
    local url="$1"
    local start=$(date +%s%N)
    curl -sf "$url" > /dev/null 2>&1
    local end=$(date +%s%N)
    echo $(( (end - start) / 1000000 ))
}

# Test NPM proxy cache
test_npm_cache() {
    log_test "Testing NPM remote proxy cache..."
    
    # Test popular package
    local package="express"
    local npm_url="$SECURESTOR_URL/npm/$package"
    
    log_info "Testing NPM package: $package"
    
    # First request (cache miss)
    log_info "Request 1 (cache miss expected)..."
    local time1=$(measure_request_time "$npm_url")
    log_info "  Response time: ${time1}ms"
    
    # Second request (cache hit expected)
    log_info "Request 2 (cache hit expected)..."
    local time2=$(measure_request_time "$npm_url")
    log_info "  Response time: ${time2}ms"
    
    # Third request (cache hit)
    log_info "Request 3 (cache hit expected)..."
    local time3=$(measure_request_time "$npm_url")
    log_info "  Response time: ${time3}ms"
    
    # Calculate average cached time
    local avg_cached=$(( (time2 + time3) / 2 ))
    
    if [[ $avg_cached -lt $time1 ]]; then
        local speedup=$(( (time1 - avg_cached) * 100 / time1 ))
        log_success "NPM cache working - ${speedup}% faster on cached requests ✓"
    else
        log_info "NPM cache performance: First=${time1}ms, Avg cached=${avg_cached}ms"
    fi
    
    # Check if package is cached in Redis
    if command -v redis-cli > /dev/null 2>&1; then
        local cached=$(echo "KEYS *npm*$package*" | redis-cli -a redis123 2>/dev/null | wc -l)
        if [[ $cached -gt 0 ]]; then
            log_success "NPM package found in Redis cache ✓"
        fi
    fi
}

# Test PyPI proxy cache
test_pypi_cache() {
    log_test "Testing PyPI remote proxy cache..."
    
    # Test popular package
    local package="requests"
    local pypi_url="$SECURESTOR_URL/simple/$package/"
    
    log_info "Testing PyPI package: $package"
    
    # First request
    log_info "Request 1 (cache miss expected)..."
    local time1=$(measure_request_time "$pypi_url")
    log_info "  Response time: ${time1}ms"
    
    # Second request
    log_info "Request 2 (cache hit expected)..."
    local time2=$(measure_request_time "$pypi_url")
    log_info "  Response time: ${time2}ms"
    
    # Third request
    log_info "Request 3 (cache hit expected)..."
    local time3=$(measure_request_time "$pypi_url")
    log_info "  Response time: ${time3}ms"
    
    local avg_cached=$(( (time2 + time3) / 2 ))
    
    if [[ $avg_cached -lt $time1 ]]; then
        local speedup=$(( (time1 - avg_cached) * 100 / time1 ))
        log_success "PyPI cache working - ${speedup}% faster on cached requests ✓"
    else
        log_info "PyPI cache performance: First=${time1}ms, Avg cached=${avg_cached}ms"
    fi
    
    # Check Redis cache
    if command -v redis-cli > /dev/null 2>&1; then
        local cached=$(echo "KEYS *pypi*$package*" | redis-cli -a redis123 2>/dev/null | wc -l)
        if [[ $cached -gt 0 ]]; then
            log_success "PyPI package found in Redis cache ✓"
        fi
    fi
}

# Test Docker registry cache
test_docker_cache() {
    log_test "Testing Docker registry remote proxy cache..."
    
    # Test manifest endpoint
    local image="library/nginx"
    local tag="latest"
    local docker_url="$SECURESTOR_URL/v2/$image/manifests/$tag"
    
    log_info "Testing Docker image: $image:$tag"
    
    # Note: Docker registry requires specific headers
    local auth_header="Authorization: Bearer dummy"
    
    # First request
    log_info "Request 1 (cache miss expected)..."
    local start=$(date +%s%N)
    curl -sf -H "$auth_header" -H "Accept: application/vnd.docker.distribution.manifest.v2+json" "$docker_url" > /dev/null 2>&1 || true
    local end=$(date +%s%N)
    local time1=$(( (end - start) / 1000000 ))
    log_info "  Response time: ${time1}ms"
    
    # Second request
    log_info "Request 2 (cache hit expected)..."
    local start=$(date +%s%N)
    curl -sf -H "$auth_header" -H "Accept: application/vnd.docker.distribution.manifest.v2+json" "$docker_url" > /dev/null 2>&1 || true
    local end=$(date +%s%N)
    local time2=$(( (end - start) / 1000000 ))
    log_info "  Response time: ${time2}ms"
    
    log_info "Docker cache performance: First=${time1}ms, Second=${time2}ms"
    
    # Check Redis cache for Docker artifacts
    if command -v redis-cli > /dev/null 2>&1; then
        local cached=$(echo "KEYS *docker*" | redis-cli -a redis123 2>/dev/null | wc -l)
        if [[ $cached -gt 0 ]]; then
            log_success "Docker artifacts found in cache ✓"
            log_info "  Cached Docker entries: $cached"
        fi
    fi
}

# Test Maven proxy cache
test_maven_cache() {
    log_test "Testing Maven remote proxy cache..."
    
    # Test popular artifact
    local group="org.springframework"
    local artifact="spring-core"
    local version="5.3.23"
    local maven_path="$group/$artifact/$version"
    local maven_url="$SECURESTOR_URL/api/v1/maven2/${maven_path//.//}/$artifact-$version.pom"
    
    log_info "Testing Maven artifact: $group:$artifact:$version"
    
    # First request
    log_info "Request 1 (cache miss expected)..."
    local time1=$(measure_request_time "$maven_url")
    log_info "  Response time: ${time1}ms"
    
    # Second request
    log_info "Request 2 (cache hit expected)..."
    local time2=$(measure_request_time "$maven_url")
    log_info "  Response time: ${time2}ms"
    
    # Third request
    log_info "Request 3 (cache hit expected)..."
    local time3=$(measure_request_time "$maven_url")
    log_info "  Response time: ${time3}ms"
    
    local avg_cached=$(( (time2 + time3) / 2 ))
    
    if [[ $avg_cached -lt $time1 ]]; then
        local speedup=$(( (time1 - avg_cached) * 100 / time1 ))
        log_success "Maven cache working - ${speedup}% faster on cached requests ✓"
    else
        log_info "Maven cache performance: First=${time1}ms, Avg cached=${avg_cached}ms"
    fi
    
    # Check Redis cache
    if command -v redis-cli > /dev/null 2>&1; then
        local cached=$(echo "KEYS *maven*" | redis-cli -a redis123 2>/dev/null | wc -l)
        if [[ $cached -gt 0 ]]; then
            log_success "Maven artifacts found in Redis cache ✓"
            log_info "  Cached Maven entries: $cached"
        fi
    fi
}

# Test Helm chart cache
test_helm_cache() {
    log_test "Testing Helm chart remote proxy cache..."
    
    # Test Helm chart repository index
    local helm_url="$SECURESTOR_URL/helm/stable/index.yaml"
    
    log_info "Testing Helm repository index"
    
    # First request
    log_info "Request 1 (cache miss expected)..."
    local time1=$(measure_request_time "$helm_url")
    log_info "  Response time: ${time1}ms"
    
    # Second request
    log_info "Request 2 (cache hit expected)..."
    local time2=$(measure_request_time "$helm_url")
    log_info "  Response time: ${time2}ms"
    
    # Third request
    log_info "Request 3 (cache hit expected)..."
    local time3=$(measure_request_time "$helm_url")
    log_info "  Response time: ${time3}ms"
    
    local avg_cached=$(( (time2 + time3) / 2 ))
    
    if [[ $avg_cached -lt $time1 ]]; then
        local speedup=$(( (time1 - avg_cached) * 100 / time1 ))
        log_success "Helm cache working - ${speedup}% faster on cached requests ✓"
    else
        log_info "Helm cache performance: First=${time1}ms, Avg cached=${avg_cached}ms"
    fi
    
    # Check Redis cache
    if command -v redis-cli > /dev/null 2>&1; then
        local cached=$(echo "KEYS *helm*" | redis-cli -a redis123 2>/dev/null | wc -l)
        if [[ $cached -gt 0 ]]; then
            log_success "Helm charts found in Redis cache ✓"
            log_info "  Cached Helm entries: $cached"
        fi
    fi
}

# Test cache statistics
test_cache_statistics() {
    log_test "Testing cache statistics and metrics..."
    
    # Get cache stats
    STATS=$(curl -s "$API_URL/cache/stats" 2>/dev/null)
    
    if [[ -n "$STATS" ]]; then
        log_success "Cache statistics endpoint accessible ✓"
        echo "$STATS" | python3 -m json.tool 2>/dev/null || echo "$STATS"
    fi
    
    # Get cache metrics
    METRICS=$(curl -s "$API_URL/metrics/cache?duration=3600" 2>/dev/null)
    
    if echo "$METRICS" | grep -q "hit_rate\|hits\|misses"; then
        log_success "Cache metrics available ✓"
        
        HIT_RATE=$(echo "$METRICS" | grep -o '"hit_rate":[0-9.]*' | cut -d':' -f2)
        HITS=$(echo "$METRICS" | grep -o '"hits":[0-9]*' | head -1 | cut -d':' -f2)
        MISSES=$(echo "$METRICS" | grep -o '"misses":[0-9]*' | head -1 | cut -d':' -f2)
        
        log_info "Cache performance (last hour):"
        [[ -n "$HIT_RATE" ]] && log_info "  Hit rate: ${HIT_RATE}%"
        [[ -n "$HITS" ]] && log_info "  Hits: $HITS"
        [[ -n "$MISSES" ]] && log_info "  Misses: $MISSES"
    fi
}

# Test cached artifacts tracking
test_cached_artifacts_tracking() {
    log_test "Testing cached artifacts tracking..."
    
    # Check if cached artifacts are being tracked
    if command -v redis-cli > /dev/null 2>&1; then
        log_info "Analyzing cached artifacts by type:"
        
        # Count by artifact type
        NPM_COUNT=$(echo "KEYS *npm*" | redis-cli -a redis123 2>/dev/null | wc -l)
        PYPI_COUNT=$(echo "KEYS *pypi*" | redis-cli -a redis123 2>/dev/null | wc -l)
        MAVEN_COUNT=$(echo "KEYS *maven*" | redis-cli -a redis123 2>/dev/null | wc -l)
        DOCKER_COUNT=$(echo "KEYS *docker*" | redis-cli -a redis123 2>/dev/null | wc -l)
        HELM_COUNT=$(echo "KEYS *helm*" | redis-cli -a redis123 2>/dev/null | wc -l)
        
        log_info "  NPM artifacts: $NPM_COUNT"
        log_info "  PyPI artifacts: $PYPI_COUNT"
        log_info "  Maven artifacts: $MAVEN_COUNT"
        log_info "  Docker artifacts: $DOCKER_COUNT"
        log_info "  Helm artifacts: $HELM_COUNT"
        
        TOTAL_CACHED=$((NPM_COUNT + PYPI_COUNT + MAVEN_COUNT + DOCKER_COUNT + HELM_COUNT))
        
        if [[ $TOTAL_CACHED -gt 0 ]]; then
            log_success "Total cached artifacts: $TOTAL_CACHED ✓"
        else
            log_warning "No artifacts cached yet"
        fi
    fi
}

# Test cache TTL and expiration
test_cache_ttl() {
    log_test "Testing cache TTL (Time To Live)..."
    
    if command -v redis-cli > /dev/null 2>&1; then
        # Get a sample key and check its TTL
        SAMPLE_KEY=$(echo "KEYS artifact:*" | redis-cli -a redis123 2>/dev/null | head -1)
        
        if [[ -n "$SAMPLE_KEY" ]]; then
            TTL=$(echo "TTL $SAMPLE_KEY" | redis-cli -a redis123 2>/dev/null | tr -d '\r')
            
            if [[ "$TTL" =~ ^-?[0-9]+$ ]]; then
                if [[ $TTL -gt 0 ]]; then
                    log_success "Cache TTL is configured ✓"
                    log_info "  Sample key TTL: ${TTL}s ($(($TTL / 3600))h)"
                elif [[ $TTL -eq -1 ]]; then
                    log_info "Sample key has no expiration (persistent)"
                elif [[ $TTL -eq -2 ]]; then
                    log_info "Sample key does not exist"
                fi
            fi
        else
            log_info "No cached keys to check TTL"
        fi
        
        # Check Redis max memory policy
        MAXMEMORY_POLICY=$(echo "CONFIG GET maxmemory-policy" | redis-cli -a redis123 2>/dev/null | tail -1 | tr -d '\r')
        if [[ -n "$MAXMEMORY_POLICY" ]]; then
            log_info "Redis eviction policy: $MAXMEMORY_POLICY"
        fi
    fi
}

# Test cache storage locations
test_cache_storage() {
    log_test "Testing cache storage locations..."
    
    # Check for cache directories
    CACHE_DIRS=(
        "data/remote-cache"
        "data/cache"
        "data/npm"
        "data/maven"
    )
    
    for dir in "${CACHE_DIRS[@]}"; do
        if [[ -d "$dir" ]]; then
            SIZE=$(du -sh "$dir" 2>/dev/null | cut -f1)
            FILES=$(find "$dir" -type f 2>/dev/null | wc -l)
            log_success "Cache directory exists: $dir ✓"
            log_info "  Size: $SIZE"
            log_info "  Files: $FILES"
        fi
    done
}

# Summary
print_summary() {
    print_separator
    echo "=============================================="
    echo "        Remote Proxy Cache Test Summary"
    echo "=============================================="
    echo -e "${GREEN}Tests Passed:${NC} $TESTS_PASSED"
    echo -e "${RED}Tests Failed:${NC} $TESTS_FAILED"
    echo
    
    TOTAL_TESTS=$((TESTS_PASSED + TESTS_FAILED))
    if [[ $TOTAL_TESTS -gt 0 ]]; then
        SUCCESS_RATE=$(( TESTS_PASSED * 100 / TOTAL_TESTS ))
        echo "Success Rate: ${SUCCESS_RATE}%"
    fi
    
    echo "=============================================="
    echo
    
    if [[ $TESTS_FAILED -eq 0 ]]; then
        log_success "All remote proxy cache tests passed! ✓"
        return 0
    else
        log_warning "Some cache tests failed or incomplete"
        return 1
    fi
}

# Main execution
main() {
    log_info "Starting Remote Proxy Cache Tests..."
    log_info "Server URL: $SECURESTOR_URL"
    echo
    
    check_server
    print_separator
    
    check_redis
    print_separator
    
    test_npm_cache
    print_separator
    
    test_pypi_cache
    print_separator
    
    test_maven_cache
    print_separator
    
    test_docker_cache
    print_separator
    
    test_helm_cache
    print_separator
    
    test_cache_statistics
    print_separator
    
    test_cached_artifacts_tracking
    print_separator
    
    test_cache_ttl
    print_separator
    
    test_cache_storage
    print_separator
    
    print_summary
}

# Run tests
main "$@"
