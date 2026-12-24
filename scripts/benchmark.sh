#!/bin/bash
# Performance Benchmarking Script for SecureStor SaaS Deployment
# This script runs various load tests and measures performance metrics

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Configuration
API_URL="${API_URL:-https://api.securestor.com}"
CONCURRENT_USERS="${CONCURRENT_USERS:-100}"
DURATION="${DURATION:-300}" # 5 minutes
RAMP_UP="${RAMP_UP:-60}" # 1 minute

echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}SecureStor Performance Benchmark${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""
echo "API URL: $API_URL"
echo "Concurrent Users: $CONCURRENT_USERS"
echo "Duration: ${DURATION}s"
echo "Ramp-up: ${RAMP_UP}s"
echo ""

# Create results directory
RESULTS_DIR="benchmark-results-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RESULTS_DIR"

# Function to run k6 test
run_k6_test() {
    local test_name=$1
    local script=$2
    
    echo -e "${YELLOW}Running $test_name...${NC}"
    
    k6 run \
        --vus "$CONCURRENT_USERS" \
        --duration "${DURATION}s" \
        --ramp-up-time "${RAMP_UP}s" \
        --out json="$RESULTS_DIR/${test_name}.json" \
        --summary-export="$RESULTS_DIR/${test_name}-summary.json" \
        "$script"
    
    echo -e "${GREEN}✓ $test_name completed${NC}\n"
}

# Test 1: Health Check Endpoint
cat > "$RESULTS_DIR/test-health.js" << 'EOF'
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate } from 'k6/metrics';

const errorRate = new Rate('errors');

export const options = {
    thresholds: {
        'http_req_duration': ['p(95)<200', 'p(99)<500'],
        'errors': ['rate<0.01'],
    },
};

export default function () {
    const res = http.get(`${__ENV.API_URL}/health`);
    
    check(res, {
        'status is 200': (r) => r.status === 200,
        'response time < 200ms': (r) => r.timings.duration < 200,
    }) || errorRate.add(1);
    
    sleep(0.1);
}
EOF

# Test 2: Authentication
cat > "$RESULTS_DIR/test-auth.js" << 'EOF'
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate } from 'k6/metrics';

const errorRate = new Rate('errors');

export const options = {
    thresholds: {
        'http_req_duration': ['p(95)<500', 'p(99)<1000'],
        'errors': ['rate<0.01'],
    },
};

export default function () {
    const payload = JSON.stringify({
        username: 'testuser',
        password: 'testpass123'
    });
    
    const params = {
        headers: {
            'Content-Type': 'application/json',
        },
    };
    
    const res = http.post(`${__ENV.API_URL}/api/auth/login`, payload, params);
    
    check(res, {
        'status is 200 or 401': (r) => r.status === 200 || r.status === 401,
        'response time < 500ms': (r) => r.timings.duration < 500,
    }) || errorRate.add(1);
    
    sleep(1);
}
EOF

# Test 3: List Artifacts
cat > "$RESULTS_DIR/test-list-artifacts.js" << 'EOF'
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate } from 'k6/metrics';

const errorRate = new Rate('errors');
const TOKEN = __ENV.API_TOKEN || 'test-token';

export const options = {
    thresholds: {
        'http_req_duration': ['p(95)<500', 'p(99)<1000'],
        'errors': ['rate<0.05'],
    },
};

export default function () {
    const params = {
        headers: {
            'Authorization': `Bearer ${TOKEN}`,
        },
    };
    
    const res = http.get(`${__ENV.API_URL}/api/v1/artifacts`, params);
    
    check(res, {
        'status is 200': (r) => r.status === 200,
        'response time < 500ms': (r) => r.timings.duration < 500,
        'response has data': (r) => r.json('artifacts') !== undefined,
    }) || errorRate.add(1);
    
    sleep(0.5);
}
EOF

# Test 4: Mixed Workload
cat > "$RESULTS_DIR/test-mixed.js" << 'EOF'
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate } from 'k6/metrics';

const errorRate = new Rate('errors');
const TOKEN = __ENV.API_TOKEN || 'test-token';

export const options = {
    stages: [
        { duration: '1m', target: 50 },
        { duration: '3m', target: 100 },
        { duration: '1m', target: 50 },
    ],
    thresholds: {
        'http_req_duration': ['p(95)<1000', 'p(99)<2000'],
        'errors': ['rate<0.05'],
    },
};

export default function () {
    const params = {
        headers: {
            'Authorization': `Bearer ${TOKEN}`,
        },
    };
    
    // Weighted scenario
    const rand = Math.random();
    
    if (rand < 0.5) {
        // 50% - List artifacts
        http.get(`${__ENV.API_URL}/api/v1/artifacts`, params);
    } else if (rand < 0.8) {
        // 30% - List workflows
        http.get(`${__ENV.API_URL}/api/v1/workflows`, params);
    } else {
        // 20% - Get security tools
        http.get(`${__ENV.API_URL}/api/v1/security-tools`, params);
    }
    
    sleep(Math.random() * 2);
}
EOF

# Run tests
export API_URL
run_k6_test "health-check" "$RESULTS_DIR/test-health.js"
run_k6_test "authentication" "$RESULTS_DIR/test-auth.js"

# If token is provided, run authenticated tests
if [ -n "$API_TOKEN" ]; then
    export API_TOKEN
    run_k6_test "list-artifacts" "$RESULTS_DIR/test-list-artifacts.js"
    run_k6_test "mixed-workload" "$RESULTS_DIR/test-mixed.js"
fi

# Generate summary report
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}Generating Summary Report${NC}"
echo -e "${GREEN}========================================${NC}"

cat > "$RESULTS_DIR/SUMMARY.md" << EOF
# SecureStor Performance Benchmark Summary

**Date:** $(date)
**API URL:** $API_URL
**Duration:** ${DURATION}s
**Concurrent Users:** $CONCURRENT_USERS

## Test Results

### 1. Health Check Endpoint
- Target: P95 < 200ms, P99 < 500ms
- Results: See health-check-summary.json

### 2. Authentication
- Target: P95 < 500ms, P99 < 1000ms
- Results: See authentication-summary.json

### 3. List Artifacts
- Target: P95 < 500ms, P99 < 1000ms
- Results: See list-artifacts-summary.json

### 4. Mixed Workload
- Target: P95 < 1000ms, P99 < 2000ms
- Results: See mixed-workload-summary.json

## Performance Targets

| Metric | Target | Status |
|--------|--------|--------|
| P50 Response Time | < 200ms | - |
| P95 Response Time | < 500ms | - |
| P99 Response Time | < 1000ms | - |
| Error Rate | < 0.1% | - |
| Success Rate | > 99.9% | - |
| Throughput | > 1000 RPS | - |

## Recommendations

1. Review detailed metrics in JSON files
2. Compare with baseline metrics
3. Identify bottlenecks from traces
4. Optimize slow endpoints
5. Scale infrastructure if needed

## Files Generated

- \`health-check.json\` - Detailed health check metrics
- \`authentication.json\` - Authentication performance data
- \`list-artifacts.json\` - Artifact listing metrics
- \`mixed-workload.json\` - Mixed scenario results
- \`*-summary.json\` - Summary statistics

## Next Steps

1. Import JSON files into Grafana
2. Analyze performance bottlenecks
3. Review error logs for failures
4. Check database query performance
5. Validate cache hit rates
EOF

echo ""
echo -e "${GREEN}✓ Benchmark completed successfully!${NC}"
echo -e "${GREEN}Results saved to: $RESULTS_DIR${NC}"
echo ""
echo "To view results:"
echo "  cat $RESULTS_DIR/SUMMARY.md"
echo ""
echo "To analyze detailed metrics:"
echo "  cat $RESULTS_DIR/*-summary.json | jq"
echo ""

# Optional: Upload results to S3 or monitoring system
if [ -n "$UPLOAD_RESULTS" ]; then
    echo "Uploading results to S3..."
    aws s3 cp "$RESULTS_DIR" "s3://securestor-benchmarks/$RESULTS_DIR" --recursive
    echo -e "${GREEN}✓ Results uploaded${NC}"
fi
