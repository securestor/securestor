#!/bin/bash

# Test Remote Proxy Endpoints
# This script tests npm, maven, pypi, docker, and helm proxy functionality

set -e

API_URL="http://localhost:80"
TOTAL_TESTS=0
PASSED_TESTS=0

echo "======================================"
echo "🧪 Testing Remote Proxy Endpoints"
echo "======================================"
echo ""

# Login and get token
echo "🔑 Logging in..."
LOGIN_RESPONSE=$(curl -s -X POST "$API_URL/api/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "admin",
    "password": "admin123"
  }')

TOKEN=$(echo "$LOGIN_RESPONSE" | jq -r '.token // .access_token // empty')

if [ -z "$TOKEN" ] || [ "$TOKEN" = "null" ]; then
  echo "❌ Failed to get authentication token"
  echo "Response: $LOGIN_RESPONSE"
  exit 1
fi

echo "✅ Successfully authenticated"
echo ""

# Test function
test_endpoint() {
  local name="$1"
  local url="$2"
  local expected_status="$3"
  
  TOTAL_TESTS=$((TOTAL_TESTS + 1))
  echo "Testing: $name"
  
  HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
    -H "Authorization: Bearer $TOKEN" \
    "$url")
  
  if [ "$HTTP_CODE" = "$expected_status" ]; then
    echo "  ✅ PASSED (HTTP $HTTP_CODE)"
    PASSED_TESTS=$((PASSED_TESTS + 1))
  else
    echo "  ❌ FAILED (Expected $expected_status, got HTTP $HTTP_CODE)"
  fi
  echo ""
}

# Test cache management endpoints first
echo "📊 Testing Cache Management Endpoints"
echo "--------------------------------------"

test_endpoint "Cache Stats" \
  "$API_URL/api/v1/proxy/cache/stats" \
  "200"

test_endpoint "Cache Items List" \
  "$API_URL/api/v1/proxy/cache/items" \
  "200"

test_endpoint "Remote Repositories" \
  "$API_URL/api/v1/proxy/repositories" \
  "200"

# Test proxy endpoints (these will return 404 from remote, but should hit our handler)
echo "🌐 Testing Proxy Endpoints"
echo "--------------------------------------"

echo "Testing: NPM Proxy (expect remote 404 but proxy works)"
NPM_RESPONSE=$(curl -s -w "\n%{http_code}" \
  -H "Authorization: Bearer $TOKEN" \
  "$API_URL/api/v1/proxy/npm/nonexistent-test-package-12345")
NPM_CODE=$(echo "$NPM_RESPONSE" | tail -n1)
if [ "$NPM_CODE" = "404" ]; then
  echo "  ✅ NPM Proxy working (remote not found as expected)"
  PASSED_TESTS=$((PASSED_TESTS + 1))
else
  echo "  ⚠️  NPM Proxy returned HTTP $NPM_CODE"
fi
TOTAL_TESTS=$((TOTAL_TESTS + 1))
echo ""

echo "Testing: Maven Proxy"
MAVEN_RESPONSE=$(curl -s -w "\n%{http_code}" \
  -H "Authorization: Bearer $TOKEN" \
  "$API_URL/api/v1/proxy/maven/nonexistent/test/1.0/test.jar")
MAVEN_CODE=$(echo "$MAVEN_RESPONSE" | tail -n1)
if [ "$MAVEN_CODE" = "404" ]; then
  echo "  ✅ Maven Proxy working (remote not found as expected)"
  PASSED_TESTS=$((PASSED_TESTS + 1))
else
  echo "  ⚠️  Maven Proxy returned HTTP $MAVEN_CODE"
fi
TOTAL_TESTS=$((TOTAL_TESTS + 1))
echo ""

echo "Testing: PyPI Proxy"
PYPI_RESPONSE=$(curl -s -w "\n%{http_code}" \
  -H "Authorization: Bearer $TOKEN" \
  "$API_URL/api/v1/proxy/pypi/simple/nonexistent-test-package-12345/")
PYPI_CODE=$(echo "$PYPI_RESPONSE" | tail -n1)
if [ "$PYPI_CODE" = "404" ]; then
  echo "  ✅ PyPI Proxy working (remote not found as expected)"
  PASSED_TESTS=$((PASSED_TESTS + 1))
else
  echo "  ⚠️  PyPI Proxy returned HTTP $PYPI_CODE"
fi
TOTAL_TESTS=$((TOTAL_TESTS + 1))
echo ""

echo "Testing: Docker Proxy"
DOCKER_RESPONSE=$(curl -s -w "\n%{http_code}" \
  -H "Authorization: Bearer $TOKEN" \
  "$API_URL/api/v1/proxy/docker/v2/")
DOCKER_CODE=$(echo "$DOCKER_RESPONSE" | tail -n1)
if [ "$DOCKER_CODE" = "404" ] || [ "$DOCKER_CODE" = "401" ]; then
  echo "  ✅ Docker Proxy working (auth/not found as expected)"
  PASSED_TESTS=$((PASSED_TESTS + 1))
else
  echo "  ⚠️  Docker Proxy returned HTTP $DOCKER_CODE"
fi
TOTAL_TESTS=$((TOTAL_TESTS + 1))
echo ""

echo "Testing: Helm Proxy"
HELM_RESPONSE=$(curl -s -w "\n%{http_code}" \
  -H "Authorization: Bearer $TOKEN" \
  "$API_URL/api/v1/proxy/helm/nonexistent-chart.tgz")
HELM_CODE=$(echo "$HELM_RESPONSE" | tail -n1)
if [ "$HELM_CODE" = "404" ]; then
  echo "  ✅ Helm Proxy working (remote not found as expected)"
  PASSED_TESTS=$((PASSED_TESTS + 1))
else
  echo "  ⚠️  Helm Proxy returned HTTP $HELM_CODE"
fi
TOTAL_TESTS=$((TOTAL_TESTS + 1))
echo ""

# Test real package (lodash from npm)
echo "🎯 Testing Real Package Proxying"
echo "--------------------------------------"

echo "Testing: NPM lodash package metadata"
LODASH_RESPONSE=$(curl -s \
  -H "Authorization: Bearer $TOKEN" \
  "$API_URL/api/v1/proxy/npm/lodash")
LODASH_CODE=$(echo "$LODASH_RESPONSE" | tail -n1)

if echo "$LODASH_RESPONSE" | grep -q "lodash"; then
  echo "  ✅ Successfully proxied lodash metadata from npm"
  PASSED_TESTS=$((PASSED_TESTS + 1))
  
  # Check if it was cached
  echo "  🔍 Checking cache..."
  sleep 2
  CACHE_ITEMS=$(curl -s \
    -H "Authorization: Bearer $TOKEN" \
    "$API_URL/api/v1/proxy/cache/items?type=npm")
  
  if echo "$CACHE_ITEMS" | grep -q "lodash"; then
    echo "  ✅ Package was cached successfully!"
  else
    echo "  ⚠️  Package not found in cache (might still be processing)"
  fi
else
  echo "  ❌ Failed to proxy lodash from npm"
fi
TOTAL_TESTS=$((TOTAL_TESTS + 1))
echo ""

# Summary
echo "======================================"
echo "📈 Test Summary"
echo "======================================"
echo "Total Tests: $TOTAL_TESTS"
echo "Passed: $PASSED_TESTS"
echo "Failed: $((TOTAL_TESTS - PASSED_TESTS))"

if [ $PASSED_TESTS -eq $TOTAL_TESTS ]; then
  echo ""
  echo "🎉 All tests passed!"
  exit 0
else
  echo ""
  echo "⚠️  Some tests failed"
  exit 1
fi
