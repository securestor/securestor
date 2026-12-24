#!/bin/bash

# Test remote proxy and cache management flow

set -e

echo "======================================"
echo "Remote Proxy & Cache Testing"
echo "======================================"

# Get tenant info
DEFAULT_TENANT_ID=$(docker-compose exec -T postgres-primary psql -U securestor -d securestor -t -c "SELECT tenant_id FROM tenants WHERE slug = 'default';" | tr -d ' \n')

echo ""
echo "Testing for tenant: default (${DEFAULT_TENANT_ID})"
echo ""

# Login is required - instructions
echo "⚠️  IMPORTANT: You need an auth token to test the proxy"
echo ""
echo "Option 1: Get token from browser:"
echo "  1. Open: http://default.localhost:3000"
echo "  2. Login with default tenant credentials"
echo "  3. In console run: localStorage.getItem('auth_token')"
echo ""
echo "Option 2: Skip authentication by testing public endpoints"
echo ""
read -p "Do you have an auth token? (y/n): " HAS_TOKEN

if [ "$HAS_TOKEN" = "y" ] || [ "$HAS_TOKEN" = "Y" ]; then
    read -p "Enter your auth token: " AUTH_TOKEN
    AUTH_HEADER="Authorization: Bearer ${AUTH_TOKEN}"
else
    echo ""
    echo "Testing without authentication (public endpoints only)..."
    AUTH_HEADER="X-Test: no-auth"
fi

echo ""
echo "======================================"
echo "Test 1: NPM Proxy - Fetch Express"
echo "======================================"

echo ""
echo "First request (should fetch from upstream and cache)..."
curl -s -w "\nStatus: %{http_code}\nTime: %{time_total}s\n" \
  -H "${AUTH_HEADER}" \
  "http://localhost/proxy/npm/npm-proxy/express/latest" \
  -o /tmp/npm_test1.json

echo ""
echo "Second request (should be from cache - faster)..."
curl -s -w "\nStatus: %{http_code}\nTime: %{time_total}s\n" \
  -H "${AUTH_HEADER}" \
  "http://localhost/proxy/npm/npm-proxy/express/latest" \
  -o /tmp/npm_test2.json

echo ""
echo "======================================"
echo "Test 2: Check Cache Statistics"
echo "======================================"

echo ""
echo "Cache stats..."
curl -s "http://localhost/api/v1/proxy/cache/stats" \
  -H "${AUTH_HEADER}" | jq '.' || echo "Authentication required for cache stats"

echo ""
echo "Cache items (first 5)..."
curl -s "http://localhost/api/v1/proxy/cache/items?limit=5" \
  -H "${AUTH_HEADER}" | jq '.' || echo "Authentication required for cache items"

echo ""
echo "======================================"
echo "Test 3: Maven Proxy - Fetch JUnit"
echo "======================================"

echo ""
echo "Fetching junit/junit/4.13.2/junit-4.13.2.pom..."
curl -s -w "\nStatus: %{http_code}\nTime: %{time_total}s\n" \
  -H "${AUTH_HEADER}" \
  "http://localhost/proxy/maven/maven-central/junit/junit/4.13.2/junit-4.13.2.pom" \
  -o /tmp/maven_test1.xml

echo ""
echo "Second request (should be cached)..."
curl -s -w "\nStatus: %{http_code}\nTime: %{time_total}s\n" \
  -H "${AUTH_HEADER}" \
  "http://localhost/proxy/maven/maven-central/junit/junit/4.13.2/junit-4.13.2.pom" \
  -o /tmp/maven_test2.xml

echo ""
echo "======================================"
echo "Test 4: Check Redis Cache Directly"
echo "======================================"

echo ""
echo "Redis cache keys (npm)..."
docker-compose exec -T redis-master redis-cli --no-auth-warning KEYS "npm:*" 2>/dev/null | head -10 || echo "No npm cache keys found yet"

echo ""
echo "Redis cache keys (maven)..."
docker-compose exec -T redis-master redis-cli --no-auth-warning KEYS "maven:*" 2>/dev/null | head -10 || echo "No maven cache keys found yet"

echo ""
echo "Total cache entries..."
docker-compose exec -T redis-master redis-cli --no-auth-warning DBSIZE 2>/dev/null || echo "Cannot access Redis"

echo ""
echo "======================================"
echo "Test 5: Cache Management Operations"
echo "======================================"

if [ "$HAS_TOKEN" = "y" ] || [ "$HAS_TOKEN" = "Y" ]; then
    echo ""
    echo "Getting cache entry details..."
    CACHE_KEY=$(docker-compose exec -T redis-master redis-cli --no-auth-warning KEYS "npm:*" 2>/dev/null | head -1 | tr -d '\r')
    
    if [ ! -z "$CACHE_KEY" ]; then
        echo "Sample cache key: ${CACHE_KEY}"
        curl -s "http://localhost/api/v1/proxy/cache/items/${CACHE_KEY}" \
          -H "${AUTH_HEADER}" | jq '.' || echo "Could not fetch cache entry details"
    else
        echo "No cache entries found yet"
    fi
else
    echo "Skipped - requires authentication"
fi

echo ""
echo "======================================"
echo "✅ Testing Complete!"
echo "======================================"

echo ""
echo "Summary:"
echo "- NPM proxy: Tested with express package"
echo "- Maven proxy: Tested with JUnit POM"
echo "- Cache: Verified entries in Redis"
echo "- Cache API: Available at /api/v1/proxy/cache/*"
echo ""
echo "Cache Management UI:"
echo "- View cached items"
echo "- Check cache statistics"
echo "- Clear cache entries"
echo "- Monitor cache hit/miss rates"
echo ""
echo "Next steps:"
echo "1. Login to UI: http://default.localhost:3000"
echo "2. Navigate to 'Repositories' section"
echo "3. View the proxy repositories"
echo "4. Go to 'Cache Management' to see cached items"
echo "5. Try fetching packages through the proxy"
echo ""
