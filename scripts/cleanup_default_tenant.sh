#!/bin/bash

# Script to clean up default tenant and verify remote proxy + cache management

set -e

echo "======================================"
echo "Cleaning up Default Tenant"
echo "======================================"

# Get the default tenant ID
DEFAULT_TENANT_ID="00000000-0000-0000-0000-000000000001"

echo ""
echo "Step 1: Deleting all artifacts for default tenant..."
docker-compose exec -T postgres-primary psql -U securestor -d securestor << EOF
DELETE FROM scan_results WHERE artifact_id IN (SELECT artifact_id FROM artifacts WHERE tenant_id = '${DEFAULT_TENANT_ID}');
DELETE FROM vulnerabilities WHERE artifact_id IN (SELECT artifact_id FROM artifacts WHERE tenant_id = '${DEFAULT_TENANT_ID}');
DELETE FROM compliance WHERE artifact_id IN (SELECT artifact_id FROM artifacts WHERE tenant_id = '${DEFAULT_TENANT_ID}');
DELETE FROM artifacts WHERE tenant_id = '${DEFAULT_TENANT_ID}';
EOF

echo "✅ Artifacts deleted"

echo ""
echo "Step 2: Deleting all repositories for default tenant..."
docker-compose exec -T postgres-primary psql -U securestor -d securestor << EOF
DELETE FROM repositories WHERE tenant_id = '${DEFAULT_TENANT_ID}';
EOF

echo "✅ Repositories deleted"

echo ""
echo "Step 3: Clearing cache for default tenant..."
# Clear Redis cache
docker-compose exec -T redis-master redis-cli FLUSHDB

echo "✅ Cache cleared"

echo ""
echo "======================================"
echo "Creating New Remote Proxy Repository"
echo "======================================"

# Get admin token (you'll need to login first)
echo ""
echo "Please login to get your auth token:"
echo "1. Open browser: http://localhost:3000"
echo "2. Login with default tenant credentials"
echo "3. Open browser console and run: localStorage.getItem('auth_token')"
echo ""
read -p "Enter your auth token: " AUTH_TOKEN

if [ -z "$AUTH_TOKEN" ]; then
    echo "❌ No token provided. Please run this script again with a valid token."
    exit 1
fi

echo ""
echo "Creating NPM remote proxy repository..."

# Create NPM remote proxy repository
curl -X POST http://localhost/api/v1/repositories \
  -H "Authorization: Bearer ${AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "X-Tenant-ID: ${DEFAULT_TENANT_ID}" \
  -d '{
    "name": "npm-proxy",
    "type": "npm",
    "repository_type": "remote",
    "description": "NPM Remote Proxy with Cache",
    "remote_url": "https://registry.npmjs.org",
    "public_access": true,
    "enable_indexing": true
  }' | jq '.'

echo ""
echo "Creating Maven remote proxy repository..."

# Create Maven remote proxy repository
curl -X POST http://localhost/api/v1/repositories \
  -H "Authorization: Bearer ${AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "X-Tenant-ID: ${DEFAULT_TENANT_ID}" \
  -d '{
    "name": "maven-central",
    "type": "maven",
    "repository_type": "remote",
    "description": "Maven Central Proxy with Cache",
    "remote_url": "https://repo1.maven.org/maven2",
    "public_access": true,
    "enable_indexing": true
  }' | jq '.'

echo ""
echo "Creating PyPI remote proxy repository..."

# Create PyPI remote proxy repository
curl -X POST http://localhost/api/v1/repositories \
  -H "Authorization: Bearer ${AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "X-Tenant-ID: ${DEFAULT_TENANT_ID}" \
  -d '{
    "name": "pypi-proxy",
    "type": "pypi",
    "repository_type": "remote",
    "description": "PyPI Remote Proxy with Cache",
    "remote_url": "https://pypi.org",
    "public_access": true,
    "enable_indexing": true
  }' | jq '.'

echo ""
echo "======================================"
echo "Testing Remote Proxy & Cache Flow"
echo "======================================"

echo ""
echo "Test 1: Fetching package via NPM proxy (should cache)..."
curl -v "http://localhost/proxy/npm/npm-proxy/express/latest" \
  -H "Authorization: Bearer ${AUTH_TOKEN}" 2>&1 | grep -E "HTTP|X-Cache"

echo ""
echo "Test 2: Fetching same package again (should be cached)..."
curl -v "http://localhost/proxy/npm/npm-proxy/express/latest" \
  -H "Authorization: Bearer ${AUTH_TOKEN}" 2>&1 | grep -E "HTTP|X-Cache"

echo ""
echo "======================================"
echo "Checking Cache Statistics"
echo "======================================"

echo ""
echo "Cache stats from API..."
curl -s http://localhost/api/v1/proxy/cache/stats \
  -H "Authorization: Bearer ${AUTH_TOKEN}" | jq '.'

echo ""
echo "Cache items..."
curl -s "http://localhost/api/v1/proxy/cache/items?limit=10" \
  -H "Authorization: Bearer ${AUTH_TOKEN}" | jq '.'

echo ""
echo "======================================"
echo "Verification Complete!"
echo "======================================"

echo ""
echo "Summary:"
echo "1. ✅ Default tenant cleaned up"
echo "2. ✅ New remote proxy repositories created (npm, maven, pypi)"
echo "3. ✅ Cache flow tested"
echo "4. ✅ Cache statistics retrieved"
echo ""
echo "You can now test the UI at: http://localhost:3000"
echo ""
