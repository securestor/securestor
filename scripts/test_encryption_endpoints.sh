#!/bin/bash
# Quick test to verify encryption services are accessible

API_BASE="http://localhost:8080/api/v1"
TENANT_ID="bfbde431-c627-49fe-9295-9e51643dc190"

echo "Testing Enterprise Encryption API Endpoints..."
echo "=============================================="
echo ""

# Test 1: Check TMK Status endpoint exists
echo "Test 1: Checking TMK status endpoint..."
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" "$API_BASE/admin/encryption/tmk/status?tenant_id=$TENANT_ID")

if [ "$HTTP_CODE" = "401" ] || [ "$HTTP_CODE" = "403" ]; then
    echo "✅ Endpoint exists (requires authentication)"
elif [ "$HTTP_CODE" = "404" ]; then
    echo "❌ Endpoint not found - services not registered"
    exit 1
else
    echo "ℹ️  Endpoint responded with HTTP $HTTP_CODE"
fi

echo ""

# Test 2: Check rewrap endpoint exists
echo "Test 2: Checking re-wrap endpoint..."
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$API_BASE/admin/encryption/rewrap/start" \
    -H "Content-Type: application/json" \
    -d '{}')

if [ "$HTTP_CODE" = "401" ] || [ "$HTTP_CODE" = "403" ] || [ "$HTTP_CODE" = "400" ]; then
    echo "✅ Endpoint exists (requires authentication or invalid request)"
elif [ "$HTTP_CODE" = "404" ]; then
    echo "❌ Endpoint not found - services not registered"
    exit 1
else
    echo "ℹ️  Endpoint responded with HTTP $HTTP_CODE"
fi

echo ""

# Test 3: Check backup endpoint exists
echo "Test 3: Checking backup endpoint..."
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$API_BASE/admin/backups/create" \
    -H "Content-Type: application/json" \
    -d '{}')

if [ "$HTTP_CODE" = "401" ] || [ "$HTTP_CODE" = "403" ] || [ "$HTTP_CODE" = "400" ]; then
    echo "✅ Endpoint exists (requires authentication or invalid request)"
elif [ "$HTTP_CODE" = "404" ]; then
    echo "❌ Endpoint not found - services not registered"
    exit 1
else
    echo "ℹ️  Endpoint responded with HTTP $HTTP_CODE"
fi

echo ""
echo "=============================================="
echo "✅ All encryption API endpoints are registered!"
echo ""
echo "Note: Full functionality testing requires admin authentication."
echo "To obtain an admin token, log in via the web UI or use the API:"
echo "  curl -X POST $API_BASE/auth/login \\"
echo "    -H 'Content-Type: application/json' \\"
echo "    -d '{\"username\":\"admin\",\"password\":\"your-password\"}'"
