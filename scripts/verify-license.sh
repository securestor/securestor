#!/bin/bash

# ============================================================================
# Quick License Verification Script
# ============================================================================
# Simple smoke test for license system - verifies basic functionality
# ============================================================================

set -e

BASE_URL="${BASE_URL:-http://localhost:8080}"
API="${BASE_URL}/api/v1"

echo "🔍 Quick License System Verification"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# 1. Health Check
echo "1️⃣  Checking license health..."
health=$(curl -s "${API}/license/health" || echo '{"error":"connection failed"}')
if echo "$health" | grep -q "healthy"; then
    echo "   ✅ License system is healthy"
else
    echo "   ⚠️  Health check response: $health"
fi
echo ""

# 2. Current License
echo "2️⃣  Checking current license..."
license=$(curl -s "${API}/license" || echo '{"error":"connection failed"}')
tier=$(echo "$license" | jq -r '.feature_tier // "unknown"' 2>/dev/null || echo "unknown")
status=$(echo "$license" | jq -r '.status // "unknown"' 2>/dev/null || echo "unknown")
echo "   Tier: $tier"
echo "   Status: $status"
echo ""

# 3. Capabilities
echo "3️⃣  Checking capabilities..."
caps=$(curl -s "${API}/license/capabilities" || echo '{"error":"connection failed"}')
is_active=$(echo "$caps" | jq -r '.is_active // false' 2>/dev/null || echo "false")
days=$(echo "$caps" | jq -r '.days_until_expiry // "N/A"' 2>/dev/null || echo "N/A")

if [ "$is_active" = "true" ]; then
    echo "   ✅ License is active"
    echo "   ⏱  Days until expiry: $days"
else
    echo "   ⚠️  License is not active"
fi
echo ""

# 4. Features
echo "4️⃣  Checking feature availability..."
features=$(curl -s "${API}/license/features" || echo '[]')
feature_count=$(echo "$features" | jq 'length' 2>/dev/null || echo "0")
echo "   Available features: $feature_count"
echo ""

# 5. Usage
echo "5️⃣  Checking resource usage..."
usage=$(curl -s "${API}/license/usage" || echo '{"error":"connection failed"}')
if echo "$usage" | jq -e '.usage' >/dev/null 2>&1; then
    echo "$usage" | jq -r '.usage | 
        "   Tenants: \(.current_tenants // 0) / \(.max_tenants // "∞")
   Nodes: \(.current_nodes // 0) / \(.max_nodes // "∞")
   Storage: \(.current_storage_gb // 0)GB / \(.max_storage_gb // "∞")GB"' 2>/dev/null || echo "   (usage data unavailable)"
else
    echo "   Usage data: $(echo $usage | jq -r '.message // .error // "unavailable"')"
fi
echo ""

# Summary
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "✅ License verification complete"
echo ""
echo "For detailed testing, run:"
echo "   ./scripts/test-license-flow.sh"
echo ""
