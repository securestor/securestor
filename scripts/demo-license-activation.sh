#!/bin/bash

# ============================================================================
# License Activation Demo Script
# ============================================================================
# Interactive demo of the license activation workflow
# Simulates the user journey described in ENTERPRISE_LICENSE_FLOW.md
# ============================================================================

set -e

BASE_URL="${BASE_URL:-http://localhost:8080}"
API="${BASE_URL}/api/v1"
TENANT_ID="${TENANT_ID:-00000000-0000-0000-0000-000000000001}"

# Colors
BLUE='\033[0;34m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

clear
echo -e "${BLUE}╔═══════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║                                                           ║${NC}"
echo -e "${BLUE}║        SecureStore Enterprise License Activation          ║${NC}"
echo -e "${BLUE}║                   Interactive Demo                        ║${NC}"
echo -e "${BLUE}║                                                           ║${NC}"
echo -e "${BLUE}╚═══════════════════════════════════════════════════════════╝${NC}"
echo ""
echo "This demo walks through the enterprise license activation flow"
echo "as described in ENTERPRISE_LICENSE_FLOW.md"
echo ""
read -p "Press ENTER to continue..."
clear

# ============================================================================
# STEP 1: Check Initial State (Community Tier)
# ============================================================================
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo -e "${BLUE}STEP 1: Checking Initial System State${NC}"
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo ""
echo "A new SecureStore installation starts with a default Community license."
echo ""
read -p "Press ENTER to check current license..."
echo ""

current_license=$(curl -s "${API}/license" || echo '{}')
current_tier=$(echo "$current_license" | jq -r '.feature_tier // "unknown"' 2>/dev/null)
current_status=$(echo "$current_license" | jq -r '.status // "unknown"' 2>/dev/null)

echo "Current License Status:"
echo "  Tier: $current_tier"
echo "  Status: $current_status"
echo ""

if [ "$current_tier" = "community" ]; then
    echo -e "${YELLOW}✓${NC} System is running on Community tier (default)"
else
    echo -e "${GREEN}✓${NC} System has an active license: $current_tier"
fi
echo ""

capabilities=$(curl -s "${API}/license/capabilities" || echo '{}')
echo "Current Capabilities:"
echo "$capabilities" | jq '{
    tier: .feature_tier,
    is_active: .is_active,
    enabled_features: (.enabled_features | length),
    limits: .limits
}' 2>/dev/null || echo "$capabilities"
echo ""

read -p "Press ENTER to continue..."
clear

# ============================================================================
# STEP 2: View Available Features (Tier Comparison)
# ============================================================================
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo -e "${BLUE}STEP 2: Feature Tier Comparison${NC}"
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo ""
echo "Let's see what features are available in different tiers."
echo ""
read -p "Press ENTER to fetch feature catalog..."
echo ""

features=$(curl -s "${API}/license/features" || echo '[]')
echo "Feature Availability Matrix:"
echo ""
echo "$features" | jq -r '.[] | 
    "\(.feature_name):
    Community: \(if .available_in_community then "✓" else "✗" end)  
    Professional: \(if .available_in_professional then "✓" else "✗" end)  
    Enterprise: \(if .available_in_enterprise then "✓" else "✗" end)  
    Ultimate: \(if .available_in_ultimate then "✓" else "✗" end)
    "' 2>/dev/null | head -50 || echo "Feature catalog unavailable"

echo ""
read -p "Press ENTER to continue..."
clear

# ============================================================================
# STEP 3: License Activation Prompt
# ============================================================================
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo -e "${BLUE}STEP 3: License Activation${NC}"
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo ""
echo "To upgrade to Enterprise features, you need a valid license key."
echo ""
echo "License keys can be obtained from:"
echo "  • Sales team: sales@securestor.com"
echo "  • Customer portal: https://portal.securestor.com"
echo "  • Trial request: https://securestor.com/trial"
echo ""
echo "License Key Format:"
echo "  ENT-XXXX-XXXX-XXXX.BASE64-SIGNATURE"
echo ""

if [ -n "$LICENSE_KEY" ]; then
    echo -e "${GREEN}Found LICENSE_KEY in environment${NC}"
    echo ""
    read -p "Activate this license? [y/N] " -n 1 -r
    echo ""
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        ACTIVATE_LICENSE="$LICENSE_KEY"
    fi
else
    read -p "Do you have a license key to test? [y/N] " -n 1 -r
    echo ""
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        echo ""
        read -p "Enter license key: " ACTIVATE_LICENSE
    fi
fi

if [ -n "$ACTIVATE_LICENSE" ]; then
    echo ""
    echo "Activating license..."
    activation_result=$(curl -s -X POST "${API}/license/activate" \
        -H "Content-Type: application/json" \
        -H "X-Tenant-ID: ${TENANT_ID}" \
        -d "{\"license_key\": \"$ACTIVATE_LICENSE\"}" || echo '{"error":"activation failed"}')
    
    echo ""
    echo "Activation Response:"
    echo "$activation_result" | jq '.' 2>/dev/null || echo "$activation_result"
    echo ""
    
    if echo "$activation_result" | grep -q "success"; then
        echo -e "${GREEN}✓ License activated successfully!${NC}"
    else
        echo -e "${YELLOW}⚠ Activation response received (check above for details)${NC}"
    fi
else
    echo ""
    echo "Skipping activation (no license key provided)"
    echo ""
    echo "To test activation later, run:"
    echo "  LICENSE_KEY='your-key' $0"
fi

echo ""
read -p "Press ENTER to continue..."
clear

# ============================================================================
# STEP 4: Verify New Capabilities
# ============================================================================
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo -e "${BLUE}STEP 4: Verify Current Capabilities${NC}"
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo ""
echo "Let's check what capabilities are now available..."
echo ""

updated_license=$(curl -s "${API}/license" || echo '{}')
updated_tier=$(echo "$updated_license" | jq -r '.feature_tier // "unknown"' 2>/dev/null)
updated_caps=$(curl -s "${API}/license/capabilities" || echo '{}')

echo "Active License:"
echo "$updated_license" | jq '{
    tier: .feature_tier,
    status: .status,
    customer: .customer_name,
    expires: .expires_at,
    max_tenants: .max_tenants,
    max_nodes: .max_nodes
}' 2>/dev/null || echo "$updated_license"
echo ""

echo "Feature Status:"
test_features=("multi_tenancy" "sso_authentication" "advanced_encryption" "compliance_reporting")
for feature in "${test_features[@]}"; do
    result=$(curl -s -X POST "${API}/license/features/${feature}/check" \
        -H "Content-Type: application/json" || echo '{"allowed":false}')
    allowed=$(echo "$result" | jq -r '.allowed // false' 2>/dev/null)
    
    if [ "$allowed" = "true" ]; then
        echo -e "  ${GREEN}✓${NC} $feature: Available"
    else
        echo -e "  ${YELLOW}✗${NC} $feature: Not available"
    fi
done
echo ""

read -p "Press ENTER to continue..."
clear

# ============================================================================
# STEP 5: Usage Monitoring
# ============================================================================
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo -e "${BLUE}STEP 5: Resource Usage Monitoring${NC}"
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo ""
echo "Monitor current resource usage against license limits:"
echo ""

usage=$(curl -s "${API}/license/usage" || echo '{}')
echo "$usage" | jq '.' 2>/dev/null || echo "$usage"
echo ""

read -p "Press ENTER to continue..."
clear

# ============================================================================
# STEP 6: Offline License Export
# ============================================================================
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo -e "${BLUE}STEP 6: Offline License Export (Optional)${NC}"
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo ""
echo "For air-gapped deployments, you can export the license to a file."
echo ""
read -p "Export license for offline use? [y/N] " -n 1 -r
echo ""

if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo ""
    echo "Exporting license..."
    export_result=$(curl -s -X POST "${API}/license/export" \
        -H "X-Tenant-ID: ${TENANT_ID}" || echo '{"error":"export failed"}')
    
    echo "$export_result" | jq '.' 2>/dev/null || echo "$export_result"
    echo ""
    
    if echo "$export_result" | grep -q "success"; then
        echo -e "${GREEN}✓ License exported${NC}"
        echo ""
        echo "Exported license can be used in offline mode by:"
        echo "  1. Copying license.json to air-gapped system"
        echo "  2. Placing it in /etc/securestor/license.json"
        echo "  3. Setting LICENSE_MODE=offline environment variable"
    fi
else
    echo "Skipping offline export"
fi

echo ""
read -p "Press ENTER to continue..."
clear

# ============================================================================
# STEP 7: Health Check & Summary
# ============================================================================
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo -e "${BLUE}STEP 7: System Health Summary${NC}"
echo -e "${BLUE}══════════════════════════════════════════════════════════${NC}"
echo ""

health=$(curl -s "${API}/license/health" || echo '{}')
echo "License Health Status:"
echo "$health" | jq '.' 2>/dev/null || echo "$health"
echo ""

# Get final state
final_tier=$(echo "$updated_license" | jq -r '.feature_tier // "unknown"' 2>/dev/null)

echo -e "${GREEN}════════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}License Activation Demo Complete!${NC}"
echo -e "${GREEN}════════════════════════════════════════════════════════════${NC}"
echo ""
echo "Current Configuration:"
echo "  • License Tier: $final_tier"
echo "  • API Endpoint: $API"
echo "  • Tenant ID: $TENANT_ID"
echo ""
echo "Next Steps:"
echo ""
echo "  1. Configure SSO (if using Enterprise/Ultimate)"
echo "  2. Set up multi-tenancy (if using Professional+)"
echo "  3. Enable compliance reporting (if using Enterprise+)"
echo "  4. Configure advanced features per your tier"
echo ""
echo "Documentation:"
echo "  • License Flow: ENTERPRISE_LICENSE_FLOW.md"
echo "  • API Reference: docs/API_REFERENCE.md"
echo "  • Testing Guide: scripts/README_LICENSE_TESTING.md"
echo ""
echo "Support:"
echo "  • Email: support@securestor.com"
echo "  • Docs: https://docs.securestor.com"
echo ""
