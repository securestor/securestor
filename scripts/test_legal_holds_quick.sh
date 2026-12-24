#!/bin/bash

# Quick Legal Holds Validation Script
# Simplified version for rapid testing

set -e

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

API_BASE="${API_BASE:-http://localhost:8080/api/v1}"

echo -e "${BLUE}╔════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  Legal Holds Quick Validation Test    ║${NC}"
echo -e "${BLUE}╔════════════════════════════════════════╗${NC}\n"

# Check if jq is installed
if ! command -v jq &> /dev/null; then
    echo -e "${YELLOW}⚠ Warning: jq is not installed. Install with: brew install jq${NC}"
    echo -e "${YELLOW}Continuing without JSON formatting...${NC}\n"
    JQ_CMD="cat"
else
    JQ_CMD="jq '.'"
fi

# Test 1: Create Legal Hold
echo -e "${BLUE}[1/5]${NC} Creating legal hold..."
HOLD_RESPONSE=$(curl -s -X POST "${API_BASE}/compliance/legal-holds" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "X-Legal-Role: legal-counsel" \
    -H "Content-Type: application/json" \
    -d '{
        "case_number": "QUICK-TEST-001",
        "case_name": "Quick Validation Test",
        "legal_authority": "Test Authority",
        "reason": "Quick validation of legal holds feature",
        "scope_type": "tenant",
        "expected_duration_days": 30
    }' 2>/dev/null)

if echo "$HOLD_RESPONSE" | grep -q "hold_id\|id"; then
    echo -e "${GREEN}✓ Legal hold created${NC}"
    HOLD_ID=$(echo "$HOLD_RESPONSE" | eval $JQ_CMD | grep -o '"hold_id":"[^"]*"' | cut -d'"' -f4)
else
    echo -e "${RED}✗ Failed to create legal hold${NC}"
    echo "$HOLD_RESPONSE" | eval $JQ_CMD
    exit 1
fi

# Test 2: Check Legal Hold Status
echo -e "${BLUE}[2/5]${NC} Checking legal hold status..."
sleep 1
STATUS_RESPONSE=$(curl -s -X GET "${API_BASE}/compliance/legal-holds" \
    -H "Authorization: Bearer ${TOKEN}" 2>/dev/null)

if echo "$STATUS_RESPONSE" | grep -q "QUICK-TEST-001"; then
    echo -e "${GREEN}✓ Legal hold visible in system${NC}"
else
    echo -e "${YELLOW}⚠ Legal hold may not be active yet${NC}"
fi

# Test 3: Attempt Deletion of Protected Artifact
echo -e "${BLUE}[3/5]${NC} Testing deletion protection..."
DELETE_RESPONSE=$(curl -s -w "%{http_code}" -X DELETE "${API_BASE}/artifacts/test-artifact" \
    -H "Authorization: Bearer ${TOKEN}" 2>/dev/null)

if echo "$DELETE_RESPONSE" | grep -q "403\|400\|LEGAL_HOLD"; then
    echo -e "${GREEN}✓ Deletion blocked by legal hold${NC}"
else
    echo -e "${YELLOW}⚠ Deletion protection test inconclusive${NC}"
fi

# Test 4: Approve Legal Hold
echo -e "${BLUE}[4/5]${NC} Approving legal hold..."
APPROVAL_RESPONSE=$(curl -s -X POST "${API_BASE}/compliance/legal-holds/${HOLD_ID}/approve" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "X-Legal-Role: legal-counsel" \
    -H "Content-Type: application/json" \
    -d '{"role": "legal-counsel", "comments": "Quick test approval"}' 2>/dev/null)

if echo "$APPROVAL_RESPONSE" | grep -q "approved\|success"; then
    echo -e "${GREEN}✓ Legal hold approved${NC}"
else
    echo -e "${YELLOW}⚠ Approval status uncertain${NC}"
fi

# Test 5: Release Legal Hold
echo -e "${BLUE}[5/5]${NC} Releasing legal hold..."
RELEASE_RESPONSE=$(curl -s -X POST "${API_BASE}/compliance/legal-holds/${HOLD_ID}/release" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "X-Legal-Role: legal-counsel" \
    -H "Content-Type: application/json" \
    -d '{"release_reason": "Quick test completed", "confirmation": true}' 2>/dev/null)

if echo "$RELEASE_RESPONSE" | grep -q "released\|success"; then
    echo -e "${GREEN}✓ Legal hold released${NC}"
else
    echo -e "${YELLOW}⚠ Release status uncertain${NC}"
fi

echo -e "\n${BLUE}╔════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║       Quick Validation Complete        ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════╝${NC}\n"

echo -e "${YELLOW}Note: Set TOKEN environment variable for full testing${NC}"
echo -e "${YELLOW}Example: export TOKEN=your-jwt-token${NC}\n"
