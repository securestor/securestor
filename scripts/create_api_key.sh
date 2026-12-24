#!/bin/bash

# Script to create an API key via SecureStor API
# Usage: ./scripts/create_api_key.sh [username] [password]

set -e

# Colors for output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Default credentials
USERNAME="${1:-admin}"
PASSWORD="${2:-admin123}"
API_URL="${API_URL:-http://localhost:8080}"

echo -e "${BLUE}=== SecureStor API Key Creation ===${NC}"
echo ""

# Step 1: Login to get JWT token
echo -e "${YELLOW}[1/3] Authenticating as ${USERNAME}...${NC}"
LOGIN_RESPONSE=$(curl -s -X POST "${API_URL}/api/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"${USERNAME}\",\"password\":\"${PASSWORD}\"}")

TOKEN=$(echo "$LOGIN_RESPONSE" | jq -r '.token // empty')

if [ -z "$TOKEN" ] || [ "$TOKEN" = "null" ]; then
  echo -e "${RED}❌ Login failed${NC}"
  echo "Response: $LOGIN_RESPONSE"
  exit 1
fi

echo -e "${GREEN}✅ Authenticated successfully${NC}"
echo ""

# Step 2: Create API Key
echo -e "${YELLOW}[2/3] Creating API key...${NC}"
API_KEY_RESPONSE=$(curl -s -X POST "${API_URL}/api/v1/keys" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "CLI Generated Key",
    "description": "API key created via script for testing",
    "scopes": ["artifact:read", "artifact:write", "repository:read", "repository:write"],
    "rate_limit_per_hour": 1000,
    "rate_limit_per_day": 10000
  }')

# Check if creation was successful
API_KEY_ID=$(echo "$API_KEY_RESPONSE" | jq -r '.api_key.key_id // .key_id // empty')
API_KEY_SECRET=$(echo "$API_KEY_RESPONSE" | jq -r '.key_secret // .api_key_secret // empty')

if [ -z "$API_KEY_ID" ] || [ "$API_KEY_ID" = "null" ]; then
  echo -e "${RED}❌ API key creation failed${NC}"
  echo "Response: $API_KEY_RESPONSE"
  exit 1
fi

echo -e "${GREEN}✅ API key created successfully${NC}"
echo ""

# Step 3: Display the API key
echo -e "${YELLOW}[3/3] Your API Key:${NC}"
echo ""
echo -e "${GREEN}═══════════════════════════════════════════════════════════════${NC}"
echo -e "${BLUE}API Key ID:${NC}     $API_KEY_ID"
echo -e "${BLUE}API Key Secret:${NC} $API_KEY_SECRET"
echo ""
echo -e "${YELLOW}Full API Key (copy this):${NC}"
echo -e "${GREEN}${API_KEY_ID}:${API_KEY_SECRET}${NC}"
echo -e "${GREEN}═══════════════════════════════════════════════════════════════${NC}"
echo ""

# Save to environment variable file
echo "export SECURESTOR_API_KEY=\"${API_KEY_ID}:${API_KEY_SECRET}\"" > .api_key.env
echo -e "${BLUE}💾 API key saved to .api_key.env${NC}"
echo -e "${YELLOW}   Source it with: source .api_key.env${NC}"
echo ""

# Test the API key
echo -e "${YELLOW}Testing API key...${NC}"
TEST_RESPONSE=$(curl -s -H "Authorization: Bearer ${API_KEY_ID}:${API_KEY_SECRET}" \
  "${API_URL}/api/v1/health/live")

if echo "$TEST_RESPONSE" | jq -e '.alive == true' > /dev/null 2>&1; then
  echo -e "${GREEN}✅ API key is working correctly!${NC}"
else
  echo -e "${YELLOW}⚠️  API key created but test failed. You may need to wait a moment.${NC}"
fi

echo ""
echo -e "${BLUE}=== Usage Examples ===${NC}"
echo ""
echo -e "${YELLOW}Export as environment variable:${NC}"
echo "  export API_KEY=\"${API_KEY_ID}:${API_KEY_SECRET}\""
echo ""
echo -e "${YELLOW}Test with curl:${NC}"
echo "  curl -H \"Authorization: Bearer \$API_KEY\" ${API_URL}/api/v1/health"
echo ""
echo -e "${YELLOW}List artifacts:${NC}"
echo "  curl -H \"Authorization: Bearer \$API_KEY\" ${API_URL}/api/v1/artifacts"
echo ""
