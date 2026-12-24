#!/bin/bash

# Script to obtain JWT token from Keycloak for SecureStor API testing
# Usage: ./scripts/get_jwt_token.sh [username] [password]

set -e

# Configuration
KEYCLOAK_URL="${KEYCLOAK_URL:-http://localhost:8090}"
REALM="${REALM:-securestor}"
CLIENT_ID="${CLIENT_ID:-securestor-api}"
CLIENT_SECRET="${CLIENT_SECRET:-}"
USERNAME="${1:-admin}"
PASSWORD="${2:-admin}"

# Colors
GREEN='\033[0;32m'
BLUE='\033[0;34m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${BLUE}=== SecureStor JWT Token Generator ===${NC}"
echo ""
echo "Keycloak URL: $KEYCLOAK_URL"
echo "Realm: $REALM"
echo "Client ID: $CLIENT_ID"
echo "Username: $USERNAME"
echo ""

# Step 1: Get token from Keycloak
echo -e "${YELLOW}[1/2] Authenticating with Keycloak...${NC}"

# Try with SSL verification disabled for development
TOKEN_RESPONSE=$(curl -k -s -X POST \
  "${KEYCLOAK_URL}/realms/${REALM}/protocol/openid-connect/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=${CLIENT_ID}" \
  -d "username=${USERNAME}" \
  -d "password=${PASSWORD}" \
  -d "grant_type=password" \
  -d "scope=openid profile email" 2>&1)

# Check if we got a token
ACCESS_TOKEN=$(echo "$TOKEN_RESPONSE" | jq -r '.access_token // empty' 2>/dev/null)

if [ -z "$ACCESS_TOKEN" ] || [ "$ACCESS_TOKEN" = "null" ]; then
    echo -e "${RED}❌ Failed to obtain token${NC}"
    echo "Response: $TOKEN_RESPONSE"
    echo ""
    echo -e "${YELLOW}Possible issues:${NC}"
    echo "  1. Keycloak is not running (check: docker ps | grep keycloak)"
    echo "  2. Invalid credentials (default: admin/admin)"
    echo "  3. Realm or client not configured"
    echo "  4. Client requires client_secret"
    echo ""
    echo -e "${BLUE}Alternative: Get token from browser${NC}"
    echo "  1. Open: http://localhost:3000"
    echo "  2. Login and open DevTools → Network tab"
    echo "  3. Find any API request and copy the JWT from Authorization header"
    exit 1
fi

echo -e "${GREEN}✅ Token obtained successfully${NC}"
echo ""

# Step 2: Display token information
echo -e "${YELLOW}[2/2] Token Information${NC}"
echo ""

# Decode JWT payload (middle part)
PAYLOAD=$(echo "$ACCESS_TOKEN" | cut -d. -f2)
# Add padding if needed
PADDING_LENGTH=$((4 - ${#PAYLOAD} % 4))
if [ $PADDING_LENGTH -ne 4 ]; then
    PAYLOAD="${PAYLOAD}$(printf '=%.0s' $(seq 1 $PADDING_LENGTH))"
fi
DECODED=$(echo "$PAYLOAD" | base64 -d 2>/dev/null | jq . 2>/dev/null || echo "{}")

echo -e "${BLUE}Token Details:${NC}"
echo "$DECODED" | jq -r '
  "  Subject: " + (.sub // "N/A") + "\n" +
  "  Username: " + (.preferred_username // "N/A") + "\n" +
  "  Email: " + (.email // "N/A") + "\n" +
  "  Expires: " + (if .exp then (.exp | todate) else "N/A" end)
' 2>/dev/null || echo "  (Unable to decode token details)"

echo ""
echo -e "${GREEN}═══════════════════════════════════════════════════════════════${NC}"
echo -e "${YELLOW}Your JWT Token:${NC}"
echo ""
echo "$ACCESS_TOKEN"
echo ""
echo -e "${GREEN}═══════════════════════════════════════════════════════════════${NC}"
echo ""

# Save to file
echo "$ACCESS_TOKEN" > .jwt_token
echo -e "${BLUE}💾 Token saved to .jwt_token${NC}"
echo ""

# Save to environment variable file
cat > .jwt_token.env << EOF
export JWT_TOKEN="$ACCESS_TOKEN"
export API_KEY="$ACCESS_TOKEN"
EOF

echo -e "${BLUE}💾 Environment file created: .jwt_token.env${NC}"
echo -e "${YELLOW}   Source it with: ${GREEN}source .jwt_token.env${NC}"
echo ""

# Test the token
echo -e "${YELLOW}Testing token...${NC}"
TEST_RESPONSE=$(curl -s -H "Authorization: Bearer $ACCESS_TOKEN" \
  "http://localhost/api/v1/health/live" 2>/dev/null)

if echo "$TEST_RESPONSE" | jq -e '.alive == true' > /dev/null 2>&1; then
    echo -e "${GREEN}✅ Token is valid and working!${NC}"
else
    echo -e "${YELLOW}⚠️  Token obtained but test endpoint failed${NC}"
fi

echo ""
echo -e "${BLUE}=== Usage Examples ===${NC}"
echo ""
echo -e "${YELLOW}1. Export as environment variable:${NC}"
echo "   source .jwt_token.env"
echo ""
echo -e "${YELLOW}2. Use with test script:${NC}"
echo "   API_KEY=\"$ACCESS_TOKEN\" ./scripts/test_ui_vulnerabilities.sh"
echo ""
echo -e "${YELLOW}3. Use with curl:${NC}"
echo "   curl -H \"Authorization: Bearer $ACCESS_TOKEN\" http://localhost/api/v1/artifacts"
echo ""
