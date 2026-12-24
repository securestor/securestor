#!/bin/bash

# Interactive script to help extract JWT token from browser
# Usage: ./scripts/get_token_from_browser.sh

GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${BLUE}=== Get JWT Token from Browser ===${NC}"
echo ""
echo -e "${YELLOW}Follow these steps:${NC}"
echo ""
echo "1. Open your browser and go to: ${GREEN}http://localhost:3000${NC}"
echo ""
echo "2. ${YELLOW}Login${NC} with your credentials"
echo ""
echo "3. Open ${YELLOW}Browser DevTools${NC}:"
echo "   - Chrome/Edge: Press F12 or Cmd+Option+I (Mac)"
echo "   - Firefox: Press F12 or Cmd+Option+I (Mac)"
echo ""
echo "4. Click the ${YELLOW}'Network'${NC} tab in DevTools"
echo ""
echo "5. ${YELLOW}Click around${NC} in the SecureStor UI (go to Artifacts, etc.)"
echo ""
echo "6. In the Network tab, click on any API request (look for '/api/v1/')"
echo ""
echo "7. Look for the ${YELLOW}'Request Headers'${NC} section"
echo ""
echo "8. Find the ${GREEN}'Authorization'${NC} header"
echo ""
echo "9. Copy the token value (after 'Bearer ')"
echo ""
echo -e "${BLUE}─────────────────────────────────────────────${NC}"
echo ""
echo -e "${YELLOW}Once you have the token, paste it here and press Enter:${NC}"
read -r JWT_TOKEN

if [ -z "$JWT_TOKEN" ]; then
    echo -e "${YELLOW}No token provided. Exiting.${NC}"
    exit 0
fi

# Clean up token (remove 'Bearer ' if present)
JWT_TOKEN=$(echo "$JWT_TOKEN" | sed 's/Bearer //g' | tr -d ' \n\r')

echo ""
echo -e "${GREEN}✅ Token received!${NC}"
echo ""

# Save token
echo "$JWT_TOKEN" > .jwt_token
cat > .jwt_token.env << EOF
export JWT_TOKEN="$JWT_TOKEN"
export API_KEY="$JWT_TOKEN"
EOF

echo -e "${BLUE}💾 Token saved to:${NC}"
echo "   - .jwt_token"
echo "   - .jwt_token.env"
echo ""

# Test the token
echo -e "${YELLOW}Testing token...${NC}"
TEST_RESPONSE=$(curl -s -H "Authorization: Bearer $JWT_TOKEN" \
  "http://localhost/api/v1/health/live" 2>/dev/null)

if echo "$TEST_RESPONSE" | jq -e '.alive == true' > /dev/null 2>&1; then
    echo -e "${GREEN}✅ Token is valid and working!${NC}"
else
    echo -e "${YELLOW}⚠️  Token test failed - it might be expired or invalid${NC}"
    echo "Response: $TEST_RESPONSE"
fi

echo ""
echo -e "${BLUE}=== Usage ===${NC}"
echo ""
echo -e "${YELLOW}1. Source the environment file:${NC}"
echo "   ${GREEN}source .jwt_token.env${NC}"
echo ""
echo -e "${YELLOW}2. Run the vulnerability test:${NC}"
echo "   ${GREEN}API_BASE=\"http://localhost/api/v1\" API_KEY=\"\$JWT_TOKEN\" ./scripts/test_ui_vulnerabilities.sh${NC}"
echo ""
echo -e "${YELLOW}3. Or use directly:${NC}"
echo "   ${GREEN}API_BASE=\"http://localhost/api/v1\" API_KEY=\"$JWT_TOKEN\" ./scripts/test_ui_vulnerabilities.sh${NC}"
echo ""
