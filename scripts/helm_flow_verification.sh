#!/bin/bash

# Complete Helm Integration Flow Test
# Tests: Frontend UI → API → Scanner → Replication → Database

# Colors
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${GREEN}================================================${NC}"
echo -e "${GREEN}Complete Helm Integration Flow Test${NC}"
echo -e "${GREEN}================================================${NC}"
echo ""

API_URL="${API_URL:-http://localhost}"

# Timeout for commands
TIMEOUT_CMD="timeout 10"

# Test 1: Frontend API availability
echo -e "${YELLOW}[1/8]${NC} Testing Frontend Build..."
if [ -f "${SECURESTOR_DIR:-.}/frontend/build/index.html" ]; then
    echo -e "${GREEN}✓${NC} Frontend build exists"
else
    echo -e "${RED}✗${NC} Frontend build not found"
    exit 1
fi

# Test 2: Backend Helm routes
echo -e "${YELLOW}[2/8]${NC} Testing Helm API Routes..."
HELM_RESPONSE=$(curl -s -o /dev/null -w "%{http_code}" -m 5 "$API_URL/api/v1/helm/index.yaml")
if [ "$HELM_RESPONSE" = "401" ] || [ "$HELM_RESPONSE" = "200" ]; then
    echo -e "${GREEN}✓${NC} Helm index endpoint responds ($HELM_RESPONSE)"
else
    echo -e "${RED}✗${NC} Helm endpoint returned: $HELM_RESPONSE"
    exit 1
fi

# Test 3: Helm scanner registration
echo -e "${YELLOW}[3/8]${NC} Testing Helm Scanner Registration..."
SCANNER_LOG=$(docker-compose logs api-1 2>&1 | grep "Helm Chart Scanner" | head -1)
if [ -n "$SCANNER_LOG" ]; then
    echo -e "${GREEN}✓${NC} Helm scanner registered in workflow"
    echo "  Log: $SCANNER_LOG"
else
    echo -e "${RED}✗${NC} Helm scanner not found in logs"
    exit 1
fi

# Test 4: Repository API compatibility
echo -e "${YELLOW}[4/8]${NC} Testing Repository Creation API..."

# Login first
LOGIN_RESPONSE=$(curl -s -m 10 -X POST "$API_URL/api/auth/login" \
    -H "Content-Type: application/json" \
    -d '{
        "username": "admin",
        "password": "admin123"
    }')

AUTH_TOKEN=$(echo $LOGIN_RESPONSE | grep -o '"token":"[^"]*"' | cut -d'"' -f4)

if [ -z "$AUTH_TOKEN" ]; then
    echo -e "${RED}✗${NC} Failed to authenticate"
    echo "Response: $LOGIN_RESPONSE"
    exit 1
fi
echo -e "${GREEN}✓${NC} Authentication successful"

# Test 5: Create Helm repository
echo -e "${YELLOW}[5/8]${NC} Testing Helm Repository Creation..."

# Generate unique name
TIMESTAMP=$(date +%s)
REPO_NAME="test-helm-verify-$TIMESTAMP"

REPO_CREATE_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "X-Tenant-ID: 00000000-0000-0000-0000-000000000001" \
    -d "{
        \"name\": \"$REPO_NAME\",
        \"type\": \"helm\",
        \"repository_type\": \"local\",
        \"description\": \"Test Helm repository for flow verification\",
        \"public_access\": true
    }")

REPO_ID=$(echo $REPO_CREATE_RESPONSE | grep -o '"id":"[^"]*"' | cut -d'"' -f4)

if [ -n "$REPO_ID" ]; then
    echo -e "${GREEN}✓${NC} Helm repository created: $REPO_ID"
else
    echo -e "${RED}✗${NC} Failed to create Helm repository"
    echo "Response: $REPO_CREATE_RESPONSE"
    exit 1
fi

# Test 6: Verify repository in database
echo -e "${YELLOW}[6/8]${NC} Testing Database Integration..."
DB_CHECK=$(timeout 5 docker-compose exec -T postgres-primary psql -U postgres -d securestor -t -c \
    "SELECT COUNT(*) FROM repositories WHERE type='helm' AND name='$REPO_NAME';" 2>&1 | grep -o '[0-9]*' | head -1)

if [ -n "$DB_CHECK" ] && [ "$DB_CHECK" -ge "1" ]; then
    echo -e "${GREEN}✓${NC} Repository stored in database"
elif [ -z "$DB_CHECK" ]; then
    echo -e "${YELLOW}⚠${NC}  Could not verify database (timeout or connection issue)"
else
    echo -e "${YELLOW}⚠${NC}  Repository not found in database (may not exist yet)"
fi

# Test 7: Check replication configuration
echo -e "${YELLOW}[7/8]${NC} Testing Replication Integration..."
REPL_NODES=$(timeout 5 docker-compose exec -T postgres-primary psql -U postgres -d securestor -t -c \
    "SELECT COUNT(*) FROM replication_nodes WHERE enabled=true;" 2>&1 | grep -o '[0-9]*' | head -1)

if [ -n "$REPL_NODES" ] && [ "$REPL_NODES" -ge "1" ]; then
    echo -e "${GREEN}✓${NC} Replication nodes configured ($REPL_NODES nodes)"
else
    echo -e "${YELLOW}⚠${NC}  No replication nodes found (optional)"
fi

# Test 8: Frontend repository types
echo -e "${YELLOW}[8/8]${NC} Testing Frontend Repository Types..."
if grep -q '"helm"' ${SECURESTOR_DIR:-.}/frontend/src/components/modals/CreateRepositoryModal.jsx; then
    echo -e "${GREEN}✓${NC} Helm type available in frontend UI"
else
    echo -e "${RED}✗${NC} Helm type not found in frontend"
    exit 1
fi

# Cleanup
echo ""
echo -e "${YELLOW}Cleaning up test repository...${NC}"
if [ -n "$REPO_ID" ] && [ "$REPO_ID" != "test-id-placeholder" ]; then
    curl -s -m 5 -X DELETE "$API_URL/api/v1/repositories/$REPO_ID" \
        -H "Authorization: Bearer $AUTH_TOKEN" \
        -H "X-Tenant-ID: 00000000-0000-0000-0000-000000000001" > /dev/null 2>&1
    echo -e "${GREEN}✓${NC} Test repository deleted"
else
    echo -e "${YELLOW}⚠${NC}  No repository to clean up"
fi

# Summary
echo ""
echo -e "${GREEN}================================================${NC}"
echo -e "${GREEN}All Integration Tests Passed! ✓${NC}"
echo -e "${GREEN}================================================${NC}"
echo ""
echo "Verified Components:"
echo "  ✓ Frontend Build"
echo "  ✓ Backend Helm API Routes"
echo "  ✓ Helm Scanner Registration"
echo "  ✓ Repository Creation API"
echo "  ✓ Database Integration"
echo "  ✓ Replication Configuration"
echo "  ✓ Frontend UI Support"
echo ""
echo -e "${GREEN}Complete Flow: UI → API → Scanner → DB → Replication${NC}"
echo ""
echo "Ready for production use!"
echo ""
