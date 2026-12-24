#!/bin/bash

# SecureStor - TMK Rotation Script
# Rotates the Tenant Master Key and re-wraps all DEKs

set -e

BLUE='\033[0;34m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${BLUE}╔════════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  SecureStor - Tenant Master Key (TMK) Rotation                ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════════╝${NC}"
echo ""

# Configuration
API_URL="${API_URL:-http://localhost}"
TENANT="${TENANT:-admin}"
USERNAME="${USERNAME:-admin}"
PASSWORD="${PASSWORD:-admin123}"

# Get tenant ID
echo -e "${YELLOW}📋 Fetching tenant information...${NC}"
TENANT_ID=$(docker exec securestor-postgres-primary-1 bash -c \
  "PGPASSWORD=securestor123 psql -U securestor -d securestor -t -c \"SELECT tenant_id FROM tenants WHERE slug = '$TENANT';\"" \
  | tr -d ' ' | tr -d '\n')

if [ -z "$TENANT_ID" ]; then
  echo -e "${RED}✗ Tenant '$TENANT' not found${NC}"
  exit 1
fi

echo -e "${GREEN}✓ Tenant ID: $TENANT_ID${NC}"
echo ""

# Login and get token
echo -e "${YELLOW}🔐 Authenticating...${NC}"
LOGIN_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"tenant\":\"$TENANT\",\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}")

TOKEN=$(echo "$LOGIN_RESPONSE" | grep -o '"token":"[^"]*' | cut -d'"' -f4)

if [ -z "$TOKEN" ]; then
  echo -e "${RED}✗ Authentication failed${NC}"
  echo "$LOGIN_RESPONSE"
  exit 1
fi

echo -e "${GREEN}✓ Authentication successful${NC}"
echo ""

# Get current TMK status
echo -e "${YELLOW}📊 Current TMK Status:${NC}"
TMK_STATUS=$(curl -s -X GET "$API_URL/api/v1/encryption/tmk/status?tenant_id=$TENANT_ID" \
  -H "Authorization: Bearer $TOKEN")

echo "$TMK_STATUS" | python3 -m json.tool 2>/dev/null || echo "$TMK_STATUS"
echo ""

# Confirm rotation
read -p "$(echo -e ${YELLOW}⚠️  Rotate TMK? This will re-wrap all DEKs. Continue? \(yes/no\): ${NC})" CONFIRM

if [ "$CONFIRM" != "yes" ]; then
  echo -e "${YELLOW}⏸  TMK rotation cancelled${NC}"
  exit 0
fi

echo ""
echo -e "${YELLOW}🔄 Rotating Tenant Master Key...${NC}"

# Rotate TMK
ROTATION_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/encryption/tmk/rotate" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"tenant_id\":\"$TENANT_ID\",\"reason\":\"Manual rotation via script\"}")

# Check if rotation was successful
if echo "$ROTATION_RESPONSE" | grep -q '"success":true'; then
  echo -e "${GREEN}✅ TMK Rotation Successful!${NC}"
  echo ""
  echo -e "${BLUE}Rotation Details:${NC}"
  echo "$ROTATION_RESPONSE" | python3 -m json.tool 2>/dev/null || echo "$ROTATION_RESPONSE"
  echo ""
  
  # Get updated status
  echo -e "${YELLOW}📊 Updated TMK Status:${NC}"
  TMK_STATUS_NEW=$(curl -s -X GET "$API_URL/api/v1/encryption/tmk/status?tenant_id=$TENANT_ID" \
    -H "Authorization: Bearer $TOKEN")
  echo "$TMK_STATUS_NEW" | python3 -m json.tool 2>/dev/null || echo "$TMK_STATUS_NEW"
  echo ""
  
  echo -e "${GREEN}╔════════════════════════════════════════════════════════════════╗${NC}"
  echo -e "${GREEN}║  ✅ TMK Rotation Complete                                      ║${NC}"
  echo -e "${GREEN}╚════════════════════════════════════════════════════════════════╝${NC}"
  echo ""
  echo -e "${BLUE}Next Steps:${NC}"
  echo "  • All Data Encryption Keys (DEKs) have been re-wrapped with the new TMK"
  echo "  • Previous TMK version is retained for backward compatibility"
  echo "  • Update your disaster recovery documentation with new key version"
  echo "  • Consider exporting the TMK for backup: POST /api/v1/encryption/tmk/export"
  echo ""
else
  echo -e "${RED}✗ TMK Rotation Failed${NC}"
  echo ""
  echo -e "${RED}Error Response:${NC}"
  echo "$ROTATION_RESPONSE"
  exit 1
fi
