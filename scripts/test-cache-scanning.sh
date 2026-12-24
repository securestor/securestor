#!/bin/bash

# Enterprise Cache Scanning Test Script
# Tests the integrated scanning functionality

set -e

echo "🔍 Enterprise Cache Scanning Test"
echo "=================================="
echo ""

# Configuration
API_URL="${API_URL:-http://localhost:8080}"
USERNAME="${USERNAME:-admin}"
PASSWORD="${PASSWORD:-admin123}"

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

# Step 1: Login and get JWT token
echo "📝 Step 1: Authenticating..."
LOGIN_RESPONSE=$(curl -s -X POST "$API_URL/api/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}")

TOKEN=$(echo "$LOGIN_RESPONSE" | jq -r '.token // empty')

if [ -z "$TOKEN" ] || [ "$TOKEN" == "null" ]; then
  echo -e "${RED}❌ Authentication failed${NC}"
  echo "Response: $LOGIN_RESPONSE"
  exit 1
fi

echo -e "${GREEN}✅ Authenticated successfully${NC}"
echo ""

# Step 2: Get cached items
echo "📦 Step 2: Fetching cached items..."
CACHE_ITEMS=$(curl -s "$API_URL/api/cache/items" \
  -H "Authorization: Bearer $TOKEN")

ITEM_COUNT=$(echo "$CACHE_ITEMS" | jq '.items | length')
echo -e "${GREEN}✅ Found $ITEM_COUNT cached items${NC}"

if [ "$ITEM_COUNT" -eq 0 ]; then
  echo -e "${YELLOW}⚠️  No cached items found. Please proxy some packages first:${NC}"
  echo ""
  echo "  # NPM example:"
  echo "  npm config set registry $API_URL/npm/npm-remote"
  echo "  npm install express"
  echo ""
  echo "  # Maven example:"
  echo "  curl $API_URL/maven/maven-remote/org/springframework/spring-core/5.3.0/spring-core-5.3.0.jar"
  echo ""
  exit 1
fi

echo ""
echo "Cached Items:"
echo "$CACHE_ITEMS" | jq -r '.items[] | "  - \(.artifact_path) (\(.artifact_type)) - Scan Status: \(.scan_status)"'
echo ""

# Step 3: Select first item for scanning
FIRST_ITEM_ID=$(echo "$CACHE_ITEMS" | jq -r '.items[0].id')
FIRST_ITEM_PATH=$(echo "$CACHE_ITEMS" | jq -r '.items[0].artifact_path')
FIRST_ITEM_TYPE=$(echo "$CACHE_ITEMS" | jq -r '.items[0].artifact_type')
FIRST_ITEM_SCAN_STATUS=$(echo "$CACHE_ITEMS" | jq -r '.items[0].scan_status')

echo "🎯 Step 3: Selecting item for scan..."
echo "  ID: $FIRST_ITEM_ID"
echo "  Path: $FIRST_ITEM_PATH"
echo "  Type: $FIRST_ITEM_TYPE"
echo "  Current Scan Status: $FIRST_ITEM_SCAN_STATUS"
echo ""

# Step 4: Trigger scan
echo "🚀 Step 4: Triggering security scan..."
SCAN_RESPONSE=$(curl -s -w "\nHTTP_CODE:%{http_code}" \
  -X POST "$API_URL/api/cache/items/$FIRST_ITEM_ID/scan" \
  -H "Authorization: Bearer $TOKEN")

HTTP_CODE=$(echo "$SCAN_RESPONSE" | grep "HTTP_CODE:" | cut -d: -f2)
SCAN_BODY=$(echo "$SCAN_RESPONSE" | sed '/HTTP_CODE:/d')

echo "HTTP Status: $HTTP_CODE"

if [ "$HTTP_CODE" == "202" ]; then
  echo -e "${GREEN}✅ Scan triggered successfully${NC}"
  SCAN_ID=$(echo "$SCAN_BODY" | jq -r '.scan_id')
  echo "Scan ID: $SCAN_ID"
  echo ""
  
  # Step 5: Wait for scan to complete
  echo "⏳ Step 5: Waiting for scan to complete..."
  echo "This may take 30-60 seconds depending on artifact size and scanners..."
  echo ""
  
  for i in {1..12}; do
    sleep 5
    echo -n "."
    
    # Check scan status
    UPDATED_ITEM=$(curl -s "$API_URL/api/cache/items" \
      -H "Authorization: Bearer $TOKEN" | \
      jq ".items[] | select(.id == \"$FIRST_ITEM_ID\")")
    
    CURRENT_STATUS=$(echo "$UPDATED_ITEM" | jq -r '.scan_status')
    
    if [ "$CURRENT_STATUS" == "completed" ]; then
      echo ""
      echo -e "${GREEN}✅ Scan completed!${NC}"
      break
    elif [ "$CURRENT_STATUS" == "failed" ]; then
      echo ""
      echo -e "${RED}❌ Scan failed${NC}"
      break
    fi
  done
  echo ""
  
  # Step 6: Display scan results
  echo "📊 Step 6: Fetching scan results..."
  FINAL_ITEM=$(curl -s "$API_URL/api/cache/items" \
    -H "Authorization: Bearer $TOKEN" | \
    jq ".items[] | select(.id == \"$FIRST_ITEM_ID\")")
  
  FINAL_STATUS=$(echo "$FINAL_ITEM" | jq -r '.scan_status')
  echo "Final Scan Status: $FINAL_STATUS"
  echo ""
  
  # Check if scan_summary exists in metadata
  SCAN_SUMMARY=$(echo "$FINAL_ITEM" | jq -r '.metadata.scan_summary // empty')
  
  if [ -n "$SCAN_SUMMARY" ] && [ "$SCAN_SUMMARY" != "null" ]; then
    echo "Vulnerability Summary:"
    echo "---------------------"
    
    TOTAL=$(echo "$SCAN_SUMMARY" | jq -r '.total_vulnerabilities // 0')
    CRITICAL=$(echo "$SCAN_SUMMARY" | jq -r '.critical // 0')
    HIGH=$(echo "$SCAN_SUMMARY" | jq -r '.high // 0')
    MEDIUM=$(echo "$SCAN_SUMMARY" | jq -r '.medium // 0')
    LOW=$(echo "$SCAN_SUMMARY" | jq -r '.low // 0')
    QUARANTINED=$(echo "$SCAN_SUMMARY" | jq -r '.quarantined // false')
    
    echo "  Total Vulnerabilities: $TOTAL"
    echo "  Critical: $CRITICAL"
    echo "  High: $HIGH"
    echo "  Medium: $MEDIUM"
    echo "  Low: $LOW"
    echo ""
    
    if [ "$QUARANTINED" == "true" ]; then
      echo -e "${RED}⚠️  QUARANTINED: Critical vulnerabilities detected!${NC}"
      QUARANTINE_NOTE=$(echo "$SCAN_SUMMARY" | jq -r '.quarantine_note // "No note"')
      echo "  Note: $QUARANTINE_NOTE"
    else
      echo -e "${GREEN}✅ No critical vulnerabilities - artifact is safe${NC}"
    fi
    echo ""
    
    LAST_SCAN=$(echo "$SCAN_SUMMARY" | jq -r '.last_scan_at // "N/A"')
    NEXT_SCAN=$(echo "$SCAN_SUMMARY" | jq -r '.next_scan_at // "N/A"')
    echo "  Last Scan: $LAST_SCAN"
    echo "  Next Scan: $NEXT_SCAN"
  else
    echo -e "${YELLOW}⚠️  No scan summary available yet${NC}"
  fi
  
elif [ "$HTTP_CODE" == "409" ]; then
  echo -e "${YELLOW}⚠️  Scan already in progress${NC}"
  echo "$SCAN_BODY" | jq
elif [ "$HTTP_CODE" == "404" ]; then
  echo -e "${RED}❌ Cache item not found${NC}"
  echo "$SCAN_BODY" | jq
else
  echo -e "${RED}❌ Unexpected response${NC}"
  echo "$SCAN_BODY" | jq
fi

echo ""

# Step 7: Query database for detailed results
echo "🔍 Step 7: Checking database for scan details..."
echo ""

# Check if docker is available
if command -v docker &> /dev/null; then
  echo "Scan Queue Entries:"
  docker exec securestor-db psql -U securestor -t -c \
    "SELECT 
       id, 
       artifact_type, 
       status, 
       priority,
       created_at,
       started_at,
       completed_at
     FROM scan_queue 
     WHERE cached_artifact_id = '$FIRST_ITEM_ID' 
     ORDER BY created_at DESC 
     LIMIT 1;" 2>/dev/null || echo "  (Database query failed - container may not be running)"
  
  echo ""
  echo "Scan Results:"
  docker exec securestor-db psql -U securestor -t -c \
    "SELECT 
       scanner_name,
       total_vulnerabilities,
       critical_count,
       high_count,
       medium_count,
       low_count,
       scan_duration
     FROM scan_results sr
     JOIN cached_artifacts ca ON ca.scan_results_id = sr.id
     WHERE ca.id = '$FIRST_ITEM_ID';" 2>/dev/null || echo "  (Database query failed - no results yet)"
else
  echo "  (Docker not available - skipping database queries)"
fi

echo ""
echo "=================================="
echo -e "${GREEN}✅ Scanning test completed!${NC}"
echo ""
echo "Summary:"
echo "  - Cached items: $ITEM_COUNT"
echo "  - Scanned item: $FIRST_ITEM_PATH"
echo "  - Scan status: $FINAL_STATUS"
echo ""
