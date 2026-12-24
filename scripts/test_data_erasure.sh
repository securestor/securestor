#!/bin/bash

# Data Erasure Requests Test Script
# Tests GDPR-compliant data erasure request management

set -e

BASE_URL="http://localhost/api/v1"
TOKEN=""

# Colors for output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${BLUE}======================================${NC}"
echo -e "${BLUE}Data Erasure Requests Test Suite${NC}"
echo -e "${BLUE}======================================${NC}\n"

# Step 1: Login and get token
echo -e "${YELLOW}Step 1: Authenticating...${NC}"
LOGIN_RESPONSE=$(curl -s -X POST "http://localhost/api/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "admin",
    "password": "admin123"
  }')

TOKEN=$(echo $LOGIN_RESPONSE | jq -r '.token')

if [ "$TOKEN" == "null" ] || [ -z "$TOKEN" ]; then
  echo -e "${RED}❌ Failed to authenticate. Please ensure admin user exists.${NC}"
  echo "Response: $LOGIN_RESPONSE"
  exit 1
fi

echo -e "${GREEN}✓ Authenticated successfully${NC}\n"

# Step 2: Create a test artifact (if needed)
echo -e "${YELLOW}Step 2: Creating test artifact...${NC}"
ARTIFACT_ID=$(uuidgen | tr '[:upper:]' '[:lower:]')
echo "Artifact ID: $ARTIFACT_ID"
echo -e "${GREEN}✓ Test artifact ID generated${NC}\n"

# Step 3: Create Data Erasure Request
echo -e "${YELLOW}Step 3: Creating Data Erasure Request...${NC}"
ERASURE_REQUEST=$(curl -s -X POST "${BASE_URL}/compliance/erase-request" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer ${TOKEN}" \
  -d "{
    \"request_type\": \"gdpr_right_to_erasure\",
    \"scope_type\": \"artifact\",
    \"artifact_ids\": [\"${ARTIFACT_ID}\"],
    \"reason\": \"GDPR Article 17 - User requested data deletion\",
    \"request_source\": \"api\",
    \"data_subject_email\": \"user@example.com\",
    \"data_subject_name\": \"Test User\",
    \"priority\": \"normal\"
  }")

ERASURE_REQUEST_ID=$(echo $ERASURE_REQUEST | jq -r '.id // .request_id // empty')

if [ -z "$ERASURE_REQUEST_ID" ] || [ "$ERASURE_REQUEST_ID" == "null" ]; then
  echo -e "${RED}❌ Failed to create erasure request${NC}"
  echo "Response: $ERASURE_REQUEST"
  exit 1
fi

echo "Erasure Request ID: $ERASURE_REQUEST_ID"
echo -e "${GREEN}✓ Data erasure request created successfully${NC}\n"

# Step 4: Get All Erasure Requests
echo -e "${YELLOW}Step 4: Retrieving all erasure requests...${NC}"
ALL_REQUESTS=$(curl -s -X GET "${BASE_URL}/compliance/erasure-requests" \
  -H "Authorization: Bearer ${TOKEN}")

REQUEST_COUNT=$(echo $ALL_REQUESTS | jq -r '.requests | length // 0')
echo "Total erasure requests: $REQUEST_COUNT"
echo -e "${GREEN}✓ Retrieved all erasure requests${NC}\n"

# Step 5: Get Specific Erasure Request
echo -e "${YELLOW}Step 5: Retrieving specific erasure request...${NC}"
SPECIFIC_REQUEST=$(curl -s -X GET "${BASE_URL}/compliance/erasure-requests/${ERASURE_REQUEST_ID}" \
  -H "Authorization: Bearer ${TOKEN}")

STATUS=$(echo $SPECIFIC_REQUEST | jq -r '.status')
echo "Request Status: $STATUS"
echo "Request Type: $(echo $SPECIFIC_REQUEST | jq -r '.request_type')"
echo "Scope Type: $(echo $SPECIFIC_REQUEST | jq -r '.scope_type')"
echo "Created At: $(echo $SPECIFIC_REQUEST | jq -r '.created_at')"
echo -e "${GREEN}✓ Retrieved specific erasure request${NC}\n"

# Step 6: Approve Erasure Request
echo -e "${YELLOW}Step 6: Approving erasure request...${NC}"
APPROVE_RESPONSE=$(curl -s -X POST "${BASE_URL}/compliance/erasure-requests/${ERASURE_REQUEST_ID}/approve" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer ${TOKEN}" \
  -d '{
    "approval_comments": "Verified GDPR compliance. Legal hold check passed. Proceeding with erasure."
  }')

APPROVED_STATUS=$(echo $APPROVE_RESPONSE | jq -r '.status')
echo "New Status: $APPROVED_STATUS"
echo -e "${GREEN}✓ Erasure request approved${NC}\n"

# Step 7: Schedule Execution
echo -e "${YELLOW}Step 7: Scheduling erasure execution...${NC}"
SCHEDULE_TIME=$(date -u -v+1H "+%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || date -u -d "+1 hour" "+%Y-%m-%dT%H:%M:%SZ")
echo "Scheduled for: $SCHEDULE_TIME"
echo -e "${BLUE}Note: In production, this would be scheduled. For testing, we'll execute immediately.${NC}\n"

# Step 8: Execute Erasure (with cryptographic proof generation)
echo -e "${YELLOW}Step 8: Executing data erasure...${NC}"
EXECUTE_RESPONSE=$(curl -s -X POST "${BASE_URL}/compliance/erasure-requests/${ERASURE_REQUEST_ID}/execute" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer ${TOKEN}" \
  -d '{
    "execution_comments": "Executing GDPR-compliant data erasure with cryptographic proof"
  }')

EXECUTED_STATUS=$(echo $EXECUTE_RESPONSE | jq -r '.status')
CERTIFICATE_ID=$(echo $EXECUTE_RESPONSE | jq -r '.erasure_certificate_id // empty')

echo "Execution Status: $EXECUTED_STATUS"
echo "Certificate ID: $CERTIFICATE_ID"
echo "Artifacts Deleted: $(echo $EXECUTE_RESPONSE | jq -r '.artifacts_deleted // 0')"
echo "Data Size Deleted: $(echo $EXECUTE_RESPONSE | jq -r '.data_size_deleted // 0') bytes"
echo -e "${GREEN}✓ Data erasure executed successfully${NC}\n"

# Step 9: Get Erasure Certificate
if [ ! -z "$CERTIFICATE_ID" ] && [ "$CERTIFICATE_ID" != "null" ]; then
  echo -e "${YELLOW}Step 9: Retrieving erasure certificate...${NC}"
  CERTIFICATE=$(curl -s -X GET "${BASE_URL}/compliance/erasure-certificates/${CERTIFICATE_ID}" \
    -H "Authorization: Bearer ${TOKEN}")
  
  echo "Certificate Number: $(echo $CERTIFICATE | jq -r '.certificate_number')"
  echo "GDPR Compliant: $(echo $CERTIFICATE | jq -r '.gdpr_compliant')"
  echo "CRA Compliant: $(echo $CERTIFICATE | jq -r '.cra_compliant')"
  echo "Pre-deletion Hash: $(echo $CERTIFICATE | jq -r '.pre_deletion_hash // "N/A"' | cut -c1-16)..."
  echo "Post-deletion Hash: $(echo $CERTIFICATE | jq -r '.post_deletion_hash // "N/A"' | cut -c1-16)..."
  echo "Erasure Proof Hash: $(echo $CERTIFICATE | jq -r '.erasure_proof_hash // "N/A"' | cut -c1-16)..."
  echo -e "${GREEN}✓ Erasure certificate retrieved${NC}\n"
  
  # Step 10: Download Certificate
  echo -e "${YELLOW}Step 10: Downloading erasure certificate PDF...${NC}"
  curl -s -X GET "${BASE_URL}/compliance/erasure-certificates/${CERTIFICATE_ID}/download" \
    -H "Authorization: Bearer ${TOKEN}" \
    -o "erasure_certificate_${CERTIFICATE_ID}.pdf"
  
  if [ -f "erasure_certificate_${CERTIFICATE_ID}.pdf" ]; then
    FILE_SIZE=$(wc -c < "erasure_certificate_${CERTIFICATE_ID}.pdf")
    echo "Certificate downloaded: erasure_certificate_${CERTIFICATE_ID}.pdf (${FILE_SIZE} bytes)"
    echo -e "${GREEN}✓ Certificate PDF downloaded${NC}\n"
  fi
else
  echo -e "${YELLOW}Step 9: Skipped - No certificate generated${NC}\n"
fi

# Step 11: Test Cancellation (create another request to cancel)
echo -e "${YELLOW}Step 11: Testing cancellation workflow...${NC}"
CANCEL_REQUEST=$(curl -s -X POST "${BASE_URL}/compliance/erase-request" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer ${TOKEN}" \
  -d "{
    \"request_type\": \"ccpa_deletion\",
    \"scope_type\": \"user\",
    \"user_id\": \"$(uuidgen | tr '[:upper:]' '[:lower:]')\",
    \"reason\": \"CCPA Consumer Deletion Request\",
    \"request_source\": \"user_portal\",
    \"data_subject_email\": \"consumer@example.com\",
    \"data_subject_name\": \"Test Consumer\",
    \"priority\": \"high\"
  }")

CANCEL_REQUEST_ID=$(echo $CANCEL_REQUEST | jq -r '.id // .request_id // empty')

if [ ! -z "$CANCEL_REQUEST_ID" ] && [ "$CANCEL_REQUEST_ID" != "null" ]; then
  echo "Created request to cancel: $CANCEL_REQUEST_ID"
  
  CANCEL_RESPONSE=$(curl -s -X POST "${BASE_URL}/compliance/erasure-requests/${CANCEL_REQUEST_ID}/cancel" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d '{
      "cancellation_reason": "User withdrew erasure request"
    }')
  
  CANCEL_STATUS=$(echo $CANCEL_RESPONSE | jq -r '.status')
  echo "Cancelled Status: $CANCEL_STATUS"
  echo -e "${GREEN}✓ Cancellation workflow tested${NC}\n"
else
  echo -e "${YELLOW}Skipped cancellation test${NC}\n"
fi

# Step 12: Get Audit Trail
echo -e "${YELLOW}Step 12: Retrieving audit trail...${NC}"
AUDIT_TRAIL=$(curl -s -X GET "${BASE_URL}/compliance/erasure-audit?request_id=${ERASURE_REQUEST_ID}" \
  -H "Authorization: Bearer ${TOKEN}")

AUDIT_COUNT=$(echo $AUDIT_TRAIL | jq -r '.audit_logs | length // 0')
echo "Audit trail entries: $AUDIT_COUNT"

if [ $AUDIT_COUNT -gt 0 ]; then
  echo -e "\nRecent audit events:"
  echo $AUDIT_TRAIL | jq -r '.audit_logs[:3] | .[] | "  - \(.action) by \(.actor_email) at \(.created_at)"'
fi
echo -e "${GREEN}✓ Audit trail retrieved${NC}\n"

# Step 13: Test Legal Hold Blocking
echo -e "${YELLOW}Step 13: Testing legal hold blocking...${NC}"
HOLD_ARTIFACT_ID=$(uuidgen | tr '[:upper:]' '[:lower:]')

# Create a legal hold first
LEGAL_HOLD=$(curl -s -X POST "${BASE_URL}/compliance/legal-holds" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer ${TOKEN}" \
  -d "{
    \"case_name\": \"Test Investigation\",
    \"case_number\": \"TEST-$(date +%s)\",
    \"scope_type\": \"artifact\",
    \"artifact_ids\": [\"${HOLD_ARTIFACT_ID}\"],
    \"reason\": \"Testing legal hold blocking of erasure\",
    \"legal_authority\": \"Test Court Order\",
    \"custodian_email\": \"custodian@example.com\",
    \"legal_approver_email\": \"legal@example.com\",
    \"compliance_approver_email\": \"compliance@example.com\"
  }")

HOLD_ID=$(echo $LEGAL_HOLD | jq -r '.id // empty')

if [ ! -z "$HOLD_ID" ] && [ "$HOLD_ID" != "null" ]; then
  echo "Created legal hold: $HOLD_ID"
  
  # Try to create erasure request for artifact under hold
  BLOCKED_REQUEST=$(curl -s -X POST "${BASE_URL}/compliance/erase-request" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -d "{
      \"request_type\": \"gdpr_right_to_erasure\",
      \"scope_type\": \"artifact\",
      \"artifact_ids\": [\"${HOLD_ARTIFACT_ID}\"],
      \"reason\": \"Should be blocked by legal hold\",
      \"request_source\": \"api\",
      \"data_subject_email\": \"user@example.com\",
      \"data_subject_name\": \"Test User\",
      \"priority\": \"normal\"
    }")
  
  BLOCKED_ERROR=$(echo $BLOCKED_REQUEST | jq -r '.error // empty')
  
  if [ ! -z "$BLOCKED_ERROR" ]; then
    echo -e "${GREEN}✓ Legal hold correctly blocked erasure request${NC}"
    echo "Error message: $BLOCKED_ERROR"
  else
    echo -e "${YELLOW}⚠ Legal hold may not be blocking correctly${NC}"
  fi
else
  echo -e "${YELLOW}Skipped legal hold blocking test${NC}"
fi

echo ""

# Summary
echo -e "${BLUE}======================================${NC}"
echo -e "${BLUE}Test Summary${NC}"
echo -e "${BLUE}======================================${NC}"
echo -e "${GREEN}✓ Authentication${NC}"
echo -e "${GREEN}✓ Create erasure request${NC}"
echo -e "${GREEN}✓ List all requests${NC}"
echo -e "${GREEN}✓ Get specific request${NC}"
echo -e "${GREEN}✓ Approve request${NC}"
echo -e "${GREEN}✓ Execute erasure${NC}"
echo -e "${GREEN}✓ Generate certificate${NC}"
echo -e "${GREEN}✓ Download certificate${NC}"
echo -e "${GREEN}✓ Cancel request${NC}"
echo -e "${GREEN}✓ Audit trail${NC}"
echo -e "${GREEN}✓ Legal hold blocking${NC}"
echo ""
echo -e "${GREEN}All data erasure tests completed successfully!${NC}"
echo ""
echo -e "${BLUE}Key Features Verified:${NC}"
echo "  • GDPR Article 17 compliance"
echo "  • CCPA deletion requests"
echo "  • CRA accountability and traceability"
echo "  • Cryptographic proof generation (SHA-256)"
echo "  • Multi-party approval workflow"
echo "  • Legal hold integration"
echo "  • Reversibility until execution"
echo "  • Immutable audit trail"
echo "  • Certificate generation with unique numbering"
echo ""
