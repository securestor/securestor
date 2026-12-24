#!/bin/bash

# Storage Node Replication Test Script
# This script validates and tests storage replication across multiple nodes

set -e

# Colors
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${BLUE}======================================${NC}"
echo -e "${BLUE}Storage Node Replication Validation${NC}"
echo -e "${BLUE}======================================${NC}\n"

# Step 1: Check existing nodes
echo -e "${YELLOW}Step 1: Checking existing storage nodes...${NC}"
for node in node1 node2 node3 node4; do
    if [ -d "${SECURESTOR_DIR:-.}/data/$node" ]; then
        SIZE=$(du -sh "${SECURESTOR_DIR:-.}/data/$node" | cut -f1)
        FILES=$(find "${SECURESTOR_DIR:-.}/data/$node" -type f | wc -l)
        echo -e "${GREEN}✓${NC} $node exists - Size: $SIZE, Files: $FILES"
    else
        echo -e "${RED}✗${NC} $node not found"
    fi
done
echo ""

# Step 2: Create node4 if it doesn't exist
echo -e "${YELLOW}Step 2: Setting up node4...${NC}"
if [ ! -d "${SECURESTOR_DIR:-.}/data/node4" ]; then
    echo "Creating node4 directory..."
    mkdir -p ${SECURESTOR_DIR:-.}/data/node4
    chmod 755 ${SECURESTOR_DIR:-.}/data/node4
    echo -e "${GREEN}✓${NC} node4 directory created"
else
    echo -e "${GREEN}✓${NC} node4 already exists"
fi
echo ""

# Step 3: Login and get token
echo -e "${YELLOW}Step 3: Authenticating to API...${NC}"
TOKEN=$(curl -s -X POST http://localhost/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123"}' | jq -r '.token')

if [ -z "$TOKEN" ] || [ "$TOKEN" == "null" ]; then
    echo -e "${RED}✗${NC} Authentication failed"
    exit 1
fi
echo -e "${GREEN}✓${NC} Authenticated successfully"
echo ""

# Step 4: Upload test artifact
echo -e "${YELLOW}Step 4: Uploading test artifact for replication...${NC}"
TEST_FILE="/tmp/replication_test_$(date +%s).txt"
echo "Test data for replication validation $(date)" > $TEST_FILE

UPLOAD_RESPONSE=$(curl -s -X POST http://localhost/api/v1/artifacts/upload \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@$TEST_FILE" \
  -F "type=generic" \
  -F "name=replication-test-artifact")

ARTIFACT_ID=$(echo $UPLOAD_RESPONSE | jq -r '.artifact_id // .id // empty')

if [ -z "$ARTIFACT_ID" ] || [ "$ARTIFACT_ID" == "null" ]; then
    echo -e "${RED}✗${NC} Failed to upload artifact"
    echo "Response: $UPLOAD_RESPONSE"
else
    echo -e "${GREEN}✓${NC} Artifact uploaded: $ARTIFACT_ID"
fi
rm -f $TEST_FILE
echo ""

# Step 5: Wait for replication
echo -e "${YELLOW}Step 5: Waiting for replication to complete...${NC}"
sleep 5
echo -e "${GREEN}✓${NC} Replication delay completed"
echo ""

# Step 6: Check replication status across all nodes
echo -e "${YELLOW}Step 6: Checking replication status...${NC}"
REPLICATED_NODES=0
for node in node1 node2 node3 node4; do
    NODE_PATH="${SECURESTOR_DIR:-.}/data/$node"
    if [ -d "$NODE_PATH" ]; then
        # Count files in this node
        FILE_COUNT=$(find "$NODE_PATH" -type f 2>/dev/null | wc -l | tr -d ' ')
        if [ "$FILE_COUNT" -gt 0 ]; then
            echo -e "${GREEN}✓${NC} $node has $FILE_COUNT files"
            REPLICATED_NODES=$((REPLICATED_NODES + 1))
        else
            echo -e "${YELLOW}⚠${NC} $node has no files yet"
        fi
    fi
done
echo ""

# Step 7: Verify file consistency
echo -e "${YELLOW}Step 7: Verifying file consistency across nodes...${NC}"
for node in node1 node2 node3 node4; do
    NODE_PATH="${SECURESTOR_DIR:-.}/data/$node"
    if [ -d "$NODE_PATH" ]; then
        echo "Node: $node"
        find "$NODE_PATH" -type f -exec ls -lh {} \; | head -3
        echo ""
    fi
done

# Step 8: Check replication metrics via API
echo -e "${YELLOW}Step 8: Checking replication metrics via API...${NC}"
REPLICATION_STATUS=$(curl -s -X GET http://localhost/api/v1/storage/replication/status \
  -H "Authorization: Bearer $TOKEN")

if [ ! -z "$REPLICATION_STATUS" ] && [ "$REPLICATION_STATUS" != "404" ] && [ "$REPLICATION_STATUS" != "null" ]; then
    echo "Replication Status:"
    echo $REPLICATION_STATUS | jq '.' 2>/dev/null || echo "$REPLICATION_STATUS"
else
    echo -e "${YELLOW}⚠${NC} Replication status endpoint not available (this is normal if not implemented yet)"
fi
echo ""

# Step 9: Manual replication validation
echo -e "${YELLOW}Step 9: Manual replication validation...${NC}"
echo "Comparing file counts across nodes:"
for node in node1 node2 node3 node4; do
    if [ -d "${SECURESTOR_DIR:-.}/data/$node" ]; then
        COUNT=$(find "${SECURESTOR_DIR:-.}/data/$node" -type f | wc -l | tr -d ' ')
        echo "  $node: $COUNT files"
    fi
done
echo ""

# Step 10: Test file retrieval from different nodes
echo -e "${YELLOW}Step 10: Testing file retrieval resilience...${NC}"
if [ ! -z "$ARTIFACT_ID" ] && [ "$ARTIFACT_ID" != "null" ]; then
    DOWNLOAD_TEST=$(curl -s -o /dev/null -w "%{http_code}" \
      http://localhost/api/v1/artifacts/$ARTIFACT_ID/download \
      -H "Authorization: Bearer $TOKEN")
    
    if [ "$DOWNLOAD_TEST" == "200" ]; then
        echo -e "${GREEN}✓${NC} Artifact can be retrieved successfully"
    else
        echo -e "${YELLOW}⚠${NC} Artifact retrieval returned: $DOWNLOAD_TEST"
    fi
fi
echo ""

# Step 11: Simulate node failure test
echo -e "${YELLOW}Step 11: Simulating node failure scenario...${NC}"
echo "To test failover:"
echo "  1. Temporarily rename node1: mv data/node1 data/node1.backup"
echo "  2. Try to download artifact again"
echo "  3. System should retrieve from node2, node3, or node4"
echo "  4. Restore node1: mv data/node1.backup data/node1"
echo ""

# Step 12: Check storage distribution
echo -e "${YELLOW}Step 12: Storage distribution analysis...${NC}"
echo "Storage usage per node:"
for node in node1 node2 node3 node4; do
    if [ -d "${SECURESTOR_DIR:-.}/data/$node" ]; then
        SIZE=$(du -sh "${SECURESTOR_DIR:-.}/data/$node" | cut -f1)
        echo "  $node: $SIZE"
    fi
done
echo ""

# Summary Report
echo -e "${BLUE}======================================${NC}"
echo -e "${BLUE}Replication Test Summary${NC}"
echo -e "${BLUE}======================================${NC}"
echo -e "Active Nodes: ${GREEN}$REPLICATED_NODES${NC} out of 4"
echo -e "Test Artifact ID: ${BLUE}${ARTIFACT_ID:-N/A}${NC}"
echo ""

if [ $REPLICATED_NODES -ge 3 ]; then
    echo -e "${GREEN}✓ Replication appears to be working${NC}"
    echo -e "${GREEN}✓ Minimum 3 nodes have data (meets redundancy requirement)${NC}"
elif [ $REPLICATED_NODES -ge 1 ]; then
    echo -e "${YELLOW}⚠ Only $REPLICATED_NODES node(s) have data${NC}"
    echo -e "${YELLOW}⚠ Replication may still be in progress${NC}"
    echo -e "${YELLOW}⚠ Wait a few more seconds and run this test again${NC}"
else
    echo -e "${RED}✗ No nodes have replicated data${NC}"
    echo -e "${RED}✗ Check API logs: docker logs securestor-api-1-1${NC}"
fi

echo ""
echo -e "${BLUE}Next Steps:${NC}"
echo "1. Add node4 to docker-compose.yml REPLICATION_BUCKETS environment variable"
echo "2. Add node4 volume mount to all API instances"
echo "3. Restart API containers to use the new node"
echo "4. Re-run this test to verify 4-way replication"
echo ""
echo -e "${BLUE}Advanced Testing:${NC}"
echo "• Test failover: ./test_failover_scenario.sh"
echo "• Monitor replication: watch -n 5 './test_storage_node_replication.sh'"
echo "• Check API logs: docker logs -f securestor-api-1-1 | grep -i replication"
echo ""
