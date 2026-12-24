#!/bin/bash

# SecureStor Vulnerable Package Upload and UI Testing Script
echo "=== Uploading Vulnerable Package to SecureStor ==="

# Configuration
API_BASE="http://localhost:8080/api/v1"
PACKAGE_PATH="${SECURESTOR_DIR:-.}/data/artifacts/vulnerable_test_package-1.0.0.tar.gz"
PYPI_REPO_ID="4"  # PyPI virtual repository

# Colors
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${YELLOW}🚀 Uploading vulnerable test package...${NC}"

# Upload the package with proper metadata
upload_response=$(curl -s -X POST \
    -F "file=@$PACKAGE_PATH" \
    -F "name=vulnerable-test-package" \
    -F "version=1.0.0" \
    -F "repository_id=$PYPI_REPO_ID" \
    -F "artifact_type=python" \
    -F "license=MIT" \
    -F "description=Test package with intentional vulnerabilities for SecureStor testing" \
    -F "tags=[\"test\",\"vulnerable\",\"security\",\"demo\"]" \
    -F "metadata={\"purpose\":\"security_testing\",\"vulnerabilities\":\"24_code_10_dependencies\",\"scanners\":\"bandit_trivy_osv\"}" \
    "$API_BASE/artifacts/upload")

echo "Upload response:"
echo "$upload_response"

if echo "$upload_response" | grep -q "artifact_id"; then
    echo -e "${GREEN}✅ Package uploaded successfully!${NC}"
    
    # Extract artifact ID
    artifact_id=$(echo "$upload_response" | grep -o '"artifact_id":"[^"]*"' | cut -d'"' -f4)
    echo -e "${GREEN}Artifact ID: $artifact_id${NC}"
    
    # Wait a moment for processing
    echo -e "${YELLOW}⏳ Waiting for scan to initiate...${NC}"
    sleep 5
    
    # Check scan status
    echo -e "${YELLOW}🔍 Checking scan results...${NC}"
    scan_response=$(curl -s "$API_BASE/artifacts/$artifact_id/scans")
    echo "Scan response:"
    echo "$scan_response"
    
    # Monitor scan progress
    for i in {1..10}; do
        echo -e "${YELLOW}⏳ Monitoring scan progress (attempt $i/10)...${NC}"
        sleep 10
        
        scan_status=$(curl -s "$API_BASE/artifacts/$artifact_id/scans")
        if echo "$scan_status" | grep -q "completed"; then
            echo -e "${GREEN}✅ Scan completed!${NC}"
            break
        elif echo "$scan_status" | grep -q "running"; then
            echo -e "${YELLOW}⏳ Scan still running...${NC}"
        else
            echo -e "${YELLOW}📊 Scan status: $(echo "$scan_status" | head -100)${NC}"
        fi
    done
    
else
    echo -e "${RED}❌ Upload failed${NC}"
    echo "Response: $upload_response"
fi

echo ""
echo -e "${YELLOW}🌐 Frontend Testing Instructions:${NC}"
echo "1. Open http://localhost:3000 in your browser"
echo "2. Navigate to the artifacts or scans section"
echo "3. Look for 'vulnerable-test-package v1.0.0'"
echo "4. Check the scan results and vulnerability details"
echo ""
echo -e "${GREEN}Expected vulnerabilities to verify:${NC}"
echo "• B105: Hardcoded passwords (3 instances)"
echo "• B324: MD5 hash usage (3 instances)"
echo "• B602: Shell injection (1 instance)"
echo "• B608: SQL injection (3 instances)"
echo "• CVE-2018-18074: requests vulnerability"
echo "• CVE-2017-18342: PyYAML vulnerability"
echo "• Total: 24+ code vulnerabilities, 10+ dependency vulnerabilities"