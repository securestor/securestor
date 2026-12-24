#!/bin/bash

# Complete Maven Security Scan Test Script
# Tests both vulnerable and clean artifacts

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

API_URL="${API_URL:-http://localhost:8080/api/v1}"
TEST_DIR="./test_vulnerable_maven"

echo -e "${CYAN}╔════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║  Maven Security Scan Test Suite               ║${NC}"
echo -e "${CYAN}║  Testing Vulnerable & Clean Artifacts         ║${NC}"
echo -e "${CYAN}╔════════════════════════════════════════════════╗${NC}\n"

# Step 1: Create vulnerable JAR
echo -e "${BLUE}Step 1: Creating vulnerable artifact...${NC}"
./scripts/create_vulnerable_jar.sh > /dev/null 2>&1 || ./scripts/create_vulnerable_jar.sh

echo -e "\n${BLUE}Step 2: Deploying vulnerable artifact to SecureStor...${NC}"

# Deploy vulnerable JAR
echo -e "${YELLOW}→ Deploying JAR...${NC}"
curl -s -X PUT --data-binary "@${TEST_DIR}/vulnerable-app-1.0.0.jar" \
  "${API_URL}/maven2/com/example/vulnerable/vulnerable-app/1.0.0/vulnerable-app-1.0.0.jar" | jq '.'

# Deploy vulnerable POM
echo -e "${YELLOW}→ Deploying POM...${NC}"
curl -s -X PUT --data-binary "@${TEST_DIR}/vulnerable-app-1.0.0.pom" \
  "${API_URL}/maven2/com/example/vulnerable/vulnerable-app/1.0.0/vulnerable-app-1.0.0.pom" | jq '.'

# Get artifact ID
echo -e "\n${BLUE}Step 3: Fetching artifact details...${NC}"
VULNERABLE_ARTIFACT=$(curl -s "${API_URL}/artifacts" | jq '.artifacts[] | select(.name == "com.example.vulnerable:vulnerable-app")')
VULNERABLE_ID=$(echo "$VULNERABLE_ARTIFACT" | jq -r '.id')

echo -e "${GREEN}✓ Vulnerable artifact created with ID: ${VULNERABLE_ID}${NC}"
echo "$VULNERABLE_ARTIFACT" | jq '{id, name, version, type, size_formatted, checksum}'

# Step 4: Create and deploy clean artifact
echo -e "\n${BLUE}Step 4: Creating clean (safe) artifact...${NC}"

mkdir -p "${TEST_DIR}/clean"

# Create clean POM
cat > "${TEST_DIR}/clean/safe-app-1.0.0.pom" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 
         http://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>
    
    <groupId>com.example.safe</groupId>
    <artifactId>safe-app</artifactId>
    <version>1.0.0</version>
    <packaging>jar</packaging>
    
    <name>Safe Test Application</name>
    <description>Clean application with no vulnerabilities</description>
    
    <properties>
        <maven.compiler.source>11</maven.compiler.source>
        <maven.compiler.target>11</maven.compiler.target>
    </properties>
    
    <dependencies>
        <!-- Latest stable versions with no known CVEs -->
        <dependency>
            <groupId>org.apache.logging.log4j</groupId>
            <artifactId>log4j-core</artifactId>
            <version>2.20.0</version>
        </dependency>
        
        <dependency>
            <groupId>com.fasterxml.jackson.core</groupId>
            <artifactId>jackson-databind</artifactId>
            <version>2.15.0</version>
        </dependency>
        
        <dependency>
            <groupId>junit</groupId>
            <artifactId>junit</artifactId>
            <version>4.13.2</version>
            <scope>test</scope>
        </dependency>
    </dependencies>
</project>
EOF

# Create clean JAR
echo "PK" > "${TEST_DIR}/clean/safe-app-1.0.0.jar"
cat >> "${TEST_DIR}/clean/safe-app-1.0.0.jar" << 'EOF'
Clean application with up-to-date dependencies:
- Log4j 2.20.0 (Latest stable, no CVEs)
- Jackson Databind 2.15.0 (Latest stable, no CVEs)
- JUnit 4.13.2 (Test dependency, latest stable)
EOF

# Deploy clean JAR
echo -e "${YELLOW}→ Deploying clean JAR...${NC}"
curl -s -X PUT --data-binary "@${TEST_DIR}/clean/safe-app-1.0.0.jar" \
  "${API_URL}/maven2/com/example/safe/safe-app/1.0.0/safe-app-1.0.0.jar" | jq '.'

# Deploy clean POM
echo -e "${YELLOW}→ Deploying clean POM...${NC}"
curl -s -X PUT --data-binary "@${TEST_DIR}/clean/safe-app-1.0.0.pom" \
  "${API_URL}/maven2/com/example/safe/safe-app/1.0.0/safe-app-1.0.0.pom" | jq '.'

# Get clean artifact ID
CLEAN_ARTIFACT=$(curl -s "${API_URL}/artifacts" | jq '.artifacts[] | select(.name == "com.example.safe:safe-app")')
CLEAN_ID=$(echo "$CLEAN_ARTIFACT" | jq -r '.id')

echo -e "${GREEN}✓ Clean artifact created with ID: ${CLEAN_ID}${NC}"
echo "$CLEAN_ARTIFACT" | jq '{id, name, version, type, size_formatted, checksum}'

# Step 5: Trigger scans
echo -e "\n${BLUE}Step 5: Triggering security scans...${NC}"

echo -e "${YELLOW}→ Scanning vulnerable artifact (ID: ${VULNERABLE_ID})...${NC}"
VULNERABLE_SCAN=$(curl -s -X POST "${API_URL}/artifacts/${VULNERABLE_ID}/scan" \
  -H "Content-Type: application/json" \
  -d '{"scanner_types": ["depscan"]}')
VULNERABLE_SCAN_ID=$(echo "$VULNERABLE_SCAN" | jq -r '.scan_id')
echo "$VULNERABLE_SCAN" | jq '.'

echo -e "${YELLOW}→ Scanning clean artifact (ID: ${CLEAN_ID})...${NC}"
CLEAN_SCAN=$(curl -s -X POST "${API_URL}/artifacts/${CLEAN_ID}/scan" \
  -H "Content-Type: application/json" \
  -d '{"scanner_types": ["depscan"]}')
CLEAN_SCAN_ID=$(echo "$CLEAN_SCAN" | jq -r '.scan_id')
echo "$CLEAN_SCAN" | jq '.'

# Step 6: Wait for scans to complete
echo -e "\n${BLUE}Step 6: Waiting for scans to complete...${NC}"
sleep 15

# Step 7: Display results
echo -e "\n${CYAN}╔════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║              SCAN RESULTS                      ║${NC}"
echo -e "${CYAN}╚════════════════════════════════════════════════╝${NC}\n"

# Vulnerable artifact results
echo -e "${RED}═══ VULNERABLE ARTIFACT ═══${NC}"
echo -e "${YELLOW}Artifact: com.example.vulnerable:vulnerable-app:1.0.0${NC}"
echo -e "${YELLOW}Scan ID: ${VULNERABLE_SCAN_ID}${NC}\n"

VULNERABLE_RESULT=$(curl -s "${API_URL}/scans/${VULNERABLE_SCAN_ID}")
echo "$VULNERABLE_RESULT" | jq '{
  status,
  vulnerabilities_found,
  severity_breakdown,
  started_at,
  completed_at
}'

echo -e "\n${YELLOW}Expected Vulnerabilities:${NC}"
echo "  • Log4j 2.14.1 - CVE-2021-44228 (Log4Shell) - CRITICAL"
echo "  • Log4j 2.14.1 - CVE-2021-45046 - CRITICAL"
echo "  • Jackson Databind 2.9.8 - Multiple CVEs - HIGH"
echo "  • Spring Core 5.2.0 - Multiple CVEs - MEDIUM"
echo "  • Commons FileUpload 1.3.1 - CVE-2016-1000031 - HIGH"
echo "  • Gson 2.8.5 - CVE-2022-25647 - HIGH"

# Clean artifact results
echo -e "\n${GREEN}═══ CLEAN ARTIFACT ═══${NC}"
echo -e "${YELLOW}Artifact: com.example.safe:safe-app:1.0.0${NC}"
echo -e "${YELLOW}Scan ID: ${CLEAN_SCAN_ID}${NC}\n"

CLEAN_RESULT=$(curl -s "${API_URL}/scans/${CLEAN_SCAN_ID}")
echo "$CLEAN_RESULT" | jq '{
  status,
  vulnerabilities_found,
  severity_breakdown,
  started_at,
  completed_at
}'

echo -e "\n${GREEN}Expected: No vulnerabilities or minimal low-severity issues${NC}"

# Summary
echo -e "\n${CYAN}╔════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║              SUMMARY                           ║${NC}"
echo -e "${CYAN}╚════════════════════════════════════════════════╝${NC}\n"

echo -e "${BLUE}Artifacts Created:${NC}"
echo "  1. Vulnerable: ID=${VULNERABLE_ID} (com.example.vulnerable:vulnerable-app:1.0.0)"
echo "  2. Clean: ID=${CLEAN_ID} (com.example.safe:safe-app:1.0.0)"

echo -e "\n${BLUE}Scans Performed:${NC}"
echo "  1. Vulnerable: Scan ID=${VULNERABLE_SCAN_ID}"
echo "  2. Clean: Scan ID=${CLEAN_SCAN_ID}"

echo -e "\n${BLUE}View in UI:${NC}"
echo "  • Artifacts: http://localhost:3000/artifacts"
echo "  • Security Scans: http://localhost:3000/scans"

echo -e "\n${BLUE}API Endpoints:${NC}"
echo "  • All artifacts: ${API_URL}/artifacts"
echo "  • All scans: ${API_URL}/scans"
echo "  • Vulnerable scan: ${API_URL}/scans/${VULNERABLE_SCAN_ID}"
echo "  • Clean scan: ${API_URL}/scans/${CLEAN_SCAN_ID}"

echo -e "\n${GREEN}✓ Test completed successfully!${NC}\n"
