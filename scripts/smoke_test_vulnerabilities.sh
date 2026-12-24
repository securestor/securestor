#!/bin/bash

# Quick Smoke Test for Vulnerability Detection
# Tests critical paths without full API integration

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}╔═══════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  SecureStor Vulnerability Detection Smoke Test       ║${NC}"
echo -e "${BLUE}╚═══════════════════════════════════════════════════════╝${NC}"
echo ""

TEST_DIR="${SECURESTOR_DIR:-.}/test_vulnerable_artifacts"
PASSED=0
FAILED=0
TOTAL=0

# Test 1: File existence
echo -e "${BLUE}[TEST 1]${NC} Checking test artifact files..."
TOTAL=$((TOTAL + 1))

REQUIRED_FILES=(
    "critical-vulnerabilities-maven-1.0.pom"
    "critical-npm-package.json"
    "critical-python-requirements.txt.sample"
    "leaked-secrets-sample.env"
    "vulnerable-go.mod"
    "vulnerable-ruby-Gemfile"
)

all_exist=true
for file in "${REQUIRED_FILES[@]}"; do
    if [ -f "$TEST_DIR/$file" ]; then
        echo -e "${GREEN}  ✓${NC} $file"
    else
        echo -e "${RED}  ✗${NC} $file (missing)"
        all_exist=false
    fi
done

if $all_exist; then
    echo -e "${GREEN}✓ PASSED${NC}: All test files exist\n"
    PASSED=$((PASSED + 1))
else
    echo -e "${RED}✗ FAILED${NC}: Some files missing\n"
    FAILED=$((FAILED + 1))
fi

# Test 2: Maven POM validity
echo -e "${BLUE}[TEST 2]${NC} Validating Maven POM structure..."
TOTAL=$((TOTAL + 1))

if grep -q "Log4Shell" "$TEST_DIR/critical-vulnerabilities-maven-1.0.pom" && \
   grep -q "CVE-2021-44228" "$TEST_DIR/critical-vulnerabilities-maven-1.0.pom" && \
   grep -q "log4j-core" "$TEST_DIR/critical-vulnerabilities-maven-1.0.pom"; then
    echo -e "${GREEN}✓ PASSED${NC}: Maven POM contains Log4Shell vulnerability\n"
    PASSED=$((PASSED + 1))
else
    echo -e "${RED}✗ FAILED${NC}: Maven POM missing expected content\n"
    FAILED=$((FAILED + 1))
fi

# Test 3: NPM package.json validity
echo -e "${BLUE}[TEST 3]${NC} Validating NPM package.json..."
TOTAL=$((TOTAL + 1))

if grep -q '"lodash"' "$TEST_DIR/critical-npm-package.json" && \
   grep -q '"minimist"' "$TEST_DIR/critical-npm-package.json" && \
   grep -q '"protobufjs"' "$TEST_DIR/critical-npm-package.json"; then
    echo -e "${GREEN}✓ PASSED${NC}: NPM package.json contains vulnerable packages\n"
    PASSED=$((PASSED + 1))
else
    echo -e "${RED}✗ FAILED${NC}: NPM package.json missing expected content\n"
    FAILED=$((FAILED + 1))
fi

# Test 4: Secrets file content
echo -e "${BLUE}[TEST 4]${NC} Validating secrets file..."
TOTAL=$((TOTAL + 1))

SECRET_COUNT=$(grep -c "KEY\|TOKEN\|PASSWORD\|SECRET" "$TEST_DIR/leaked-secrets-sample.env" || true)

if [ "$SECRET_COUNT" -ge 20 ]; then
    echo -e "${GREEN}✓ PASSED${NC}: Secrets file contains $SECRET_COUNT secret patterns\n"
    PASSED=$((PASSED + 1))
else
    echo -e "${RED}✗ FAILED${NC}: Secrets file only has $SECRET_COUNT patterns (expected ≥20)\n"
    FAILED=$((FAILED + 1))
fi

# Test 5: Docker container scanner validation
echo -e "${BLUE}[TEST 5]${NC} Testing TruffleHog scanner in container..."
TOTAL=$((TOTAL + 1))

if docker ps | grep -q "securestor-api-1"; then
    # Copy test file to container
    docker cp "$TEST_DIR/leaked-secrets-sample.env" securestor-api-1-1:/tmp/test-secrets.env 2>/dev/null || true
    
    # Run TruffleHog in container
    SECRETS_OUTPUT=$(docker exec securestor-api-1-1 trufflehog filesystem --json --no-update /tmp/test-secrets.env 2>&1)
    
    # Count findings (look for DetectorName in JSON output)
    FOUND_SECRETS=$(echo "$SECRETS_OUTPUT" | grep -c "DetectorName" || true)
    
    if [ "$FOUND_SECRETS" -ge 10 ]; then
        echo -e "${GREEN}✓ PASSED${NC}: TruffleHog detected $FOUND_SECRETS secrets in container\n"
        PASSED=$((PASSED + 1))
        
        # Show sample findings
        echo -e "${BLUE}Sample detections:${NC}"
        echo "$SECRETS_OUTPUT" | grep "DetectorName" | head -5 | sed 's/^/  /'
        echo ""
    else
        echo -e "${YELLOW}⊘ PARTIAL${NC}: TruffleHog found $FOUND_SECRETS secrets (expected ≥10)\n"
        FAILED=$((FAILED + 1))
    fi
    
    # Cleanup
    docker exec securestor-api-1-1 rm -f /tmp/test-secrets.env 2>/dev/null || true
else
    echo -e "${YELLOW}⊘ SKIPPED${NC}: API container not running\n"
    TOTAL=$((TOTAL - 1))
fi

# Test 6: CVE counts in test files
echo -e "${BLUE}[TEST 6]${NC} Counting CVEs in test artifacts..."
TOTAL=$((TOTAL + 1))

MAVEN_CVES=$(grep -c "CVE-" "$TEST_DIR/critical-vulnerabilities-maven-1.0.pom" || true)
PYTHON_CVES=$(grep -c "CVE-" "$TEST_DIR/critical-python-requirements.txt.sample" || true)
NPM_CVES=$(grep -c "CVE-" "$TEST_DIR/critical-npm-package.json" || true)

TOTAL_CVES=$((MAVEN_CVES + PYTHON_CVES + NPM_CVES))

if [ "$TOTAL_CVES" -ge 30 ]; then
    echo -e "${GREEN}✓ PASSED${NC}: Test artifacts contain $TOTAL_CVES CVE references"
    echo -e "  Maven: $MAVEN_CVES | Python: $PYTHON_CVES | NPM: $NPM_CVES\n"
    PASSED=$((PASSED + 1))
else
    echo -e "${RED}✗ FAILED${NC}: Only $TOTAL_CVES CVE references (expected ≥30)\n"
    FAILED=$((FAILED + 1))
fi

# Summary
echo -e "${BLUE}╔═══════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║                  TEST SUMMARY                         ║${NC}"
echo -e "${BLUE}╠═══════════════════════════════════════════════════════╣${NC}"
echo -e "${BLUE}║${NC}  Total:  $TOTAL"
echo -e "${BLUE}║${NC}  ${GREEN}Passed: $PASSED${NC}"
echo -e "${BLUE}║${NC}  ${RED}Failed: $FAILED${NC}"

if [ "$TOTAL" -gt 0 ]; then
    SUCCESS_RATE=$(awk "BEGIN {printf \"%.1f\", ($PASSED/$TOTAL)*100}")
    echo -e "${BLUE}║${NC}  Rate:   $SUCCESS_RATE%"
fi

echo -e "${BLUE}╚═══════════════════════════════════════════════════════╝${NC}"

if [ "$FAILED" -eq 0 ]; then
    echo -e "\n${GREEN}✓ All smoke tests passed!${NC}\n"
    exit 0
else
    echo -e "\n${YELLOW}⚠ Some tests failed - review output above${NC}\n"
    exit 1
fi
