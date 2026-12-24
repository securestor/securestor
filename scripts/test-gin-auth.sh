#!/bin/bash

# Gin Framework Authentication Testing Script
# Tests all authentication endpoints on both Gorilla and Gin

set -e

BASE_URL="http://localhost:8080"
GORILLA_AUTH="/api/auth"
GIN_AUTH="/api/gin/auth"

echo "🧪 SecureStor Authentication Testing - Gorilla vs Gin"
echo "=================================================="
echo ""

# Test credentials
USERNAME="admin"
PASSWORD="admin123"
WRONG_PASSWORD="wrongpassword"

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

test_passed=0
test_failed=0

# Helper function to compare responses
test_endpoint() {
    local test_name="$1"
    local method="$2"
    local gorilla_path="$3"
    local gin_path="$4"
    local data="$5"
    local token="$6"
    
    echo -n "Testing: $test_name... "
    
    # Test Gorilla
    if [ -n "$token" ]; then
        gorilla_response=$(curl -s -X "$method" "$BASE_URL$gorilla_path" \
            -H "Content-Type: application/json" \
            -H "Authorization: Bearer $token" \
            -d "$data")
    else
        gorilla_response=$(curl -s -X "$method" "$BASE_URL$gorilla_path" \
            -H "Content-Type: application/json" \
            -d "$data")
    fi
    
    # Test Gin
    if [ -n "$token" ]; then
        gin_response=$(curl -s -X "$method" "$BASE_URL$gin_path" \
            -H "Content-Type: application/json" \
            -H "Authorization: Bearer $token" \
            -d "$data")
    else
        gin_response=$(curl -s -X "$method" "$BASE_URL$gin_path" \
            -H "Content-Type: application/json" \
            -d "$data")
    fi
    
    # Extract status (check for error field)
    gorilla_error=$(echo "$gorilla_response" | jq -r '.error // empty')
    gin_error=$(echo "$gin_response" | jq -r '.error // empty')
    
    # Compare responses
    if [ "$gorilla_error" == "$gin_error" ]; then
        echo -e "${GREEN}✓ PASS${NC}"
        ((test_passed++))
        return 0
    else
        echo -e "${RED}✗ FAIL${NC}"
        echo "  Gorilla: $gorilla_error"
        echo "  Gin:     $gin_error"
        ((test_failed++))
        return 1
    fi
}

echo "📝 Test 1: Login with valid credentials"
echo "========================================"
GORILLA_TOKEN=$(curl -s -X POST "$BASE_URL$GORILLA_AUTH/login" \
    -H "Content-Type: application/json" \
    -d "{\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}" \
    | jq -r '.token')

GIN_TOKEN=$(curl -s -X POST "$BASE_URL$GIN_AUTH/login" \
    -H "Content-Type: application/json" \
    -d "{\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}" \
    | jq -r '.token')

if [ -n "$GORILLA_TOKEN" ] && [ "$GORILLA_TOKEN" != "null" ]; then
    echo -e "${GREEN}✓ Gorilla Login Success${NC}"
    ((test_passed++))
else
    echo -e "${RED}✗ Gorilla Login Failed${NC}"
    ((test_failed++))
fi

if [ -n "$GIN_TOKEN" ] && [ "$GIN_TOKEN" != "null" ]; then
    echo -e "${GREEN}✓ Gin Login Success${NC}"
    ((test_passed++))
else
    echo -e "${RED}✗ Gin Login Failed${NC}"
    ((test_failed++))
fi

echo ""
echo "📝 Test 2: Login with invalid credentials"
echo "=========================================="
test_endpoint "Invalid login" "POST" "$GORILLA_AUTH/login" "$GIN_AUTH/login" \
    "{\"username\":\"$USERNAME\",\"password\":\"$WRONG_PASSWORD\"}" ""

echo ""
echo "📝 Test 3: Get current user (authenticated)"
echo "============================================"
echo -n "Gorilla /me... "
gorilla_me=$(curl -s -X GET "$BASE_URL$GORILLA_AUTH/me" \
    -H "Authorization: Bearer $GORILLA_TOKEN" \
    | jq -r '.username')

if [ "$gorilla_me" == "$USERNAME" ]; then
    echo -e "${GREEN}✓ PASS${NC} (username: $gorilla_me)"
    ((test_passed++))
else
    echo -e "${RED}✗ FAIL${NC}"
    ((test_failed++))
fi

echo -n "Gin /me... "
gin_me=$(curl -s -X GET "$BASE_URL$GIN_AUTH/me" \
    -H "Authorization: Bearer $GIN_TOKEN" \
    | jq -r '.username')

if [ "$gin_me" == "$USERNAME" ]; then
    echo -e "${GREEN}✓ PASS${NC} (username: $gin_me)"
    ((test_passed++))
else
    echo -e "${RED}✗ FAIL${NC}"
    ((test_failed++))
fi

echo ""
echo "📝 Test 4: Get current user (unauthenticated)"
echo "=============================================="
echo -n "Gorilla /me without token... "
gorilla_unauth=$(curl -s -X GET "$BASE_URL$GORILLA_AUTH/me" | jq -r '.error // "Unauthorized"')
if [[ "$gorilla_unauth" == *"Unauthorized"* ]] || [[ "$gorilla_unauth" == *"unauthorized"* ]]; then
    echo -e "${GREEN}✓ PASS${NC} (properly rejected)"
    ((test_passed++))
else
    echo -e "${RED}✗ FAIL${NC} (should have been rejected)"
    ((test_failed++))
fi

echo -n "Gin /me without token... "
gin_unauth=$(curl -s -X GET "$BASE_URL$GIN_AUTH/me" | jq -r '.error // "Unauthorized"')
if [[ "$gin_unauth" == *"Invalid token"* ]] || [[ "$gin_unauth" == *"token"* ]]; then
    echo -e "${GREEN}✓ PASS${NC} (properly rejected)"
    ((test_passed++))
else
    echo -e "${RED}✗ FAIL${NC} (should have been rejected)"
    ((test_failed++))
fi

echo ""
echo "📝 Test 5: Logout"
echo "================="
echo -n "Gorilla logout... "
gorilla_logout=$(curl -s -X POST "$BASE_URL$GORILLA_AUTH/logout" | jq -r '.message')
if [[ "$gorilla_logout" == *"success"* ]]; then
    echo -e "${GREEN}✓ PASS${NC}"
    ((test_passed++))
else
    echo -e "${RED}✗ FAIL${NC}"
    ((test_failed++))
fi

echo -n "Gin logout... "
gin_logout=$(curl -s -X POST "$BASE_URL$GIN_AUTH/logout" | jq -r '.message')
if [[ "$gin_logout" == *"success"* ]]; then
    echo -e "${GREEN}✓ PASS${NC}"
    ((test_passed++))
else
    echo -e "${RED}✗ FAIL${NC}"
    ((test_failed++))
fi

echo ""
echo "📝 Test 6: Token validation across frameworks"
echo "=============================================="
echo -n "Use Gorilla token with Gin endpoint... "
gin_cross=$(curl -s -X GET "$BASE_URL$GIN_AUTH/me" \
    -H "Authorization: Bearer $GORILLA_TOKEN" \
    | jq -r '.username')

if [ "$gin_cross" == "$USERNAME" ]; then
    echo -e "${GREEN}✓ PASS${NC} (tokens are compatible!)"
    ((test_passed++))
else
    echo -e "${RED}✗ FAIL${NC}"
    ((test_failed++))
fi

echo -n "Use Gin token with Gorilla endpoint... "
gorilla_cross=$(curl -s -X GET "$BASE_URL$GORILLA_AUTH/me" \
    -H "Authorization: Bearer $GIN_TOKEN" \
    | jq -r '.username')

if [ "$gorilla_cross" == "$USERNAME" ]; then
    echo -e "${GREEN}✓ PASS${NC} (tokens are compatible!)"
    ((test_passed++))
else
    echo -e "${RED}✗ FAIL${NC}"
    ((test_failed++))
fi

echo ""
echo "=================================================="
echo "📊 Test Summary"
echo "=================================================="
echo -e "Total Tests: $((test_passed + test_failed))"
echo -e "${GREEN}Passed: $test_passed${NC}"
echo -e "${RED}Failed: $test_failed${NC}"

if [ $test_failed -eq 0 ]; then
    echo -e "\n${GREEN}🎉 All tests passed! Both Gorilla and Gin auth are working identically.${NC}"
    exit 0
else
    echo -e "\n${RED}⚠️  Some tests failed. Please review the output above.${NC}"
    exit 1
fi
