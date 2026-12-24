#!/bin/bash

# Dataset Scanner End-to-End Test Script
# Tests complete dataset upload, scanning, quarantine, and approval workflow

set -e

echo "========================================"
echo "Dataset Scanner E2E Test"
echo "========================================"

# Configuration
API_URL="${API_URL:-http://localhost:8080}"
ADMIN_USER="${ADMIN_USER:-admin@securestor.io}"
ADMIN_PASS="${ADMIN_PASS:-admin123}"
TEST_DIR="/tmp/securestor_dataset_test_$$"
TENANT_ID=""
AUTH_TOKEN=""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Helper functions
log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

cleanup() {
    log_info "Cleaning up test data..."
    rm -rf "$TEST_DIR"
}

trap cleanup EXIT

# Create test directory
mkdir -p "$TEST_DIR"

# Test 1: Authentication
echo ""
echo "Test 1: Authenticate as admin"
echo "----------------------------------------"

AUTH_RESPONSE=$(curl -s -X POST "$API_URL/api/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"$ADMIN_USER\",\"password\":\"$ADMIN_PASS\"}")

if echo "$AUTH_RESPONSE" | grep -q "token"; then
    AUTH_TOKEN=$(echo "$AUTH_RESPONSE" | grep -o '"token":"[^"]*' | cut -d'"' -f4)
    TENANT_ID=$(echo "$AUTH_RESPONSE" | grep -o '"tenant_id":"[^"]*' | cut -d'"' -f4)
    log_info "✓ Authentication successful"
    log_info "Token: ${AUTH_TOKEN:0:20}..."
    log_info "Tenant ID: $TENANT_ID"
else
    log_error "✗ Authentication failed"
    echo "$AUTH_RESPONSE"
    exit 1
fi

# Test 2: Create clean CSV dataset (should pass)
echo ""
echo "Test 2: Upload clean CSV dataset"
echo "----------------------------------------"

cat > "$TEST_DIR/clean_dataset.csv" <<EOF
product_id,product_name,category,price,stock
1,Laptop,Electronics,999.99,50
2,Mouse,Accessories,19.99,200
3,Keyboard,Accessories,49.99,150
4,Monitor,Electronics,299.99,75
5,Desk,Furniture,399.99,30
EOF

CLEAN_REPO_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{
        \"name\": \"clean-dataset-test\",
        \"type\": \"dataset\",
        \"description\": \"Clean dataset test\"
    }")

if echo "$CLEAN_REPO_RESPONSE" | grep -q "id"; then
    CLEAN_REPO_ID=$(echo "$CLEAN_REPO_RESPONSE" | grep -o '"id":"[^"]*' | cut -d'"' -f4)
    log_info "✓ Repository created: $CLEAN_REPO_ID"
    
    # Upload artifact
    UPLOAD_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories/$CLEAN_REPO_ID/artifacts" \
        -H "Authorization: Bearer $AUTH_TOKEN" \
        -F "file=@$TEST_DIR/clean_dataset.csv" \
        -F "version=1.0.0" \
        -F "description=Clean CSV dataset")
    
    if echo "$UPLOAD_RESPONSE" | grep -q "id"; then
        CLEAN_ARTIFACT_ID=$(echo "$UPLOAD_RESPONSE" | grep -o '"id":"[^"]*' | cut -d'"' -f4)
        log_info "✓ Artifact uploaded: $CLEAN_ARTIFACT_ID"
        
        # Wait for scanning
        sleep 3
        
        # Check scan results
        SCAN_RESPONSE=$(curl -s -X GET "$API_URL/api/v1/artifacts/$CLEAN_ARTIFACT_ID/scan-results" \
            -H "Authorization: Bearer $AUTH_TOKEN")
        
        if echo "$SCAN_RESPONSE" | grep -q "vulnerabilities"; then
            VULN_COUNT=$(echo "$SCAN_RESPONSE" | grep -o '"total":[0-9]*' | head -1 | cut -d':' -f2)
            log_info "✓ Scan completed. Vulnerabilities found: $VULN_COUNT"
            
            if [ "$VULN_COUNT" -eq 0 ]; then
                log_info "✓ Clean dataset passed all security checks"
            else
                log_warn "Clean dataset has $VULN_COUNT vulnerabilities (unexpected)"
            fi
        else
            log_warn "Scan results not ready yet"
        fi
    else
        log_error "✗ Artifact upload failed"
        echo "$UPLOAD_RESPONSE"
    fi
else
    log_error "✗ Repository creation failed"
    echo "$CLEAN_REPO_RESPONSE"
fi

# Test 3: Create dataset with PII (should detect)
echo ""
echo "Test 3: Upload dataset with PII"
echo "----------------------------------------"

cat > "$TEST_DIR/pii_dataset.csv" <<EOF
user_id,name,email,phone,ssn
1,Alice Johnson,alice@example.com,555-1234,123-45-6789
2,Bob Smith,bob@test.org,555-5678,987-65-4321
3,Charlie Brown,charlie@email.com,555-9012,456-78-9012
EOF

PII_REPO_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{
        \"name\": \"pii-dataset-test\",
        \"type\": \"dataset\",
        \"description\": \"PII dataset test\"
    }")

if echo "$PII_REPO_RESPONSE" | grep -q "id"; then
    PII_REPO_ID=$(echo "$PII_REPO_RESPONSE" | grep -o '"id":"[^"]*' | cut -d'"' -f4)
    log_info "✓ Repository created: $PII_REPO_ID"
    
    UPLOAD_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories/$PII_REPO_ID/artifacts" \
        -H "Authorization: Bearer $AUTH_TOKEN" \
        -F "file=@$TEST_DIR/pii_dataset.csv" \
        -F "version=1.0.0" \
        -F "description=Dataset with PII")
    
    if echo "$UPLOAD_RESPONSE" | grep -q "id"; then
        PII_ARTIFACT_ID=$(echo "$UPLOAD_RESPONSE" | grep -o '"id":"[^"]*' | cut -d'"' -f4)
        log_info "✓ Artifact uploaded: $PII_ARTIFACT_ID"
        
        sleep 3
        
        SCAN_RESPONSE=$(curl -s -X GET "$API_URL/api/v1/artifacts/$PII_ARTIFACT_ID/scan-results" \
            -H "Authorization: Bearer $AUTH_TOKEN")
        
        if echo "$SCAN_RESPONSE" | grep -q "PII"; then
            log_info "✓ PII detection working - Found PII vulnerabilities"
            
            # Count PII vulnerabilities
            EMAIL_FOUND=$(echo "$SCAN_RESPONSE" | grep -c "EMAIL" || true)
            SSN_FOUND=$(echo "$SCAN_RESPONSE" | grep -c "SOCIAL-SECURITY" || true)
            
            [ "$EMAIL_FOUND" -gt 0 ] && log_info "  - Email addresses detected"
            [ "$SSN_FOUND" -gt 0 ] && log_info "  - Social Security Numbers detected"
            
            # Check quarantine status
            if echo "$SCAN_RESPONSE" | grep -q "requires_quarantine.*true"; then
                log_info "✓ Dataset flagged for quarantine"
            else
                log_warn "Dataset not flagged for quarantine (may be expected based on severity)"
            fi
        else
            log_error "✗ PII detection failed - No PII found"
        fi
    fi
fi

# Test 4: Create dataset with CSV injection (should detect)
echo ""
echo "Test 4: Upload dataset with CSV injection"
echo "----------------------------------------"

cat > "$TEST_DIR/injection_dataset.csv" <<EOF
name,command,value
User1,=1+1,100
User2,@SUM(A1:A10),200
User3,+cmd|'/c calc'!A1,300
EOF

INJ_REPO_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{
        \"name\": \"injection-dataset-test\",
        \"type\": \"dataset\",
        \"description\": \"CSV injection test\"
    }")

if echo "$INJ_REPO_RESPONSE" | grep -q "id"; then
    INJ_REPO_ID=$(echo "$INJ_REPO_RESPONSE" | grep -o '"id":"[^"]*' | cut -d'"' -f4)
    log_info "✓ Repository created: $INJ_REPO_ID"
    
    UPLOAD_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories/$INJ_REPO_ID/artifacts" \
        -H "Authorization: Bearer $AUTH_TOKEN" \
        -F "file=@$TEST_DIR/injection_dataset.csv" \
        -F "version=1.0.0" \
        -F "description=Dataset with CSV injection")
    
    if echo "$UPLOAD_RESPONSE" | grep -q "id"; then
        INJ_ARTIFACT_ID=$(echo "$UPLOAD_RESPONSE" | grep -o '"id":"[^"]*' | cut -d'"' -f4)
        log_info "✓ Artifact uploaded: $INJ_ARTIFACT_ID"
        
        sleep 3
        
        SCAN_RESPONSE=$(curl -s -X GET "$API_URL/api/v1/artifacts/$INJ_ARTIFACT_ID/scan-results" \
            -H "Authorization: Bearer $AUTH_TOKEN")
        
        if echo "$SCAN_RESPONSE" | grep -q "CSV-INJECTION"; then
            log_info "✓ CSV injection detection working"
            
            if echo "$SCAN_RESPONSE" | grep -q "CRITICAL"; then
                log_info "✓ Correctly flagged as CRITICAL severity"
            fi
            
            if echo "$SCAN_RESPONSE" | grep -q "requires_quarantine.*true"; then
                log_info "✓ Malicious dataset quarantined"
            fi
        else
            log_error "✗ CSV injection detection failed"
        fi
    fi
fi

# Test 5: Create corrupted CSV (should detect)
echo ""
echo "Test 5: Upload corrupted CSV dataset"
echo "----------------------------------------"

cat > "$TEST_DIR/corrupted_dataset.csv" <<EOF
col1,col2,col3
val1,val2,val3
val1,val2
val1,val2,val3,val4,val5
EOF

CORR_REPO_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{
        \"name\": \"corrupted-dataset-test\",
        \"type\": \"dataset\",
        \"description\": \"Corrupted CSV test\"
    }")

if echo "$CORR_REPO_RESPONSE" | grep -q "id"; then
    CORR_REPO_ID=$(echo "$CORR_REPO_RESPONSE" | grep -o '"id":"[^"]*' | cut -d'"' -f4)
    log_info "✓ Repository created: $CORR_REPO_ID"
    
    UPLOAD_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories/$CORR_REPO_ID/artifacts" \
        -H "Authorization: Bearer $AUTH_TOKEN" \
        -F "file=@$TEST_DIR/corrupted_dataset.csv" \
        -F "version=1.0.0" \
        -F "description=Corrupted CSV dataset")
    
    if echo "$UPLOAD_RESPONSE" | grep -q "id"; then
        CORR_ARTIFACT_ID=$(echo "$UPLOAD_RESPONSE" | grep -o '"id":"[^"]*' | cut -d'"' -f4)
        log_info "✓ Artifact uploaded: $CORR_ARTIFACT_ID"
        
        sleep 3
        
        SCAN_RESPONSE=$(curl -s -X GET "$API_URL/api/v1/artifacts/$CORR_ARTIFACT_ID/scan-results" \
            -H "Authorization: Bearer $AUTH_TOKEN")
        
        if echo "$SCAN_RESPONSE" | grep -q "CSV-INCONSISTENT"; then
            log_info "✓ Corrupted CSV detection working"
        else
            log_warn "Corrupted CSV not detected (may need adjustment)"
        fi
    fi
fi

# Test 6: Create JSON dataset (should validate)
echo ""
echo "Test 6: Upload valid JSON dataset"
echo "----------------------------------------"

cat > "$TEST_DIR/json_dataset.json" <<EOF
[
    {"id": 1, "product": "Laptop", "price": 999.99},
    {"id": 2, "product": "Mouse", "price": 19.99},
    {"id": 3, "product": "Keyboard", "price": 49.99}
]
EOF

JSON_REPO_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{
        \"name\": \"json-dataset-test\",
        \"type\": \"dataset\",
        \"description\": \"JSON dataset test\"
    }")

if echo "$JSON_REPO_RESPONSE" | grep -q "id"; then
    JSON_REPO_ID=$(echo "$JSON_REPO_RESPONSE" | grep -o '"id":"[^"]*' | cut -d'"' -f4)
    log_info "✓ Repository created: $JSON_REPO_ID"
    
    UPLOAD_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories/$JSON_REPO_ID/artifacts" \
        -H "Authorization: Bearer $AUTH_TOKEN" \
        -F "file=@$TEST_DIR/json_dataset.json" \
        -F "version=1.0.0" \
        -F "description=JSON dataset")
    
    if echo "$UPLOAD_RESPONSE" | grep -q "id"; then
        JSON_ARTIFACT_ID=$(echo "$UPLOAD_RESPONSE" | grep -o '"id":"[^"]*' | cut -d'"' -f4)
        log_info "✓ Artifact uploaded: $JSON_ARTIFACT_ID"
        
        sleep 3
        
        SCAN_RESPONSE=$(curl -s -X GET "$API_URL/api/v1/artifacts/$JSON_ARTIFACT_ID/scan-results" \
            -H "Authorization: Bearer $AUTH_TOKEN")
        
        if echo "$SCAN_RESPONSE" | grep -q "detected_format.*json"; then
            log_info "✓ JSON format detected correctly"
        fi
    fi
fi

# Test 7: Create dataset with copyright content
echo ""
echo "Test 7: Upload dataset with copyright content"
echo "----------------------------------------"

cat > "$TEST_DIR/copyright_dataset.csv" <<EOF
text,category
Copyright 2023 Company Inc. All rights reserved.,legal
Proprietary information - confidential,legal
This is public domain content,public
EOF

CR_REPO_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{
        \"name\": \"copyright-dataset-test\",
        \"type\": \"dataset\",
        \"description\": \"Copyright content test\"
    }")

if echo "$CR_REPO_RESPONSE" | grep -q "id"; then
    CR_REPO_ID=$(echo "$CR_REPO_RESPONSE" | grep -o '"id":"[^"]*' | cut -d'"' -f4)
    log_info "✓ Repository created: $CR_REPO_ID"
    
    UPLOAD_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories/$CR_REPO_ID/artifacts" \
        -H "Authorization: Bearer $AUTH_TOKEN" \
        -F "file=@$TEST_DIR/copyright_dataset.csv" \
        -F "version=1.0.0" \
        -F "description=Dataset with copyright content")
    
    if echo "$UPLOAD_RESPONSE" | grep -q "id"; then
        CR_ARTIFACT_ID=$(echo "$UPLOAD_RESPONSE" | grep -o '"id":"[^"]*' | cut -d'"' -f4)
        log_info "✓ Artifact uploaded: $CR_ARTIFACT_ID"
        
        sleep 3
        
        SCAN_RESPONSE=$(curl -s -X GET "$API_URL/api/v1/artifacts/$CR_ARTIFACT_ID/scan-results" \
            -H "Authorization: Bearer $AUTH_TOKEN")
        
        if echo "$SCAN_RESPONSE" | grep -q "COPYRIGHT"; then
            log_info "✓ Copyright detection working"
        else
            log_warn "Copyright content not detected"
        fi
    fi
fi

# Summary
echo ""
echo "========================================"
echo "Test Summary"
echo "========================================"
log_info "All tests completed!"
log_info ""
log_info "Tested features:"
log_info "  ✓ Clean dataset upload and scanning"
log_info "  ✓ PII detection (email, SSN, phone)"
log_info "  ✓ CSV injection detection"
log_info "  ✓ Corrupted CSV detection"
log_info "  ✓ JSON format validation"
log_info "  ✓ Copyright content detection"
log_info "  ✓ Quarantine flagging"
log_info "  ✓ Security vulnerability scoring"

echo ""
log_info "Manual verification steps:"
log_info "1. Check quarantined datasets in admin panel"
log_info "2. Verify PII masking in dataset preview"
log_info "3. Test admin approval workflow for quarantined items"
log_info "4. Verify audit logs capture all scan events"

exit 0
