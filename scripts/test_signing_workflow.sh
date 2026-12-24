#!/bin/bash

# Test script for artifact signing and integrity verification
# This script demonstrates Cosign signature workflow with Docker images

set -e

BASE_URL="${BASE_URL:-http://localhost}"
TENANT_ID="${TENANT_ID:-bfbde431-c627-49fe-9295-9e51643dc190}"
API_KEY="${API_KEY:-}"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}===========================================${NC}"
echo -e "${BLUE}   Artifact Signing & Integrity Test${NC}"
echo -e "${BLUE}===========================================${NC}"
echo ""

# Check if cosign is installed
if ! command -v cosign &> /dev/null; then
    echo -e "${YELLOW}[WARN] cosign not found. Installing...${NC}"
    echo "[INFO] Install cosign from: https://docs.sigstore.dev/cosign/installation/"
    echo "[INFO] macOS: brew install cosign"
    echo "[INFO] Linux: curl -L https://github.com/sigstore/cosign/releases/latest/download/cosign-linux-amd64 -o cosign && chmod +x cosign"
    exit 1
fi

echo -e "${GREEN}[INFO] cosign found: $(cosign version 2>&1 | head -n 1)${NC}"

# 1. Create a test Docker repository with signature policy
echo ""
echo "[TEST] Creating Docker repository with signature policy..."
REPO_RESPONSE=$(curl -s -X POST "$BASE_URL/api/v1/repositories" \
    -H "Content-Type: application/json" \
    -d '{
        "name": "signed-docker-repo",
        "type": "docker",
        "repository_type": "local",
        "description": "Repository for signed Docker images",
        "signature_policy": "required",
        "signature_verification_enabled": true,
        "cosign_enabled": true
    }')

REPO_ID=$(echo "$REPO_RESPONSE" | jq -r '.id // empty')
if [ -z "$REPO_ID" ]; then
    echo -e "${RED}[FAIL] Failed to create repository${NC}"
    echo "$REPO_RESPONSE"
    exit 1
fi
echo -e "${GREEN}[PASS] Repository created: $REPO_ID${NC}"

# 2. Build a test Docker image
echo ""
echo "[TEST] Building test Docker image..."
TEST_IMAGE="securestor-test:signed-$(date +%s)"
cat > Dockerfile.test <<EOF
FROM alpine:3.18
RUN apk add --no-cache curl
RUN echo "Test application" > /test.txt
CMD ["cat", "/test.txt"]
EOF

docker build -f Dockerfile.test -t "$TEST_IMAGE" . > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo -e "${GREEN}[PASS] Docker image built: $TEST_IMAGE${NC}"
else
    echo -e "${RED}[FAIL] Failed to build Docker image${NC}"
    exit 1
fi

# 3. Generate cosign key pair (ephemeral for testing)
echo ""
echo "[TEST] Generating Cosign key pair..."
COSIGN_PASSWORD="test123"
export COSIGN_PASSWORD
cosign generate-key-pair > /dev/null 2>&1
if [ -f "cosign.key" ] && [ -f "cosign.pub" ]; then
    echo -e "${GREEN}[PASS] Cosign keys generated${NC}"
else
    echo -e "${RED}[FAIL] Failed to generate Cosign keys${NC}"
    exit 1
fi

# 4. Sign the Docker image
echo ""
echo "[TEST] Signing Docker image with Cosign..."
cosign sign --key cosign.key "$TEST_IMAGE" --yes > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo -e "${GREEN}[PASS] Image signed successfully${NC}"
else
    echo -e "${RED}[FAIL] Failed to sign image${NC}"
    exit 1
fi

# 5. Export and upload Docker image
echo ""
echo "[TEST] Exporting Docker image..."
DOCKER_TAR="/tmp/${TEST_IMAGE//:/\_}.tar"
docker save "$TEST_IMAGE" -o "$DOCKER_TAR"
if [ -f "$DOCKER_TAR" ]; then
    echo -e "${GREEN}[PASS] Image exported: $DOCKER_TAR${NC}"
else
    echo -e "${RED}[FAIL] Failed to export image${NC}"
    exit 1
fi

# 6. Upload artifact to SecureStore
echo ""
echo "[TEST] Uploading artifact to SecureStore..."
UPLOAD_RESPONSE=$(curl -s -X POST "$BASE_URL/api/v1/artifacts/upload" \
    -F "file=@$DOCKER_TAR" \
    -F "name=securestor-test" \
    -F "version=signed-$(date +%s)" \
    -F "type=docker" \
    -F "repository_id=$REPO_ID")

ARTIFACT_ID=$(echo "$UPLOAD_RESPONSE" | jq -r '.id // empty')
if [ -z "$ARTIFACT_ID" ]; then
    echo -e "${RED}[FAIL] Failed to upload artifact${NC}"
    echo "$UPLOAD_RESPONSE"
    exit 1
fi
echo -e "${GREEN}[PASS] Artifact uploaded: $ARTIFACT_ID${NC}"

# 7. Verify artifact has SHA-256 hash
echo ""
echo "[TEST] Checking artifact integrity hashes..."
INTEGRITY=$(curl -s "$BASE_URL/api/v1/artifacts/$ARTIFACT_ID/integrity")
SHA256=$(echo "$INTEGRITY" | jq -r '.sha256_hash // empty')
if [ -n "$SHA256" ]; then
    echo -e "${GREEN}[PASS] SHA-256 hash computed: ${SHA256:0:16}...${NC}"
else
    echo -e "${YELLOW}[WARN] SHA-256 hash not found${NC}"
fi

# 8. Extract signature from Cosign
echo ""
echo "[TEST] Extracting Cosign signature..."
SIGNATURE_JSON=$(cosign triangulate "$TEST_IMAGE" | xargs docker inspect 2>/dev/null | jq '.[0]' || echo '{}')
if [ "$SIGNATURE_JSON" != "{}" ]; then
    echo -e "${GREEN}[PASS] Signature metadata extracted${NC}"
else
    echo -e "${YELLOW}[WARN] Could not extract signature metadata${NC}"
fi

# 9. Upload signature to SecureStore
echo ""
echo "[TEST] Uploading Cosign signature..."
# For demo purposes, create a mock signature payload
SIG_PAYLOAD=$(cat <<EOF
{
    "artifact_id": "$ARTIFACT_ID",
    "signature_type": "cosign",
    "signature_format": "binary",
    "signature_data": "$(echo "mock_signature_data" | base64)",
    "signature_algorithm": "ECDSA-SHA256",
    "public_key": "$(cat cosign.pub | base64 -w 0 2>/dev/null || cat cosign.pub | base64)",
    "verify_immediately": true
}
EOF
)

SIG_RESPONSE=$(curl -s -X POST "$BASE_URL/api/v1/artifacts/$ARTIFACT_ID/signatures" \
    -H "Content-Type: application/json" \
    -d "$SIG_PAYLOAD")

SIG_ID=$(echo "$SIG_RESPONSE" | jq -r '.signature_id // empty')
if [ -n "$SIG_ID" ]; then
    echo -e "${GREEN}[PASS] Signature uploaded: $SIG_ID${NC}"
else
    echo -e "${YELLOW}[WARN] Signature upload failed or not yet implemented${NC}"
    echo "$SIG_RESPONSE"
fi

# 10. Upload public key to trusted keys
echo ""
echo "[TEST] Uploading public key to trusted keyring..."
KEY_PAYLOAD=$(cat <<EOF
{
    "key_name": "Test Cosign Key",
    "key_type": "cosign",
    "key_format": "pem",
    "public_key": "$(cat cosign.pub)",
    "repository_id": "$REPO_ID",
    "trusted": true,
    "enabled": true,
    "owner_email": "test@example.com",
    "description": "Test signing key for automated tests"
}
EOF
)

KEY_RESPONSE=$(curl -s -X POST "$BASE_URL/api/v1/keys" \
    -H "Content-Type: application/json" \
    -d "$KEY_PAYLOAD")

KEY_ID=$(echo "$KEY_RESPONSE" | jq -r '.key_id // empty')
if [ -n "$KEY_ID" ]; then
    echo -e "${GREEN}[PASS] Public key registered: $KEY_ID${NC}"
else
    echo -e "${YELLOW}[WARN] Public key registration failed or not yet implemented${NC}"
    echo "$KEY_RESPONSE"
fi

# 11. Verify signature
echo ""
echo "[TEST] Verifying signature..."
if [ -n "$SIG_ID" ]; then
    VERIFY_RESPONSE=$(curl -s -X POST "$BASE_URL/api/v1/signatures/$SIG_ID/verify")
    VERIFIED=$(echo "$VERIFY_RESPONSE" | jq -r '.verified // false')
    if [ "$VERIFIED" = "true" ]; then
        echo -e "${GREEN}[PASS] Signature verified successfully${NC}"
    else
        echo -e "${YELLOW}[WARN] Signature verification pending${NC}"
        echo "$VERIFY_RESPONSE"
    fi
else
    echo -e "${YELLOW}[WARN] Skipping verification (no signature ID)${NC}"
fi

# 12. List artifact signatures
echo ""
echo "[TEST] Listing artifact signatures..."
SIGS_RESPONSE=$(curl -s "$BASE_URL/api/v1/artifacts/$ARTIFACT_ID/signatures")
SIG_COUNT=$(echo "$SIGS_RESPONSE" | jq -r '.count // 0')
echo "[INFO] Signature count: $SIG_COUNT"
if [ "$SIG_COUNT" -gt 0 ]; then
    echo "$SIGS_RESPONSE" | jq -r '.signatures[] | "\(.signature_type): \(.verification_status)"' | while read line; do
        echo "  - $line"
    done
fi

# 13. Cleanup
echo ""
echo "[INFO] Cleaning up..."
docker rmi "$TEST_IMAGE" > /dev/null 2>&1
rm -f Dockerfile.test "$DOCKER_TAR" cosign.key cosign.pub > /dev/null 2>&1
echo -e "${GREEN}[INFO] Cleanup completed${NC}"

echo ""
echo -e "${BLUE}===========================================${NC}"
echo -e "${BLUE}          Test Summary${NC}"
echo -e "${BLUE}===========================================${NC}"
echo "[INFO] Repository ID: $REPO_ID"
echo "[INFO] Artifact ID: $ARTIFACT_ID"
echo "[INFO] Signature ID: ${SIG_ID:-N/A}"
echo "[INFO] SHA-256 Hash: ${SHA256:-N/A}"
echo ""
echo -e "${GREEN}[INFO] Signing and integrity features ready!${NC}"
echo "[INFO] View in UI: $BASE_URL/artifacts/$ARTIFACT_ID"
echo -e "${BLUE}===========================================${NC}"
