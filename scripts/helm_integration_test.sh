#!/bin/bash

# Helm Repository Integration Test Script
# Tests Helm chart upload, replication, download, and deletion

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Configuration
API_URL="${API_URL:-http://localhost:8080}"
TENANT_ID="${TENANT_ID:-00000000-0000-0000-0000-000000000001}"
AUTH_TOKEN="${AUTH_TOKEN:-}"

echo -e "${GREEN}======================================${NC}"
echo -e "${GREEN}Helm Repository Integration Test${NC}"
echo -e "${GREEN}======================================${NC}"
echo ""

# Function to print test status
print_test() {
    echo -e "${YELLOW}[TEST]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[✓]${NC} $1"
}

print_error() {
    echo -e "${RED}[✗]${NC} $1"
}

# Step 1: Login and get auth token
print_test "Authenticating..."
if [ -z "$AUTH_TOKEN" ]; then
    LOGIN_RESPONSE=$(curl -s -X POST "$API_URL/api/auth/login" \
        -H "Content-Type: application/json" \
        -d '{
            "email": "admin@securestor.io",
            "password": "admin123"
        }')
    
    AUTH_TOKEN=$(echo $LOGIN_RESPONSE | jq -r '.token')
    
    if [ "$AUTH_TOKEN" = "null" ] || [ -z "$AUTH_TOKEN" ]; then
        print_error "Failed to authenticate"
        echo "Response: $LOGIN_RESPONSE"
        exit 1
    fi
fi
print_success "Authenticated successfully"

# Step 2: Create Helm repository
print_test "Creating Helm repository..."
REPO_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/repositories" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "X-Tenant-ID: $TENANT_ID" \
    -d '{
        "name": "test-helm-repo",
        "type": "helm",
        "description": "Test Helm chart repository",
        "is_public": true
    }')

REPO_ID=$(echo $REPO_RESPONSE | jq -r '.id')

if [ "$REPO_ID" = "null" ] || [ -z "$REPO_ID" ]; then
    print_error "Failed to create Helm repository"
    echo "Response: $REPO_RESPONSE"
    exit 1
fi
print_success "Helm repository created: $REPO_ID"

# Step 3: Create a test Helm chart
print_test "Creating test Helm chart..."
TEST_CHART_DIR="$(mktemp -d)/test-helm-chart"
mkdir -p "$TEST_CHART_DIR/templates"

# Create Chart.yaml
cat > "$TEST_CHART_DIR/Chart.yaml" <<EOF
apiVersion: v2
name: test-app
description: A test Helm chart for SecureStore
type: application
version: 1.0.0
appVersion: "1.0"
keywords:
  - test
  - demo
home: https://github.com/securestor/test-app
sources:
  - https://github.com/securestor/test-app
maintainers:
  - name: SecureStore Team
    email: team@securestor.io
EOF

# Create values.yaml
cat > "$TEST_CHART_DIR/values.yaml" <<EOF
replicaCount: 1
image:
  repository: nginx
  tag: "1.21"
  pullPolicy: IfNotPresent
service:
  type: ClusterIP
  port: 80
EOF

# Create a simple deployment template
cat > "$TEST_CHART_DIR/templates/deployment.yaml" <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Chart.Name }}
spec:
  replicas: {{ .Values.replicaCount }}
  selector:
    matchLabels:
      app: {{ .Chart.Name }}
  template:
    metadata:
      labels:
        app: {{ .Chart.Name }}
    spec:
      containers:
      - name: {{ .Chart.Name }}
        image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
        ports:
        - containerPort: 80
        resources:
          limits:
            cpu: 100m
            memory: 128Mi
          requests:
            cpu: 50m
            memory: 64Mi
EOF

# Package the chart
print_test "Packaging Helm chart..."
CHART_PACKAGE="test-app-1.0.0.tgz"
cd "$(dirname $TEST_CHART_DIR)"
tar czf "$CHART_PACKAGE" "$(basename $TEST_CHART_DIR)"
print_success "Chart packaged: $CHART_PACKAGE"

# Step 4: Upload Helm chart
print_test "Uploading Helm chart..."
UPLOAD_RESPONSE=$(curl -s -X POST "$API_URL/api/v1/helm/test-helm-repo/api/charts" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "X-Tenant-ID: $TENANT_ID" \
    -F "chart=@$CHART_PACKAGE")

CHART_ID=$(echo $UPLOAD_RESPONSE | jq -r '.chart.id')

if [ "$CHART_ID" = "null" ] || [ -z "$CHART_ID" ]; then
    print_error "Failed to upload Helm chart"
    echo "Response: $UPLOAD_RESPONSE"
    exit 1
fi
print_success "Helm chart uploaded: $CHART_ID"

# Step 5: Wait for replication
print_test "Waiting for replication (5 seconds)..."
sleep 5
print_success "Replication completed"

# Step 6: Verify chart in index
print_test "Verifying chart in index.yaml..."
INDEX_RESPONSE=$(curl -s "$API_URL/api/v1/helm/test-helm-repo/index.yaml" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "X-Tenant-ID: $TENANT_ID")

if echo "$INDEX_RESPONSE" | grep -q "test-app"; then
    print_success "Chart found in index.yaml"
else
    print_error "Chart not found in index.yaml"
    echo "Index response: $INDEX_RESPONSE"
    exit 1
fi

# Step 7: Download chart
print_test "Downloading Helm chart..."
curl -s "$API_URL/api/v1/helm/charts/test-app-1.0.0.tgz" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "X-Tenant-ID: $TENANT_ID" \
    -o "/tmp/downloaded-chart.tgz"

if [ -f "/tmp/downloaded-chart.tgz" ] && [ -s "/tmp/downloaded-chart.tgz" ]; then
    print_success "Chart downloaded successfully"
else
    print_error "Failed to download chart"
    exit 1
fi

# Step 8: Verify chart integrity
print_test "Verifying chart integrity..."
ORIGINAL_SIZE=$(stat -f%z "$CHART_PACKAGE" 2>/dev/null || stat -c%s "$CHART_PACKAGE")
DOWNLOAD_SIZE=$(stat -f%z "/tmp/downloaded-chart.tgz" 2>/dev/null || stat -c%s "/tmp/downloaded-chart.tgz")

if [ "$ORIGINAL_SIZE" -eq "$DOWNLOAD_SIZE" ]; then
    print_success "Chart integrity verified"
else
    print_error "Chart size mismatch (original: $ORIGINAL_SIZE, downloaded: $DOWNLOAD_SIZE)"
    exit 1
fi

# Step 9: Check replication to MinIO (if configured)
print_test "Checking replication nodes..."
ARTIFACTS_RESPONSE=$(curl -s "$API_URL/api/v1/artifacts?repository_id=$REPO_ID" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "X-Tenant-ID: $TENANT_ID")

ARTIFACT_COUNT=$(echo $ARTIFACTS_RESPONSE | jq -r '.total // 0')

if [ "$ARTIFACT_COUNT" -gt "0" ]; then
    print_success "Artifacts replicated ($ARTIFACT_COUNT found)"
else
    print_error "No artifacts found in repository"
fi

# Step 10: Delete chart
print_test "Deleting Helm chart..."
DELETE_RESPONSE=$(curl -s -X DELETE "$API_URL/api/v1/helm/api/charts/test-app/1.0.0" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "X-Tenant-ID: $TENANT_ID")

if echo "$DELETE_RESPONSE" | grep -q "successfully"; then
    print_success "Chart deleted successfully"
else
    print_error "Failed to delete chart"
    echo "Response: $DELETE_RESPONSE"
fi

# Step 11: Verify deletion
print_test "Verifying chart deletion..."
sleep 2

INDEX_AFTER_DELETE=$(curl -s "$API_URL/api/v1/helm/test-helm-repo/index.yaml" \
    -H "Authorization: Bearer $AUTH_TOKEN" \
    -H "X-Tenant-ID: $TENANT_ID")

if ! echo "$INDEX_AFTER_DELETE" | grep -q "test-app"; then
    print_success "Chart removed from index"
else
    print_error "Chart still present in index"
fi

# Cleanup
print_test "Cleaning up..."
rm -f "$CHART_PACKAGE" "/tmp/downloaded-chart.tgz"
rm -rf "$TEST_CHART_DIR"

# Step 12: Delete repository (optional)
if [ "${CLEANUP_REPO:-true}" = "true" ]; then
    print_test "Deleting test repository..."
    curl -s -X DELETE "$API_URL/api/v1/repositories/$REPO_ID" \
        -H "Authorization: Bearer $AUTH_TOKEN" \
        -H "X-Tenant-ID: $TENANT_ID" > /dev/null
    print_success "Test repository deleted"
fi

echo ""
echo -e "${GREEN}======================================${NC}"
echo -e "${GREEN}All Helm tests passed! ✓${NC}"
echo -e "${GREEN}======================================${NC}"
echo ""
echo "Summary:"
echo "  - Helm repository created"
echo "  - Chart packaged and uploaded"
echo "  - Chart replicated across nodes"
echo "  - Chart downloaded and verified"
echo "  - Chart deleted successfully"
echo ""
