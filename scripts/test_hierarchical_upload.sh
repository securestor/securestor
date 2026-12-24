#!/bin/bash

# Test script for hierarchical storage path implementation

BASE_URL="http://localhost:8080/api/v1"
TENANT_ID="123e4567-e89b-12d3-a456-426614174000"
REPO_ID="223e4567-e89b-12d3-a456-426614174000"

# Create test file
echo "Creating test artifact..."
echo "This is a test Maven artifact" > /tmp/test-app-1.0.0.jar

# Upload artifact
echo "Uploading artifact to secure storage..."
curl -X POST \
  -H "Content-Type: multipart/form-data" \
  -F "file=@/tmp/test-app-1.0.0.jar" \
  -F "name=test-app" \
  -F "version=1.0.0" \
  -F "repository_id=$REPO_ID" \
  "$BASE_URL/artifacts/upload" \
  -w "\nHTTP Status: %{http_code}\n"

echo ""
echo "Testing hierarchical storage structure..."
echo "Expected path: /data/$TENANT_ID/$REPO_ID/<artifact_id>/"

# Check storage
docker exec securestor-api-1 ls -la /app/storage/data/ 2>/dev/null || echo "Storage path not accessible yet"
