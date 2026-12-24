#!/bin/bash

# Test Docker deployment workflow for SecureStore
echo "Testing Docker deployment workflow..."

# Configuration
BASE_URL="http://localhost:8080"
API_URL="$BASE_URL/api/v1"
DOCKER_REGISTRY_URL="$BASE_URL/v2"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Function to check if server is running
check_server() {
    print_status "Checking if SecureStore server is running..."
    if ! curl -s "$API_URL/health" > /dev/null; then
        print_error "SecureStore server is not running at $BASE_URL"
        print_error "Please start the server with: ./bin/server"
        exit 1
    fi
    print_status "Server is running ✓"
}

# Function to create a Docker repository
create_docker_repository() {
    print_status "Creating Docker repository..."
    
    # Check if repository already exists
    # API returns direct array of repositories
    EXISTING_REPO=$(curl -s "$API_URL/repositories" | jq -r '.[] | select(.name=="docker-test") | .id' 2>/dev/null)
    if [ "$EXISTING_REPO" != "null" ] && [ -n "$EXISTING_REPO" ]; then
        print_status "Docker repository already exists with ID: $EXISTING_REPO"
        REPO_ID="$EXISTING_REPO"
        return
    fi
    
    REPO_DATA='{
        "name": "docker-test",
        "type": "docker",
        "repository_type": "local",
        "description": "Test Docker repository for OCI spec testing",
        "public_access": true,
        "enable_indexing": true
    }'
    
    REPO_RESPONSE=$(curl -s -X POST \
        -H "Content-Type: application/json" \
        -d "$REPO_DATA" \
        "$API_URL/repositories")
    
    if echo "$REPO_RESPONSE" | grep -q "error"; then
        print_warning "Repository creation failed"
        echo "Response: $REPO_RESPONSE"
        
        # Try to get existing repository ID again
        REPO_ID=$(curl -s "$API_URL/repositories" | jq -r '.[] | select(.name=="docker-test") | .id' 2>/dev/null)
        if [ "$REPO_ID" = "null" ] || [ -z "$REPO_ID" ]; then
            print_error "Failed to get repository ID after creation attempt"
            exit 1
        fi
        print_status "Using existing repository with ID: $REPO_ID"
    else
        print_status "Docker repository created ✓"
        # API returns {message, repository: {id, ...}}
        REPO_ID=$(echo "$REPO_RESPONSE" | jq -r '.repository.id' 2>/dev/null)
        if [ "$REPO_ID" = "null" ] || [ -z "$REPO_ID" ]; then
            # Fallback: fetch from list
            REPO_ID=$(curl -s "$API_URL/repositories" | jq -r '.[] | select(.name=="docker-test") | .id' 2>/dev/null)
        fi
    fi
    
    if [ "$REPO_ID" = "null" ] || [ -z "$REPO_ID" ]; then
        print_error "Failed to get repository ID"
        exit 1
    fi
    
    print_status "Repository ID: $REPO_ID"
}

# Function to create a sample Docker manifest
create_sample_manifest() {
    print_status "Creating sample Docker manifest..."
    
    cat > /tmp/sample-manifest.json << 'EOF'
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
  "config": {
    "mediaType": "application/vnd.docker.container.image.v1+json",
    "size": 1234,
    "digest": "sha256:abc123def456ghi789jkl012mno345pqr678stu901vwx234yzabcdef0123456"
  },
  "layers": [
    {
      "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
      "size": 5678,
      "digest": "sha256:def456ghi789jkl012mno345pqr678stu901vwx234yzabcdef0123456abc123"
    },
    {
      "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
      "size": 9012,
      "digest": "sha256:ghi789jkl012mno345pqr678stu901vwx234yzabcdef0123456abc123def456"
    }
  ]
}
EOF
    
    print_status "Sample manifest created at /tmp/sample-manifest.json"
}

# Function to test Docker manifest upload via API
test_manifest_upload() {
    print_status "Testing Docker manifest upload via deployment API..."
    
    # Use timestamp to make version unique
    VERSION="v1.0.0-$(date +%s)"
    
    RESPONSE=$(curl -s -X POST \
        -F "file=@/tmp/sample-manifest.json" \
        -F "name=test-app" \
        -F "version=$VERSION" \
        -F "repository_id=$REPO_ID" \
        -F "artifact_type=manifest" \
        -F "description=Test Docker manifest upload" \
        -F "tags=[\"test\", \"demo\"]" \
        "$API_URL/artifacts/upload")
    
    if echo "$RESPONSE" | grep -q "error"; then
        print_error "Manifest upload failed"
        echo "Response: $RESPONSE"
        return 1
    else
        print_status "Manifest uploaded successfully ✓"
        echo "Response: $RESPONSE"
        
        # Extract artifact ID from response
        # Response should contain: {id, tenant_id, name, version, ...}
        ARTIFACT_ID=$(echo "$RESPONSE" | jq -r '.id' 2>/dev/null)
        if [ -z "$ARTIFACT_ID" ] || [ "$ARTIFACT_ID" = "null" ]; then
            print_warning "Could not extract artifact ID from response"
        else
            print_status "Artifact ID: $ARTIFACT_ID"
            
            # Also extract and validate tenant_id
            TENANT_ID=$(echo "$RESPONSE" | jq -r '.tenant_id' 2>/dev/null)
            if [ -n "$TENANT_ID" ] && [ "$TENANT_ID" != "null" ]; then
                print_status "Tenant ID: $TENANT_ID"
            fi
        fi
    fi
}

# Function to test Docker Registry v2 API
test_registry_api() {
    print_status "Testing Docker Registry v2 API..."
    
    # Test registry version endpoint
    print_status "Testing registry version endpoint..."
    VERSION_RESPONSE=$(curl -s "$DOCKER_REGISTRY_URL/")
    if echo "$VERSION_RESPONSE" | grep -q "SecureStore"; then
        print_status "Registry version endpoint working ✓"
    else
        print_warning "Registry version endpoint response: $VERSION_RESPONSE"
    fi
    
    # Test manifest retrieval
    print_status "Testing manifest retrieval..."
    MANIFEST_RESPONSE=$(curl -s \
        -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
        "$DOCKER_REGISTRY_URL/test-app/manifests/v1.0.0")
    
    if echo "$MANIFEST_RESPONSE" | grep -q "schemaVersion"; then
        print_status "Manifest retrieval working ✓"
    else
        print_warning "Manifest retrieval response: $MANIFEST_RESPONSE"
    fi
    
    # Test tags listing
    print_status "Testing tags listing..."
    TAGS_RESPONSE=$(curl -s "$DOCKER_REGISTRY_URL/test-app/tags/list")
    if echo "$TAGS_RESPONSE" | grep -q "v1.0.0"; then
        print_status "Tags listing working ✓"
    else
        print_warning "Tags listing response: $TAGS_RESPONSE"
    fi
}

# Function to test blob upload (sample)
test_blob_upload() {
    print_status "Testing blob upload..."
    
    # Create a sample blob file
    echo "This is a test blob content for Docker layer testing" > /tmp/test-blob.txt
    
    # Calculate digest
    BLOB_DIGEST="sha256:$(sha256sum /tmp/test-blob.txt | cut -d' ' -f1)"
    print_status "Calculated blob digest: $BLOB_DIGEST"
    
    # Upload blob via deployment API
    BLOB_RESPONSE=$(curl -s -X POST \
        -F "file=@/tmp/test-blob.txt" \
        -F "name=test-app" \
        -F "version=blob-layer" \
        -F "repository_id=$REPO_ID" \
        -F "artifact_type=blob" \
        -F "digest=$BLOB_DIGEST" \
        "$API_URL/artifacts/upload")
    
    if echo "$BLOB_RESPONSE" | grep -q "error"; then
        print_warning "Blob upload failed (this might be expected)"
        echo "Response: $BLOB_RESPONSE"
    else
        print_status "Blob uploaded successfully ✓"
    fi
}

# Function to test Docker client compatibility (if Docker is available)
test_docker_client() {
    if command -v docker > /dev/null; then
        print_status "Testing Docker client compatibility..."
        
        # Try to ping the registry
        if docker version > /dev/null 2>&1; then
            print_status "Docker client is available"
            
            # Note: Full Docker client testing would require proper authentication
            # and a complete OCI-compliant registry implementation
            print_warning "Full Docker client testing requires authentication setup"
            print_warning "You can test manually with: docker pull localhost:8080/test-app:v1.0.0"
        else
            print_warning "Docker client not available or not running"
        fi
    else
        print_warning "Docker not installed, skipping client compatibility tests"
    fi
}

# Function to verify storage structure
verify_storage() {
    print_status "Verifying storage structure..."
    
    STORAGE_PATH="./data/docker"
    if [ -d "$STORAGE_PATH" ]; then
        print_status "Docker storage directory exists ✓"
        
        # Check for OCI structure
        if [ -d "$STORAGE_PATH/v2" ]; then
            print_status "OCI v2 structure exists ✓"
            
            # List some contents
            if [ -d "$STORAGE_PATH/v2/test-app" ]; then
                print_status "Test app directory created ✓"
                find "$STORAGE_PATH/v2/test-app" -type f 2>/dev/null | head -5 || true
            fi
        else
            print_warning "OCI v2 structure not found"
        fi
    else
        print_warning "Docker storage directory not found at $STORAGE_PATH"
    fi
}

# Function to clean up test data
cleanup() {
    print_status "Cleaning up test data..."
    
    # Remove temporary files
    rm -f /tmp/sample-manifest.json
    rm -f /tmp/test-blob.txt
    
    print_status "Cleanup completed"
}

# Main test execution
main() {
    echo "=========================================="
    echo "   SecureStore Docker Integration Test   "
    echo "=========================================="
    echo
    
    # Check dependencies
    if ! command -v curl > /dev/null; then
        print_error "curl is required for this test"
        exit 1
    fi
    
    if ! command -v jq > /dev/null; then
        print_error "jq is required for this test"
        exit 1
    fi
    
    # Run tests
    check_server
    create_docker_repository
    create_sample_manifest
    test_manifest_upload
    test_registry_api
    test_blob_upload
    test_docker_client
    verify_storage
    
    echo
    print_status "Docker integration test completed!"
    print_status "Check the SecureStore UI at $BASE_URL to see uploaded artifacts"
    
    # Cleanup
    cleanup
}

# Handle script interruption
trap cleanup EXIT

# Run main function
main "$@"