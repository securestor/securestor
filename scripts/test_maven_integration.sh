#!/bin/bash

# Maven Repository Integration Test Script
# This script tests the SecureStor Maven repository functionality

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
API_BASE_URL="${API_BASE_URL:-http://localhost:8080/api/v1}"
MAVEN_BASE_URL="${API_BASE_URL}/maven"
MAVEN2_BASE_URL="${API_BASE_URL}/maven2"
TEST_DIR="./test_maven_artifacts"
TEMP_DIR="./temp_maven_test"

# Test artifact details
GROUP_ID="com.example.test"
ARTIFACT_ID="test-library"
VERSION_1="1.0.0"
VERSION_2="1.0.1"
VERSION_SNAPSHOT="1.1.0-SNAPSHOT"

# Counter for tests
TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

# Helper functions
print_header() {
    echo -e "\n${BLUE}========================================${NC}"
    echo -e "${BLUE}$1${NC}"
    echo -e "${BLUE}========================================${NC}\n"
}

print_test() {
    echo -e "${YELLOW}TEST: $1${NC}"
    TESTS_RUN=$((TESTS_RUN + 1))
}

print_success() {
    echo -e "${GREEN}✓ PASS: $1${NC}"
    TESTS_PASSED=$((TESTS_PASSED + 1))
}

print_error() {
    echo -e "${RED}✗ FAIL: $1${NC}"
    TESTS_FAILED=$((TESTS_FAILED + 1))
}

print_info() {
    echo -e "${BLUE}ℹ INFO: $1${NC}"
}

# Check if server is running
check_server() {
    print_header "Checking Server Status"
    print_test "Server health check"
    
    if curl -s -f "${API_BASE_URL}/health" > /dev/null 2>&1; then
        print_success "Server is running and healthy"
        return 0
    else
        print_error "Server is not running or not responding"
        echo "Please start the server with: docker-compose up"
        exit 1
    fi
}

# Create test artifacts
create_test_artifacts() {
    print_header "Creating Test Artifacts"
    
    # Create test directory
    mkdir -p "${TEST_DIR}"
    mkdir -p "${TEMP_DIR}"
    
    print_info "Creating test JAR files..."
    
    # Create a simple test JAR (Version 1.0.0)
    echo "Test content for ${ARTIFACT_ID} ${VERSION_1}" > "${TEMP_DIR}/test.txt"
    cd "${TEMP_DIR}"
    jar cf "${TEST_DIR}/${ARTIFACT_ID}-${VERSION_1}.jar" test.txt 2>/dev/null || {
        # If jar command doesn't exist, create a dummy JAR (ZIP file)
        echo "PK" > "${TEST_DIR}/${ARTIFACT_ID}-${VERSION_1}.jar"
    }
    cd - > /dev/null
    
    # Create version 1.0.1
    echo "Test content for ${ARTIFACT_ID} ${VERSION_2}" > "${TEMP_DIR}/test.txt"
    cd "${TEMP_DIR}"
    jar cf "${TEST_DIR}/${ARTIFACT_ID}-${VERSION_2}.jar" test.txt 2>/dev/null || {
        echo "PK" > "${TEST_DIR}/${ARTIFACT_ID}-${VERSION_2}.jar"
    }
    cd - > /dev/null
    
    # Create snapshot version
    echo "Test content for ${ARTIFACT_ID} ${VERSION_SNAPSHOT}" > "${TEMP_DIR}/test.txt"
    cd "${TEMP_DIR}"
    jar cf "${TEST_DIR}/${ARTIFACT_ID}-${VERSION_SNAPSHOT}.jar" test.txt 2>/dev/null || {
        echo "PK" > "${TEST_DIR}/${ARTIFACT_ID}-${VERSION_SNAPSHOT}.jar"
    }
    cd - > /dev/null
    
    # Create POM files
    create_pom_file "${VERSION_1}" "${TEST_DIR}/${ARTIFACT_ID}-${VERSION_1}.pom"
    create_pom_file "${VERSION_2}" "${TEST_DIR}/${ARTIFACT_ID}-${VERSION_2}.pom"
    create_pom_file "${VERSION_SNAPSHOT}" "${TEST_DIR}/${ARTIFACT_ID}-${VERSION_SNAPSHOT}.pom"
    
    print_success "Test artifacts created successfully"
}

# Create POM file
create_pom_file() {
    local version=$1
    local output_file=$2
    
    cat > "${output_file}" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 
         http://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>
    
    <groupId>${GROUP_ID}</groupId>
    <artifactId>${ARTIFACT_ID}</artifactId>
    <version>${version}</version>
    <packaging>jar</packaging>
    
    <name>Test Library</name>
    <description>Test library for SecureStor Maven integration</description>
    <url>https://github.com/example/test-library</url>
    
    <licenses>
        <license>
            <name>Apache License, Version 2.0</name>
            <url>http://www.apache.org/licenses/LICENSE-2.0.txt</url>
        </license>
    </licenses>
    
    <developers>
        <developer>
            <name>Test Developer</name>
            <email>test@example.com</email>
        </developer>
    </developers>
    
    <dependencies>
        <dependency>
            <groupId>junit</groupId>
            <artifactId>junit</artifactId>
            <version>4.13.2</version>
            <scope>test</scope>
        </dependency>
    </dependencies>
</project>
EOF
}

# Convert groupId to path
group_to_path() {
    echo "$1" | tr '.' '/'
}

# Test 1: Deploy artifact
test_deploy_artifact() {
    print_header "Test 1: Deploy Artifacts"
    
    local group_path=$(group_to_path "${GROUP_ID}")
    
    # Deploy version 1.0.0
    print_test "Deploy JAR ${VERSION_1}"
    local jar_path="${group_path}/${ARTIFACT_ID}/${VERSION_1}/${ARTIFACT_ID}-${VERSION_1}.jar"
    if curl -s -X PUT \
        --data-binary "@${TEST_DIR}/${ARTIFACT_ID}-${VERSION_1}.jar" \
        "${MAVEN2_BASE_URL}/${jar_path}" > /dev/null; then
        print_success "JAR ${VERSION_1} deployed successfully"
    else
        print_error "Failed to deploy JAR ${VERSION_1}"
    fi
    
    # Deploy POM 1.0.0
    print_test "Deploy POM ${VERSION_1}"
    local pom_path="${group_path}/${ARTIFACT_ID}/${VERSION_1}/${ARTIFACT_ID}-${VERSION_1}.pom"
    if curl -s -X PUT \
        --data-binary "@${TEST_DIR}/${ARTIFACT_ID}-${VERSION_1}.pom" \
        "${MAVEN2_BASE_URL}/${pom_path}" > /dev/null; then
        print_success "POM ${VERSION_1} deployed successfully"
    else
        print_error "Failed to deploy POM ${VERSION_1}"
    fi
    
    # Deploy version 1.0.1
    print_test "Deploy JAR ${VERSION_2}"
    jar_path="${group_path}/${ARTIFACT_ID}/${VERSION_2}/${ARTIFACT_ID}-${VERSION_2}.jar"
    if curl -s -X PUT \
        --data-binary "@${TEST_DIR}/${ARTIFACT_ID}-${VERSION_2}.jar" \
        "${MAVEN2_BASE_URL}/${jar_path}" > /dev/null; then
        print_success "JAR ${VERSION_2} deployed successfully"
    else
        print_error "Failed to deploy JAR ${VERSION_2}"
    fi
    
    # Deploy POM 1.0.1
    print_test "Deploy POM ${VERSION_2}"
    pom_path="${group_path}/${ARTIFACT_ID}/${VERSION_2}/${ARTIFACT_ID}-${VERSION_2}.pom"
    if curl -s -X PUT \
        --data-binary "@${TEST_DIR}/${ARTIFACT_ID}-${VERSION_2}.pom" \
        "${MAVEN2_BASE_URL}/${pom_path}" > /dev/null; then
        print_success "POM ${VERSION_2} deployed successfully"
    else
        print_error "Failed to deploy POM ${VERSION_2}"
    fi
    
    # Deploy snapshot version
    print_test "Deploy SNAPSHOT JAR ${VERSION_SNAPSHOT}"
    jar_path="${group_path}/${ARTIFACT_ID}/${VERSION_SNAPSHOT}/${ARTIFACT_ID}-${VERSION_SNAPSHOT}.jar"
    if curl -s -X PUT \
        --data-binary "@${TEST_DIR}/${ARTIFACT_ID}-${VERSION_SNAPSHOT}.jar" \
        "${MAVEN2_BASE_URL}/${jar_path}" > /dev/null; then
        print_success "SNAPSHOT JAR deployed successfully"
    else
        print_error "Failed to deploy SNAPSHOT JAR"
    fi
    
    # Deploy snapshot POM
    print_test "Deploy SNAPSHOT POM ${VERSION_SNAPSHOT}"
    pom_path="${group_path}/${ARTIFACT_ID}/${VERSION_SNAPSHOT}/${ARTIFACT_ID}-${VERSION_SNAPSHOT}.pom"
    if curl -s -X PUT \
        --data-binary "@${TEST_DIR}/${ARTIFACT_ID}-${VERSION_SNAPSHOT}.pom" \
        "${MAVEN2_BASE_URL}/${pom_path}" > /dev/null; then
        print_success "SNAPSHOT POM deployed successfully"
    else
        print_error "Failed to deploy SNAPSHOT POM"
    fi
    
    sleep 1  # Give server time to process
}

# Test 2: Retrieve artifacts
test_retrieve_artifact() {
    print_header "Test 2: Retrieve Artifacts"
    
    local group_path=$(group_to_path "${GROUP_ID}")
    
    # Retrieve JAR
    print_test "Retrieve JAR ${VERSION_1}"
    local jar_path="${group_path}/${ARTIFACT_ID}/${VERSION_1}/${ARTIFACT_ID}-${VERSION_1}.jar"
    if curl -s -f -o "${TEMP_DIR}/downloaded.jar" "${MAVEN2_BASE_URL}/${jar_path}"; then
        print_success "JAR retrieved successfully"
    else
        print_error "Failed to retrieve JAR"
    fi
    
    # Retrieve POM
    print_test "Retrieve POM ${VERSION_1}"
    local pom_path="${group_path}/${ARTIFACT_ID}/${VERSION_1}/${ARTIFACT_ID}-${VERSION_1}.pom"
    if curl -s -f -o "${TEMP_DIR}/downloaded.pom" "${MAVEN2_BASE_URL}/${pom_path}"; then
        print_success "POM retrieved successfully"
    else
        print_error "Failed to retrieve POM"
    fi
    
    # Check checksums
    print_test "Retrieve SHA1 checksum"
    if curl -s -f "${MAVEN2_BASE_URL}/${jar_path}.sha1" > /dev/null; then
        print_success "SHA1 checksum exists"
    else
        print_error "SHA1 checksum not found"
    fi
    
    print_test "Retrieve MD5 checksum"
    if curl -s -f "${MAVEN2_BASE_URL}/${jar_path}.md5" > /dev/null; then
        print_success "MD5 checksum exists"
    else
        print_error "MD5 checksum not found"
    fi
}

# Test 3: List versions
test_list_versions() {
    print_header "Test 3: List Versions"
    
    print_test "List versions for ${GROUP_ID}:${ARTIFACT_ID}"
    local response=$(curl -s "${MAVEN_BASE_URL}/${GROUP_ID}/${ARTIFACT_ID}/versions")
    
    if echo "$response" | grep -q "${VERSION_1}"; then
        print_success "Version ${VERSION_1} found in list"
    else
        print_error "Version ${VERSION_1} not found in list"
    fi
    
    if echo "$response" | grep -q "${VERSION_2}"; then
        print_success "Version ${VERSION_2} found in list"
    else
        print_error "Version ${VERSION_2} not found in list"
    fi
    
    if echo "$response" | grep -q "${VERSION_SNAPSHOT}"; then
        print_success "Version ${VERSION_SNAPSHOT} found in list"
    else
        print_error "Version ${VERSION_SNAPSHOT} not found in list"
    fi
    
    print_info "Response: $response"
}

# Test 4: Search artifacts
test_search_artifacts() {
    print_header "Test 4: Search Artifacts"
    
    print_test "Search for '${ARTIFACT_ID}'"
    local response=$(curl -s "${MAVEN_BASE_URL}/search?q=${ARTIFACT_ID}")
    
    if echo "$response" | grep -q "${ARTIFACT_ID}"; then
        print_success "Artifact found in search results"
    else
        print_error "Artifact not found in search results"
    fi
    
    if echo "$response" | grep -q "${GROUP_ID}"; then
        print_success "Group ID found in search results"
    else
        print_error "Group ID not found in search results"
    fi
    
    print_info "Search results: $response"
}

# Test 5: Get artifact info
test_get_artifact_info() {
    print_header "Test 5: Get Artifact Info"
    
    print_test "Get info for ${GROUP_ID}:${ARTIFACT_ID}:${VERSION_1}"
    local response=$(curl -s "${MAVEN_BASE_URL}/${GROUP_ID}/${ARTIFACT_ID}/${VERSION_1}/info")
    
    if echo "$response" | grep -q "${GROUP_ID}"; then
        print_success "Artifact info retrieved successfully"
    else
        print_error "Failed to retrieve artifact info"
    fi
    
    if echo "$response" | grep -q "Test Library"; then
        print_success "Artifact name found in metadata"
    else
        print_error "Artifact name not found in metadata"
    fi
    
    print_info "Artifact info: $response"
}

# Test 6: HEAD request
test_head_request() {
    print_header "Test 6: HEAD Request (Check Existence)"
    
    local group_path=$(group_to_path "${GROUP_ID}")
    local jar_path="${group_path}/${ARTIFACT_ID}/${VERSION_1}/${ARTIFACT_ID}-${VERSION_1}.jar"
    
    print_test "HEAD request for existing artifact"
    if curl -s -I "${MAVEN2_BASE_URL}/${jar_path}" | grep -q "200"; then
        print_success "Artifact exists (200 OK)"
    else
        print_error "Artifact existence check failed"
    fi
    
    print_test "HEAD request for non-existing artifact"
    if curl -s -I "${MAVEN2_BASE_URL}/com/nonexistent/artifact/1.0.0/artifact-1.0.0.jar" | grep -q "404"; then
        print_success "Non-existing artifact correctly returns 404"
    else
        print_error "Non-existing artifact check failed"
    fi
}

# Test 7: Delete artifact
test_delete_artifact() {
    print_header "Test 7: Delete Artifact"
    
    print_test "Delete artifact version ${VERSION_2}"
    local response=$(curl -s -X DELETE "${MAVEN_BASE_URL}/${GROUP_ID}/${ARTIFACT_ID}/${VERSION_2}")
    
    if echo "$response" | grep -q "deleted successfully"; then
        print_success "Artifact version ${VERSION_2} deleted successfully"
    else
        print_error "Failed to delete artifact version"
    fi
    
    # Verify deletion
    print_test "Verify deletion - artifact should not exist"
    local group_path=$(group_to_path "${GROUP_ID}")
    local jar_path="${group_path}/${ARTIFACT_ID}/${VERSION_2}/${ARTIFACT_ID}-${VERSION_2}.jar"
    
    if curl -s -I "${MAVEN2_BASE_URL}/${jar_path}" | grep -q "404"; then
        print_success "Artifact correctly returns 404 after deletion"
    else
        print_error "Artifact still exists after deletion"
    fi
}

# Test 8: Maven metadata
test_maven_metadata() {
    print_header "Test 8: Maven Metadata"
    
    local group_path=$(group_to_path "${GROUP_ID}")
    local metadata_path="${group_path}/${ARTIFACT_ID}/maven-metadata.xml"
    
    print_test "Retrieve maven-metadata.xml"
    local response=$(curl -s "${MAVEN2_BASE_URL}/${metadata_path}")
    
    if echo "$response" | grep -q "<metadata>"; then
        print_success "Maven metadata XML retrieved"
    else
        print_error "Failed to retrieve maven-metadata.xml"
    fi
    
    if echo "$response" | grep -q "${GROUP_ID}"; then
        print_success "Group ID found in metadata"
    else
        print_error "Group ID not found in metadata"
    fi
    
    if echo "$response" | grep -q "${ARTIFACT_ID}"; then
        print_success "Artifact ID found in metadata"
    else
        print_error "Artifact ID not found in metadata"
    fi
    
    print_info "Metadata: $response"
}

# Cleanup
cleanup() {
    print_header "Cleanup"
    
    print_info "Removing test artifacts..."
    rm -rf "${TEST_DIR}" "${TEMP_DIR}"
    
    # Optional: Clean up deployed artifacts
    if [ "${CLEANUP_DEPLOYED}" = "true" ]; then
        print_info "Cleaning up deployed artifacts..."
        curl -s -X DELETE "${MAVEN_BASE_URL}/${GROUP_ID}/${ARTIFACT_ID}/${VERSION_1}" > /dev/null 2>&1 || true
        curl -s -X DELETE "${MAVEN_BASE_URL}/${GROUP_ID}/${ARTIFACT_ID}/${VERSION_SNAPSHOT}" > /dev/null 2>&1 || true
    fi
    
    print_success "Cleanup completed"
}

# Print test summary
print_summary() {
    print_header "Test Summary"
    
    echo -e "Total tests run: ${TESTS_RUN}"
    echo -e "${GREEN}Tests passed: ${TESTS_PASSED}${NC}"
    echo -e "${RED}Tests failed: ${TESTS_FAILED}${NC}"
    
    if [ ${TESTS_FAILED} -eq 0 ]; then
        echo -e "\n${GREEN}✓ All tests passed!${NC}\n"
        return 0
    else
        echo -e "\n${RED}✗ Some tests failed!${NC}\n"
        return 1
    fi
}

# Main execution
main() {
    print_header "SecureStor Maven Integration Tests"
    
    # Check server
    check_server
    
    # Create test artifacts
    create_test_artifacts
    
    # Run tests
    test_deploy_artifact
    test_retrieve_artifact
    test_list_versions
    test_search_artifacts
    test_get_artifact_info
    test_head_request
    test_maven_metadata
    test_delete_artifact
    
    # Cleanup
    cleanup
    
    # Print summary
    print_summary
    
    exit $?
}

# Run main
main
