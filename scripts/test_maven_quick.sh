#!/bin/bash

# Quick Maven Test Script
# Simple script to quickly test Maven repository deployment

set -e

API_URL="${API_URL:-http://localhost:8080/api/v1/maven2}"
GROUP_ID="com.example.quicktest"
ARTIFACT_ID="quick-test"
VERSION="1.0.0"

echo "🚀 Quick Maven Test"
echo "==================="
echo ""

# Convert groupId to path
GROUP_PATH=$(echo "${GROUP_ID}" | tr '.' '/')

# Create a simple test file
echo "Creating test artifact..."
mkdir -p temp_test
echo "Test content" > temp_test/test.txt

# Create a mock JAR file (JAR files are just ZIP files with PK header)
# This works without needing Java installed
echo "Creating mock JAR file..."
cat > temp_test/test.jar << 'JAREOF'
PK
JAREOF
# Append some content to make it look more like a real JAR
echo "manifest-version: 1.0" >> temp_test/test.jar
echo "created-by: SecureStor Test" >> temp_test/test.jar
echo "Test library content" >> temp_test/test.jar

# Create POM
cat > temp_test/test.pom << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <modelVersion>4.0.0</modelVersion>
    <groupId>com.example.quicktest</groupId>
    <artifactId>quick-test</artifactId>
    <version>1.0.0</version>
    <packaging>jar</packaging>
    <name>Quick Test</name>
</project>
EOF

echo ""
echo "📦 Deploying artifact..."
JAR_PATH="${GROUP_PATH}/${ARTIFACT_ID}/${VERSION}/${ARTIFACT_ID}-${VERSION}.jar"
POM_PATH="${GROUP_PATH}/${ARTIFACT_ID}/${VERSION}/${ARTIFACT_ID}-${VERSION}.pom"

# Deploy JAR
echo "  → Uploading JAR to ${API_URL}/${JAR_PATH}"
curl -X PUT --data-binary @temp_test/test.jar "${API_URL}/${JAR_PATH}"
echo ""

# Deploy POM
echo "  → Uploading POM to ${API_URL}/${POM_PATH}"
curl -X PUT --data-binary @temp_test/test.pom "${API_URL}/${POM_PATH}"
echo ""

echo ""
echo "✅ Retrieving artifact..."
echo "  → Downloading JAR from ${API_URL}/${JAR_PATH}"
curl -s -o temp_test/downloaded.jar "${API_URL}/${JAR_PATH}"
echo "  → Downloaded successfully"

echo ""
echo "🔍 Checking checksums..."
echo "  → SHA1: $(curl -s ${API_URL}/${JAR_PATH}.sha1)"
echo "  → MD5:  $(curl -s ${API_URL}/${JAR_PATH}.md5)"

echo ""
echo "🔎 Searching for artifact..."
SEARCH_URL="http://localhost:8080/api/v1/maven/search?q=quick-test"
curl -s "${SEARCH_URL}" | python3 -m json.tool 2>/dev/null || curl -s "${SEARCH_URL}"

echo ""
echo ""
echo "🧹 Cleaning up..."
rm -rf temp_test

echo ""
echo "✨ Test completed successfully!"
echo ""
echo "Maven coordinates: ${GROUP_ID}:${ARTIFACT_ID}:${VERSION}"
echo ""
echo "To use in Maven:"
echo "<dependency>"
echo "  <groupId>${GROUP_ID}</groupId>"
echo "  <artifactId>${ARTIFACT_ID}</artifactId>"
echo "  <version>${VERSION}</version>"
echo "</dependency>"
echo ""
