#!/bin/bash

# ========================================
# Setup Remote Proxy Repositories
# ========================================
# Creates remote proxy repositories for:
# - npm (npmjs.org)
# - maven (Maven Central)
# - pypi (PyPI)
# - docker (Docker Hub)
# - helm (Artifact Hub)
# ========================================

set -e

BASE_URL="${BASE_URL:-http://localhost}"
API_URL="${BASE_URL}/api/v1"

# Get JWT token for authentication
if [ -f ".jwt_token" ]; then
    JWT_TOKEN=$(cat .jwt_token)
    AUTH_HEADER="Authorization: Bearer ${JWT_TOKEN}"
else
    echo "Error: .jwt_token file not found. Please run login script first."
    exit 1
fi

COLOR_GREEN='\033[0;32m'
COLOR_RED='\033[0;31m'
COLOR_YELLOW='\033[1;33m'
COLOR_BLUE='\033[0;34m'
COLOR_RESET='\033[0m'

echo -e "${COLOR_BLUE}========================================${COLOR_RESET}"
echo -e "${COLOR_BLUE}Remote Proxy Repository Setup${COLOR_RESET}"
echo -e "${COLOR_BLUE}========================================${COLOR_RESET}"
echo ""

# Check if API is accessible
echo -e "${COLOR_YELLOW}Checking API connectivity...${COLOR_RESET}"
if ! curl -s -o /dev/null -w "%{http_code}" ${BASE_URL}/api/v1/health/live | grep -q "200"; then
    echo -e "${COLOR_RED}✗ API is not accessible at ${BASE_URL}${COLOR_RESET}"
    echo -e "${COLOR_RED}Please start the services first:${COLOR_RESET}"
    echo -e "  docker compose up -d"
    echo -e "  OR"
    echo -e "  docker compose --profile ha up -d"
    exit 1
fi
echo -e "${COLOR_GREEN}✓ API is accessible${COLOR_RESET}"
echo ""

# Function to create or update remote proxy repository
create_remote_proxy() {
    local name="$1"
    local type="$2"
    local remote_url="$3"
    local description="$4"
    
    echo -e "${COLOR_YELLOW}Setting up ${name}...${COLOR_RESET}"
    
    # Check if repository already exists
    local existing_id=$(curl -s -H "${AUTH_HEADER}" "${API_URL}/repositories" | jq -r ".[] | select(.name==\"${name}\") | .id" 2>/dev/null)
    
    if [ -n "$existing_id" ] && [ "$existing_id" != "null" ]; then
        echo -e "  ${COLOR_YELLOW}Repository '${name}' already exists (ID: ${existing_id})${COLOR_RESET}"
        
        # Check if it's a remote-proxy type
        local existing_type=$(curl -s -H "${AUTH_HEADER}" "${API_URL}/repositories" | jq -r ".[] | select(.name==\"${name}\") | .repository_type" 2>/dev/null)
        
        if [ "$existing_type" == "remote" ]; then
            echo -e "  ${COLOR_GREEN}✓ Already configured as remote proxy${COLOR_RESET}"
        else
            echo -e "  ${COLOR_YELLOW}! Exists but not configured as remote proxy (type: ${existing_type})${COLOR_RESET}"
        fi
        return 0
    fi
    
    # Create new remote proxy repository
    local response=$(curl -s -X POST "${API_URL}/repositories" \
        -H "Content-Type: application/json" \
        -H "${AUTH_HEADER}" \
        -d "{
            \"name\": \"${name}\",
            \"type\": \"${type}\",
            \"repository_type\": \"remote\",
            \"description\": \"${description}\",
            \"remote_url\": \"${remote_url}\",
            \"public_access\": true,
            \"enable_indexing\": true
        }" 2>&1)
    
    # Check if creation was successful
    local new_id=$(echo "$response" | jq -r '.repository.id // .id' 2>/dev/null)
    
    if [ -n "$new_id" ] && [ "$new_id" != "null" ]; then
        echo -e "  ${COLOR_GREEN}✓ Created remote proxy repository (ID: ${new_id})${COLOR_RESET}"
        return 0
    else
        # Check for error message
        local error_msg=$(echo "$response" | jq -r '.error // .message' 2>/dev/null)
        if [ -n "$error_msg" ] && [ "$error_msg" != "null" ] && [ "$error_msg" != "Repository created successfully" ]; then
            echo -e "  ${COLOR_RED}✗ Failed: ${error_msg}${COLOR_RESET}"
        else
            echo -e "  ${COLOR_RED}✗ Failed to create repository${COLOR_RESET}"
            echo -e "  Response: ${response}"
        fi
        return 1
    fi
}

# Create remote proxy repositories
echo -e "${COLOR_BLUE}Creating remote proxy repositories...${COLOR_RESET}"
echo ""

create_remote_proxy \
    "npm-proxy" \
    "npm" \
    "https://registry.npmjs.org" \
    "Remote proxy for npmjs.org - JavaScript/Node.js packages"

create_remote_proxy \
    "maven-proxy" \
    "maven" \
    "https://repo1.maven.org/maven2" \
    "Remote proxy for Maven Central - Java packages"

create_remote_proxy \
    "pypi-proxy" \
    "pypi" \
    "https://pypi.org" \
    "Remote proxy for PyPI - Python packages"

create_remote_proxy \
    "docker-proxy" \
    "docker" \
    "https://registry-1.docker.io" \
    "Remote proxy for Docker Hub - Container images"

create_remote_proxy \
    "helm-proxy" \
    "helm" \
    "https://hub.helm.sh" \
    "Remote proxy for Artifact Hub - Helm charts"

echo ""
echo -e "${COLOR_BLUE}========================================${COLOR_RESET}"
echo -e "${COLOR_GREEN}✓ Remote proxy setup complete!${COLOR_RESET}"
echo -e "${COLOR_BLUE}========================================${COLOR_RESET}"
echo ""
echo -e "${COLOR_YELLOW}Created repositories:${COLOR_RESET}"

# List all remote proxy repositories
curl -s -H "${AUTH_HEADER}" "${API_URL}/repositories" | jq -r '.[] | select(.repository_type=="remote") | "  • \(.name) (\(.type)) - \(.remote_url)"' 2>/dev/null || echo "  (jq not available for pretty printing)"

echo ""
echo -e "${COLOR_YELLOW}You can now use these proxies:${COLOR_RESET}"
echo -e "  npm:    npm --registry=${BASE_URL}/api/proxy/npm/"
echo -e "  maven:  Configure <mirror> in settings.xml to ${BASE_URL}/api/proxy/maven/"
echo -e "  pip:    pip install --index-url=${BASE_URL}/api/proxy/pypi/simple/"
echo -e "  docker: docker pull ${BASE_URL}/api/proxy/docker/<image>"
echo -e "  helm:   helm repo add securestor ${BASE_URL}/api/proxy/helm/"
echo ""
