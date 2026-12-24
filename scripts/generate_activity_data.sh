#!/bin/bash

# Generate Activity Data for SecureStore Dashboard
# This script simulates realistic user activity and downloads

set -e

API_URL="http://localhost:8080/api/v1"
USER_ID="demo-user"

echo "🚀 Generating Activity Data for SecureStore Dashboard"
echo "====================================================="

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

# Function to create a user activity record
simulate_user_activity() {
    local user_id="$1"
    local action="$2"
    
    print_status "Simulating user activity: $user_id -> $action"
    
    # Try to create an audit log entry for user activity
    curl -s -X POST "$API_URL/compliance/audit-logs" \
        -H "Content-Type: application/json" \
        -H "X-User-ID: $user_id" \
        -d "{
            \"event_type\": \"user_activity\",
            \"resource_type\": \"dashboard\",
            \"resource_id\": \"dashboard\",
            \"action\": \"$action\",
            \"user_id\": \"$user_id\",
            \"timestamp\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"
        }" > /dev/null 2>&1 || true
}

# Function to simulate artifact downloads by creating activity records
simulate_download() {
    local artifact_id="$1"
    local user_id="$2"
    
    print_status "Simulating download: artifact $artifact_id by user $user_id"
    
    # Try to create an audit log entry for download activity
    curl -s -X POST "$API_URL/compliance/audit-logs" \
        -H "Content-Type: application/json" \
        -H "X-User-ID: $user_id" \
        -d "{
            \"event_type\": \"artifact_download\",
            \"resource_type\": \"artifact\",
            \"resource_id\": \"$artifact_id\",
            \"action\": \"download\",
            \"user_id\": \"$user_id\",
            \"timestamp\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"
        }" > /dev/null 2>&1 || true
        
    # Also try to increment download count directly if there's an endpoint
    curl -s -X POST "$API_URL/artifacts/$artifact_id/download" \
        -H "X-User-ID: $user_id" > /dev/null 2>&1 || true
}

# Generate sample users
USERS=(
    "alice.developer@company.com"
    "bob.devops@company.com" 
    "charlie.security@company.com"
    "diana.architect@company.com"
    "eve.tester@company.com"
)

# Generate sample activities
ACTIVITIES=(
    "login"
    "view_dashboard"
    "search_artifacts"
    "view_repository"
    "check_compliance"
    "generate_report"
)

print_status "Generating user activity for the last 24 hours..."

# Generate activity for today
for hour in {0..23}; do
    # Random number of activities per hour (0-10)
    activity_count=$((RANDOM % 11))
    
    for ((i=1; i<=activity_count; i++)); do
        # Pick random user and activity
        user=${USERS[$RANDOM % ${#USERS[@]}]}
        activity=${ACTIVITIES[$RANDOM % ${#ACTIVITIES[@]}]}
        
        simulate_user_activity "$user" "$activity"
        
        # 30% chance of download activity
        if [ $((RANDOM % 10)) -lt 3 ]; then
            # Pick random artifact ID (14-20)
            artifact_id=$((14 + RANDOM % 7))
            simulate_download "$artifact_id" "$user"
        fi
    done
done

print_success "Generated activity data for ${#USERS[@]} users"

# Create some artifacts in different repositories to increase diversity
print_status "Creating diverse artifacts for better metrics..."

REPOS=(9 1 6)  # Use existing repositories
for repo_id in "${REPOS[@]}"; do
    for i in {1..2}; do
        echo "Sample content for metrics - repo $repo_id artifact $i" > "/tmp/metrics_artifact_${repo_id}_${i}.txt"
        
        ARTIFACT_RESPONSE=$(curl -s -X POST "$API_URL/artifacts/upload" \
            -H "X-User-ID: metrics-generator" \
            -F "file=@/tmp/metrics_artifact_${repo_id}_${i}.txt" \
            -F "repository_id=$repo_id" \
            -F "name=metrics-test-artifact-$i" \
            -F "version=$(date +%s)" \
            -F "artifact_type=docker" 2>/dev/null || echo '{}')
            
        if echo "$ARTIFACT_RESPONSE" | jq -e '.id' > /dev/null 2>&1; then
            ARTIFACT_ID=$(echo "$ARTIFACT_RESPONSE" | jq -r '.id')
            print_success "Created artifact $ARTIFACT_ID in repository $repo_id"
            
            # Simulate downloads for this new artifact
            for user in "${USERS[@]:0:3}"; do
                simulate_download "$ARTIFACT_ID" "$user"
            done
        fi
        
        rm -f "/tmp/metrics_artifact_${repo_id}_${i}.txt"
    done
done

# Try to refresh/recalculate stats if there's an endpoint
print_status "Attempting to refresh dashboard statistics..."
curl -s -X POST "$API_URL/stats/refresh" > /dev/null 2>&1 || true
curl -s -X POST "$API_URL/cache/clear" > /dev/null 2>&1 || true

print_success "Activity data generation completed!"

echo ""
echo "📊 Checking Updated Statistics:"
echo "================================="

# Check dashboard stats
echo "Dashboard Stats:"
curl -s "$API_URL/stats/dashboard" | jq '{
    totalArtifacts,
    downloadsToday,
    activeUsers,
    trends
}'

echo ""
echo "Repository Activity:"
curl -s "$API_URL/repositories/9/artifacts" | jq '.stats.activityStats'

echo ""
print_warning "Note: If downloads/users still show 0, the issue might be:"
print_warning "1. Dashboard stats calculation needs backend modification"
print_warning "2. Time zone differences (dashboard calculates 'today' in UTC)"
print_warning "3. Download tracking not implemented in the current API"
print_warning "4. User session tracking not configured"

echo ""
print_status "Consider checking the dashboard stats handler implementation in:"
print_status "internal/api/stats_handler.go or similar files"