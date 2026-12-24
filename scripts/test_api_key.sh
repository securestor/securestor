#!/bin/bash

# SecureStore API Key Testing Script
# This script demonstrates how to use API keys with various endpoints

set -e

# Configuration
API_BASE_URL="${API_BASE_URL:-http://localhost:8080}"
API_KEY="${API_KEY:-}"
VERBOSE="${VERBOSE:-false}"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Helper functions
log_info() {
    echo -e "${BLUE}ℹ️  INFO:${NC} $1"
}

log_success() {
    echo -e "${GREEN}✅ SUCCESS:${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}⚠️  WARNING:${NC} $1"
}

log_error() {
    echo -e "${RED}❌ ERROR:${NC} $1"
}

log_test() {
    echo -e "${PURPLE}🧪 TEST:${NC} $1"
}

verbose_log() {
    if [[ "$VERBOSE" == "true" ]]; then
        echo -e "${CYAN}DEBUG:${NC} $1"
    fi
}

# Function to make API requests with proper headers
api_request() {
    local method="$1"
    local endpoint="$2"
    local data="$3"
    local description="$4"
    
    log_test "$description"
    
    if [[ -z "$API_KEY" ]]; then
        log_error "API_KEY is not set. Please provide your API key."
        return 1
    fi
    
    local url="${API_BASE_URL}${endpoint}"
    verbose_log "Making $method request to: $url"
    
    local curl_cmd="curl -s"
    
    # Add method
    if [[ "$method" != "GET" ]]; then
        curl_cmd="$curl_cmd -X $method"
    fi
    
    # Add headers
    curl_cmd="$curl_cmd -H 'Authorization: Bearer $API_KEY'"
    curl_cmd="$curl_cmd -H 'Content-Type: application/json'"
    curl_cmd="$curl_cmd -H 'Accept: application/json'"
    
    # Add data for POST/PUT requests
    if [[ -n "$data" ]]; then
        curl_cmd="$curl_cmd -d '$data'"
    fi
    
    # Add URL
    curl_cmd="$curl_cmd '$url'"
    
    verbose_log "Executing: $curl_cmd"
    
    # Execute the request
    local response=$(eval $curl_cmd 2>&1)
    local exit_code=$?
    
    if [[ $exit_code -eq 0 ]]; then
        # Check if response contains error
        if echo "$response" | grep -q '"error":\|"message":\|"code":4\|"code":5'; then
            log_error "API request failed"
            echo "Response: $response" | jq . 2>/dev/null || echo "$response"
            return 1
        else
            log_success "$description completed"
            if [[ "$VERBOSE" == "true" ]]; then
                echo "Response:" | head -c 1000
                echo "$response" | jq . 2>/dev/null || echo "$response"
            fi
            return 0
        fi
    else
        log_error "HTTP request failed (exit code: $exit_code)"
        echo "Response: $response"
        return 1
    fi
}

# Function to check API key validity
test_api_key_validation() {
    log_info "Testing API key validation..."
    
    # Test with valid API key
    if api_request "POST" "/api/keys/validate" '{"key":"'$API_KEY'"}' "Validate API key"; then
        log_success "API key is valid and active"
    else
        log_error "API key validation failed"
        return 1
    fi
}

# Function to test artifact listing
test_list_artifacts() {
    log_info "Testing artifact listing..."
    api_request "GET" "/api/v1/artifacts" "" "List artifacts"
}

# Function to test repository listing
test_list_repositories() {
    log_info "Testing repository listing..."
    api_request "GET" "/api/v1/repositories" "" "List repositories"
}

# Function to test scan listing
test_list_scans() {
    log_info "Testing scan listing..."
    api_request "GET" "/api/v1/scans" "" "List scans"
}

# Function to test compliance reports
test_compliance_reports() {
    log_info "Testing compliance reports..."
    api_request "GET" "/api/v1/compliance/report" "" "Get compliance report"
}

# Function to test statistics
test_dashboard_stats() {
    log_info "Testing dashboard statistics..."
    api_request "GET" "/api/v1/stats/dashboard" "" "Get dashboard statistics"
}

# Function to test health check
test_health_check() {
    log_info "Testing health check..."
    api_request "GET" "/api/v1/health" "" "Health check"
}

# Function to test API key management (if user has admin access)
test_api_key_management() {
    log_info "Testing API key management..."
    
    # Try to list API keys (admin only)
    if api_request "GET" "/api/keys" "" "List API keys"; then
        log_success "API key management access confirmed"
    else
        log_warning "API key management not accessible (may require admin privileges)"
    fi
}

# Function to test creating a test artifact
test_create_artifact() {
    log_info "Testing artifact creation..."
    
    local test_data='{
        "name": "test-artifact",
        "version": "1.0.0",
        "type": "docker",
        "repository_id": 1,
        "size": 1024,
        "checksum": "sha256:test123",
        "uploaded_by": "api-test",
        "metadata": {
            "test": true,
            "created_by": "api_key_test_script"
        }
    }'
    
    api_request "POST" "/api/v1/artifacts" "$test_data" "Create test artifact"
}

# Function to run all tests
run_all_tests() {
    log_info "Starting comprehensive API key testing..."
    echo ""
    
    local tests_passed=0
    local tests_total=8
    
    # Run each test and count successes
    test_health_check && ((tests_passed++)) || true
    test_api_key_validation && ((tests_passed++)) || true
    test_dashboard_stats && ((tests_passed++)) || true
    test_list_repositories && ((tests_passed++)) || true
    test_list_artifacts && ((tests_passed++)) || true
    test_list_scans && ((tests_passed++)) || true
    test_compliance_reports && ((tests_passed++)) || true
    test_api_key_management && ((tests_passed++)) || true
    
    echo ""
    log_info "Test Summary:"
    echo "  Tests Passed: $tests_passed/$tests_total"
    
    if [[ $tests_passed -eq $tests_total ]]; then
        log_success "All tests passed! Your API key is working correctly."
    elif [[ $tests_passed -gt 0 ]]; then
        log_warning "Some tests passed. API key is working but may have limited permissions."
    else
        log_error "All tests failed. Check your API key and server status."
        return 1
    fi
}

# Function to show usage
show_usage() {
    cat << EOF
SecureStore API Key Testing Script

Usage: $0 [OPTIONS]

OPTIONS:
    -k, --key <API_KEY>     API key to test (required)
    -u, --url <BASE_URL>    Base URL for API (default: http://localhost:8080)
    -v, --verbose          Enable verbose output
    -t, --test <TEST_NAME>  Run specific test
    -a, --all              Run all tests (default)
    -h, --help             Show this help message

ENVIRONMENT VARIABLES:
    API_KEY                API key to use for testing
    API_BASE_URL          Base URL for the API server
    VERBOSE               Enable verbose output (true/false)

AVAILABLE TESTS:
    health                Health check
    validate              API key validation
    artifacts             List artifacts
    repositories          List repositories
    scans                 List scans
    compliance            Compliance reports
    stats                 Dashboard statistics
    api-keys              API key management
    create-artifact       Create test artifact
    all                   Run all tests

EXAMPLES:
    # Test with API key from command line
    $0 -k "your-api-key-here"
    
    # Test with environment variable
    export API_KEY="your-api-key-here"
    $0 --all
    
    # Run specific test with verbose output
    $0 -k "your-api-key" -v -t artifacts
    
    # Test against different server
    $0 -k "your-api-key" -u "https://your-server.com" --all

GETTING YOUR API KEY:
    1. Log in to the SecureStore web interface (http://localhost:3000)
    2. Click on your user avatar (top right) → "Profile Settings"
    3. Go to the "API Keys" tab
    4. Click "Create New API Key"
    5. Select appropriate scopes and click "Create"
    6. Copy the generated API key and use it with this script

EOF
}

# Main execution
main() {
    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            -k|--key)
                API_KEY="$2"
                shift 2
                ;;
            -u|--url)
                API_BASE_URL="$2"
                shift 2
                ;;
            -v|--verbose)
                VERBOSE="true"
                shift
                ;;
            -t|--test)
                TEST_NAME="$2"
                shift 2
                ;;
            -a|--all)
                TEST_NAME="all"
                shift
                ;;
            -h|--help)
                show_usage
                exit 0
                ;;
            *)
                log_error "Unknown option: $1"
                show_usage
                exit 1
                ;;
        esac
    done
    
    # Check required dependencies
    if ! command -v curl &> /dev/null; then
        log_error "curl is required but not installed."
        exit 1
    fi
    
    if ! command -v jq &> /dev/null; then
        log_warning "jq is not installed. JSON responses will not be formatted."
    fi
    
    # Check if API key is provided
    if [[ -z "$API_KEY" ]]; then
        log_error "API key is required. Use -k option or set API_KEY environment variable."
        echo ""
        show_usage
        exit 1
    fi
    
    echo "=================================================="
    echo "         SecureStore API Key Test Suite"
    echo "=================================================="
    echo "API Base URL: $API_BASE_URL"
    echo "API Key: ${API_KEY:0:20}..."
    echo "Verbose Mode: $VERBOSE"
    echo "=================================================="
    echo ""
    
    # Run specified test or all tests
    case "${TEST_NAME:-all}" in
        health)
            test_health_check
            ;;
        validate)
            test_api_key_validation
            ;;
        artifacts)
            test_list_artifacts
            ;;
        repositories)
            test_list_repositories
            ;;
        scans)
            test_list_scans
            ;;
        compliance)
            test_compliance_reports
            ;;
        stats)
            test_dashboard_stats
            ;;
        api-keys)
            test_api_key_management
            ;;
        create-artifact)
            test_create_artifact
            ;;
        all)
            run_all_tests
            ;;
        *)
            log_error "Unknown test: $TEST_NAME"
            show_usage
            exit 1
            ;;
    esac
}

# Run main function with all arguments
main "$@"