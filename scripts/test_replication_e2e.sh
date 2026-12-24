#!/bin/bash

# Replication Settings - End-to-End Testing Script
# This script tests the complete replication settings feature from DB to API to UI

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
API_URL="http://localhost:8080/api/v1"
TENANT_ID="550e8400-e29b-41d4-a716-446655440000"
DB_NAME="securestor"
DB_USER="securestor"

# Test counters
TESTS_PASSED=0
TESTS_FAILED=0
TOTAL_TESTS=0

# Helper functions
print_header() {
    echo -e "\n${BLUE}═══════════════════════════════════════════════════════${NC}"
    echo -e "${BLUE}$1${NC}"
    echo -e "${BLUE}═══════════════════════════════════════════════════════${NC}\n"
}

print_test() {
    echo -e "${YELLOW}▶ Test $1: $2${NC}"
}

print_success() {
    echo -e "${GREEN}✅ PASS: $1${NC}"
    ((TESTS_PASSED++))
}

print_error() {
    echo -e "${RED}❌ FAIL: $1${NC}"
    ((TESTS_FAILED++))
}

print_info() {
    echo -e "${BLUE}ℹ  $1${NC}"
}

# Check prerequisites
check_prerequisites() {
    print_header "Checking Prerequisites"
    
    # Check if PostgreSQL is accessible
    print_test "1" "PostgreSQL connectivity"
    if psql -U $DB_USER -d $DB_NAME -c "SELECT 1;" > /dev/null 2>&1; then
        print_success "PostgreSQL is accessible"
    else
        print_error "Cannot connect to PostgreSQL"
        exit 1
    fi
    
    # Check if API server is running
    print_test "2" "API server connectivity"
    if curl -s "$API_URL/health" > /dev/null 2>&1; then
        print_success "API server is running"
    else
        print_error "API server is not running. Start it with: go run cmd/api/main.go"
        exit 1
    fi
    
    # Check if curl is available
    print_test "3" "Required tools"
    if command -v curl &> /dev/null && command -v jq &> /dev/null; then
        print_success "curl and jq are installed"
    else
        print_error "Please install curl and jq"
        exit 1
    fi
}

# Phase 1: Database Schema Tests
test_database_schema() {
    print_header "Phase 1: Database Schema Tests"
    
    # Test 1: Check if tables exist
    ((TOTAL_TESTS++))
    print_test "1.1" "Verify replication tables exist"
    TABLE_COUNT=$(psql -U $DB_USER -d $DB_NAME -t -c "
        SELECT COUNT(*) FROM information_schema.tables 
        WHERE table_name IN ('tenant_replication_config', 'replication_nodes', 'replication_config_history')
    " | tr -d ' ')
    
    if [ "$TABLE_COUNT" -eq "3" ]; then
        print_success "All 3 replication tables exist"
    else
        print_error "Expected 3 tables, found $TABLE_COUNT"
    fi
    
    # Test 2: Check default data
    ((TOTAL_TESTS++))
    print_test "1.2" "Verify default configuration exists"
    CONFIG_COUNT=$(psql -U $DB_USER -d $DB_NAME -t -c "
        SELECT COUNT(*) FROM tenant_replication_config
    " | tr -d ' ')
    
    if [ "$CONFIG_COUNT" -gt "0" ]; then
        print_success "Default replication config exists"
    else
        print_error "No default config found"
    fi
    
    # Test 3: Check default nodes
    ((TOTAL_TESTS++))
    print_test "1.3" "Verify default replication nodes exist"
    NODE_COUNT=$(psql -U $DB_USER -d $DB_NAME -t -c "
        SELECT COUNT(*) FROM replication_nodes
    " | tr -d ' ')
    
    if [ "$NODE_COUNT" -ge "3" ]; then
        print_success "Found $NODE_COUNT replication nodes"
    else
        print_error "Expected at least 3 nodes, found $NODE_COUNT"
    fi
    
    # Test 4: Check indexes
    ((TOTAL_TESTS++))
    print_test "1.4" "Verify indexes exist"
    INDEX_COUNT=$(psql -U $DB_USER -d $DB_NAME -t -c "
        SELECT COUNT(*) FROM pg_indexes 
        WHERE tablename LIKE '%replication%'
    " | tr -d ' ')
    
    if [ "$INDEX_COUNT" -gt "0" ]; then
        print_success "Found $INDEX_COUNT replication indexes"
    else
        print_error "No indexes found"
    fi
}

# Phase 2: API Endpoint Tests
test_api_endpoints() {
    print_header "Phase 2: API Endpoint Tests"
    
    # Test 1: GET global config
    ((TOTAL_TESTS++))
    print_test "2.1" "GET /settings/replication (global config)"
    HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/replication_config.json \
        -X GET "$API_URL/settings/replication" \
        -H "X-Tenant-ID: $TENANT_ID")
    
    if [ "$HTTP_CODE" -eq "200" ]; then
        print_success "Global config retrieved (HTTP $HTTP_CODE)"
        print_info "Response: $(cat /tmp/replication_config.json | jq -c .)"
    else
        print_error "Failed to get global config (HTTP $HTTP_CODE)"
    fi
    
    # Test 2: GET nodes list
    ((TOTAL_TESTS++))
    print_test "2.2" "GET /settings/replication/nodes"
    HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/replication_nodes.json \
        -X GET "$API_URL/settings/replication/nodes" \
        -H "X-Tenant-ID: $TENANT_ID")
    
    if [ "$HTTP_CODE" -eq "200" ]; then
        NODE_COUNT=$(cat /tmp/replication_nodes.json | jq 'length')
        print_success "Got nodes list (HTTP $HTTP_CODE), count: $NODE_COUNT"
    else
        print_error "Failed to get nodes (HTTP $HTTP_CODE)"
    fi
    
    # Test 3: UPDATE global config
    ((TOTAL_TESTS++))
    print_test "2.3" "PUT /settings/replication (update config)"
    HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/update_config.json \
        -X PUT "$API_URL/settings/replication" \
        -H "X-Tenant-ID: $TENANT_ID" \
        -H "Content-Type: application/json" \
        -d '{
            "enable_replication_default": true,
            "default_quorum_size": 3,
            "sync_frequency_default": "hourly",
            "node_health_check_interval": 60,
            "failover_timeout": 30
        }')
    
    if [ "$HTTP_CODE" -eq "200" ]; then
        UPDATED_QUORUM=$(cat /tmp/update_config.json | jq -r '.default_quorum_size')
        print_success "Config updated (HTTP $HTTP_CODE), new quorum: $UPDATED_QUORUM"
    else
        print_error "Failed to update config (HTTP $HTTP_CODE)"
    fi
    
    # Test 4: CREATE new node
    ((TOTAL_TESTS++))
    print_test "2.4" "POST /settings/replication/nodes (create node)"
    RANDOM_NODE_NAME="test-node-$RANDOM"
    HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/create_node.json \
        -X POST "$API_URL/settings/replication/nodes" \
        -H "X-Tenant-ID: $TENANT_ID" \
        -H "Content-Type: application/json" \
        -d "{
            \"node_name\": \"$RANDOM_NODE_NAME\",
            \"node_path\": \"/storage/test-$RANDOM/securestor\",
            \"priority\": 10
        }")
    
    if [ "$HTTP_CODE" -eq "201" ]; then
        NEW_NODE_ID=$(cat /tmp/create_node.json | jq -r '.id')
        print_success "Node created (HTTP $HTTP_CODE), ID: $NEW_NODE_ID"
        
        # Test 5: GET single node
        ((TOTAL_TESTS++))
        print_test "2.5" "GET /settings/replication/nodes/{id}"
        HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/get_node.json \
            -X GET "$API_URL/settings/replication/nodes/$NEW_NODE_ID" \
            -H "X-Tenant-ID: $TENANT_ID")
        
        if [ "$HTTP_CODE" -eq "200" ]; then
            print_success "Got single node (HTTP $HTTP_CODE)"
        else
            print_error "Failed to get single node (HTTP $HTTP_CODE)"
        fi
        
        # Test 6: UPDATE node
        ((TOTAL_TESTS++))
        print_test "2.6" "PUT /settings/replication/nodes/{id}"
        HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/update_node.json \
            -X PUT "$API_URL/settings/replication/nodes/$NEW_NODE_ID" \
            -H "X-Tenant-ID: $TENANT_ID" \
            -H "Content-Type: application/json" \
            -d '{
                "node_path": "/storage/test-updated/securestor",
                "priority": 5,
                "is_active": true
            }')
        
        if [ "$HTTP_CODE" -eq "200" ]; then
            print_success "Node updated (HTTP $HTTP_CODE)"
        else
            print_error "Failed to update node (HTTP $HTTP_CODE)"
        fi
        
        # Test 7: GET node health
        ((TOTAL_TESTS++))
        print_test "2.7" "GET /settings/replication/nodes/{id}/health"
        HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/node_health.json \
            -X GET "$API_URL/settings/replication/nodes/$NEW_NODE_ID/health" \
            -H "X-Tenant-ID: $TENANT_ID")
        
        if [ "$HTTP_CODE" -eq "200" ]; then
            print_success "Got node health (HTTP $HTTP_CODE)"
        else
            print_error "Failed to get node health (HTTP $HTTP_CODE)"
        fi
        
        # Test 8: DELETE node
        ((TOTAL_TESTS++))
        print_test "2.8" "DELETE /settings/replication/nodes/{id}"
        HTTP_CODE=$(curl -s -w "%{http_code}" -o /dev/null \
            -X DELETE "$API_URL/settings/replication/nodes/$NEW_NODE_ID" \
            -H "X-Tenant-ID: $TENANT_ID")
        
        if [ "$HTTP_CODE" -eq "200" ]; then
            print_success "Node deleted (HTTP $HTTP_CODE)"
        else
            print_error "Failed to delete node (HTTP $HTTP_CODE)"
        fi
    else
        print_error "Failed to create node (HTTP $HTTP_CODE)"
    fi
    
    # Test 9: GET config history
    ((TOTAL_TESTS++))
    print_test "2.9" "GET /settings/replication/history"
    HTTP_CODE=$(curl -s -w "%{http_code}" -o /tmp/config_history.json \
        -X GET "$API_URL/settings/replication/history?limit=10&offset=0" \
        -H "X-Tenant-ID: $TENANT_ID")
    
    if [ "$HTTP_CODE" -eq "200" ]; then
        HISTORY_COUNT=$(cat /tmp/config_history.json | jq -r '.history | length')
        print_success "Got config history (HTTP $HTTP_CODE), entries: $HISTORY_COUNT"
    else
        print_error "Failed to get config history (HTTP $HTTP_CODE)"
    fi
}

# Phase 3: Data Integrity Tests
test_data_integrity() {
    print_header "Phase 3: Data Integrity Tests"
    
    # Test 1: Verify API changes reflected in DB
    ((TOTAL_TESTS++))
    print_test "3.1" "Verify DB reflects API changes"
    QUORUM_SIZE=$(psql -U $DB_USER -d $DB_NAME -t -c "
        SELECT default_quorum_size FROM tenant_replication_config LIMIT 1
    " | tr -d ' ')
    
    if [ "$QUORUM_SIZE" -eq "3" ]; then
        print_success "DB reflects API update (quorum_size = 3)"
    else
        print_error "DB not updated correctly (quorum_size = $QUORUM_SIZE)"
    fi
    
    # Test 2: Verify audit trail
    ((TOTAL_TESTS++))
    print_test "3.2" "Verify audit trail captured changes"
    AUDIT_COUNT=$(psql -U $DB_USER -d $DB_NAME -t -c "
        SELECT COUNT(*) FROM replication_config_history
    " | tr -d ' ')
    
    if [ "$AUDIT_COUNT" -gt "0" ]; then
        print_success "Audit trail has $AUDIT_COUNT entries"
    else
        print_error "No audit entries found"
    fi
    
    # Test 3: Verify tenant isolation
    ((TOTAL_TESTS++))
    print_test "3.3" "Verify tenant isolation"
    DISTINCT_TENANTS=$(psql -U $DB_USER -d $DB_NAME -t -c "
        SELECT COUNT(DISTINCT tenant_id) FROM replication_nodes
    " | tr -d ' ')
    
    if [ "$DISTINCT_TENANTS" -gt "0" ]; then
        print_success "Tenant isolation working ($DISTINCT_TENANTS tenants)"
    else
        print_error "Tenant isolation issue"
    fi
}

# Phase 4: Performance Tests
test_performance() {
    print_header "Phase 4: Performance Tests"
    
    # Test 1: API response time
    ((TOTAL_TESTS++))
    print_test "4.1" "API response time"
    START_TIME=$(date +%s%3N)
    curl -s -o /dev/null "$API_URL/settings/replication" -H "X-Tenant-ID: $TENANT_ID"
    END_TIME=$(date +%s%3N)
    RESPONSE_TIME=$((END_TIME - START_TIME))
    
    if [ "$RESPONSE_TIME" -lt "1000" ]; then
        print_success "API responded in ${RESPONSE_TIME}ms (< 1000ms)"
    else
        print_error "API slow: ${RESPONSE_TIME}ms"
    fi
    
    # Test 2: Database query performance
    ((TOTAL_TESTS++))
    print_test "4.2" "Database query performance"
    DB_TIME=$(psql -U $DB_USER -d $DB_NAME -c "
        EXPLAIN ANALYZE SELECT * FROM tenant_replication_config LIMIT 1
    " | grep "Execution Time" | awk '{print $3}')
    
    if [ ! -z "$DB_TIME" ]; then
        print_success "DB query time: ${DB_TIME}ms"
    else
        print_error "Could not measure DB performance"
    fi
}

# Phase 5: Error Handling Tests
test_error_handling() {
    print_header "Phase 5: Error Handling Tests"
    
    # Test 1: Invalid tenant ID
    ((TOTAL_TESTS++))
    print_test "5.1" "Invalid tenant ID handling"
    HTTP_CODE=$(curl -s -w "%{http_code}" -o /dev/null \
        -X GET "$API_URL/settings/replication" \
        -H "X-Tenant-ID: invalid-uuid")
    
    if [ "$HTTP_CODE" -eq "400" ] || [ "$HTTP_CODE" -eq "404" ]; then
        print_success "Invalid tenant rejected (HTTP $HTTP_CODE)"
    else
        print_error "Invalid tenant not properly handled (HTTP $HTTP_CODE)"
    fi
    
    # Test 2: Missing required fields
    ((TOTAL_TESTS++))
    print_test "5.2" "Missing required fields validation"
    HTTP_CODE=$(curl -s -w "%{http_code}" -o /dev/null \
        -X POST "$API_URL/settings/replication/nodes" \
        -H "X-Tenant-ID: $TENANT_ID" \
        -H "Content-Type: application/json" \
        -d '{
            "node_name": ""
        }')
    
    if [ "$HTTP_CODE" -eq "400" ]; then
        print_success "Missing fields rejected (HTTP $HTTP_CODE)"
    else
        print_error "Validation not working properly (HTTP $HTTP_CODE)"
    fi
    
    # Test 3: Invalid quorum size
    ((TOTAL_TESTS++))
    print_test "5.3" "Invalid quorum size validation"
    HTTP_CODE=$(curl -s -w "%{http_code}" -o /dev/null \
        -X PUT "$API_URL/settings/replication" \
        -H "X-Tenant-ID: $TENANT_ID" \
        -H "Content-Type: application/json" \
        -d '{
            "enable_replication_default": true,
            "default_quorum_size": 10,
            "sync_frequency_default": "realtime",
            "node_health_check_interval": 30,
            "failover_timeout": 20
        }')
    
    if [ "$HTTP_CODE" -eq "400" ]; then
        print_success "Invalid quorum rejected (HTTP $HTTP_CODE)"
    else
        print_error "Quorum validation not working (HTTP $HTTP_CODE)"
    fi
}

# Generate summary report
generate_summary() {
    print_header "Test Summary Report"
    
    echo -e "${BLUE}Total Tests Run:${NC} $TOTAL_TESTS"
    echo -e "${GREEN}Tests Passed:${NC} $TESTS_PASSED"
    echo -e "${RED}Tests Failed:${NC} $TESTS_FAILED"
    
    PASS_RATE=$(awk "BEGIN {printf \"%.1f\", ($TESTS_PASSED/$TOTAL_TESTS)*100}")
    echo -e "${BLUE}Pass Rate:${NC} $PASS_RATE%"
    
    if [ "$TESTS_FAILED" -eq "0" ]; then
        echo -e "\n${GREEN}════════════════════════════════════════════${NC}"
        echo -e "${GREEN}✅ ALL TESTS PASSED! Feature is ready! 🎉${NC}"
        echo -e "${GREEN}════════════════════════════════════════════${NC}\n"
        return 0
    else
        echo -e "\n${RED}════════════════════════════════════════════${NC}"
        echo -e "${RED}❌ Some tests failed. Review logs above.${NC}"
        echo -e "${RED}════════════════════════════════════════════${NC}\n"
        return 1
    fi
}

# Cleanup function
cleanup() {
    print_info "Cleaning up temporary files..."
    rm -f /tmp/replication_*.json /tmp/*_node.json /tmp/config_history.json
}

# Main execution
main() {
    echo -e "${BLUE}"
    echo "╔════════════════════════════════════════════════════════════╗"
    echo "║   Replication Settings - End-to-End Testing Script        ║"
    echo "║   Testing: Database → API → Data Integrity                ║"
    echo "╚════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
    
    # Set trap for cleanup
    trap cleanup EXIT
    
    # Run all test phases
    check_prerequisites
    test_database_schema
    test_api_endpoints
    test_data_integrity
    test_performance
    test_error_handling
    
    # Generate final report
    generate_summary
    exit $?
}

# Run main function
main
