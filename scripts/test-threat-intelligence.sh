#!/bin/bash

################################################################################
# Threat Intelligence Integration Test Script
# Tests NIST NVD, CISA KEV, and MITRE ATT&CK integration
################################################################################

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
API_URL="${API_URL:-http://localhost:8080}"
DB_NAME="${DB_NAME:-securestor}"
DB_USER="${DB_USER:-securestor}"
DB_PASSWORD="${DB_PASSWORD:-securestor123}"
ADMIN_TOKEN="${ADMIN_TOKEN:-}"

# Test artifacts directory
# Outside the repository: GitHub would count these files as its dependencies
TEST_DIR="${TMPDIR:-/tmp}/securestor-threat-intelligence"
mkdir -p "$TEST_DIR"

# Track test results
PASSED=0
FAILED=0

################################################################################
# Helper Functions
################################################################################

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[✓]${NC} $1"
    PASSED=$((PASSED + 1))
}

log_error() {
    echo -e "${RED}[✗]${NC} $1"
    FAILED=$((FAILED + 1))
}

log_warning() {
    echo -e "${YELLOW}[!]${NC} $1"
}

check_prerequisites() {
    log_info "Checking prerequisites..."
    
    # Check if we should use Docker for psql
    USE_DOCKER_PSQL=false
    if ! command -v psql &> /dev/null; then
        log_warning "psql not found locally. Checking for Docker PostgreSQL..."
        if docker ps --filter "name=postgres-primary" --format "{{.Names}}" | grep -q "postgres-primary"; then
            USE_DOCKER_PSQL=true
            log_success "Using Docker PostgreSQL container"
        else
            log_error "psql not found and no PostgreSQL Docker container running."
            exit 1
        fi
    fi
    
    # Check curl
    if ! command -v curl &> /dev/null; then
        log_error "curl not found. Please install curl."
        exit 1
    fi
    
    # Check jq
    if ! command -v jq &> /dev/null; then
        log_error "jq not found. Please install jq for JSON processing."
        exit 1
    fi
    
    # Check database connection
    if [ "$USE_DOCKER_PSQL" = true ]; then
        if ! docker exec -e PGPASSWORD="$DB_PASSWORD" securestor-postgres-primary-1 psql -U "$DB_USER" -d "$DB_NAME" -c "SELECT 1" &> /dev/null; then
            log_error "Cannot connect to database: $DB_NAME via Docker"
            exit 1
        fi
    else
        if ! PGPASSWORD="$DB_PASSWORD" psql -U "$DB_USER" -d "$DB_NAME" -c "SELECT 1" &> /dev/null; then
            log_error "Cannot connect to database: $DB_NAME"
            exit 1
        fi
    fi
    
    # Check API
    if ! curl -s "$API_URL/health" &> /dev/null; then
        log_warning "API not responding at $API_URL. Some tests may fail."
    fi
    
    log_success "All prerequisites met"
}

# Helper function to run psql commands
run_psql() {
    local query="$1"
    if [ "$USE_DOCKER_PSQL" = true ]; then
        docker exec -e PGPASSWORD="$DB_PASSWORD" securestor-postgres-primary-1 psql -U "$DB_USER" -d "$DB_NAME" -t -A -c "$query"
    else
        PGPASSWORD="$DB_PASSWORD" psql -U "$DB_USER" -d "$DB_NAME" -t -A -c "$query"
    fi
}

get_admin_token() {
    if [ -z "$ADMIN_TOKEN" ]; then
        log_info "Admin token not provided. Attempting to get token..."
        # Try to login
        RESPONSE=$(curl -s -X POST "$API_URL/api/v1/auth/login" \
            -H "Content-Type: application/json" \
            -d '{"email":"admin@securestor.io","password":"admin123"}' || echo "{}")
        
        ADMIN_TOKEN=$(echo "$RESPONSE" | jq -r '.token // empty')
        
        if [ -z "$ADMIN_TOKEN" ]; then
            log_warning "Could not get admin token. API tests will be skipped."
            return 1
        fi
    fi
    
    log_success "Admin token obtained"
    return 0
}

################################################################################
# Create Vulnerable Test Artifacts
################################################################################

create_vulnerable_package_json() {
    log_info "Creating vulnerable package.json (CVE-2021-23337 - Lodash)"
    
    cat > "$TEST_DIR/package.json" << 'EOF'
{
  "name": "vulnerable-test-app",
  "version": "1.0.0",
  "description": "Test application with known vulnerabilities",
  "dependencies": {
    "lodash": "4.17.19",
    "minimist": "1.2.5",
    "express": "4.17.0",
    "axios": "0.21.0",
    "jquery": "3.4.1"
  },
  "devDependencies": {
    "webpack": "4.46.0"
  }
}
EOF
    
    log_success "Created package.json with 6+ known vulnerabilities"
}

create_vulnerable_requirements_txt() {
    log_info "Creating vulnerable requirements.txt (CVE-2022-22965 - Spring4Shell era)"
    
    cat > "$TEST_DIR/requirements.txt" << 'EOF'
Django==2.2.0
Flask==1.1.1
requests==2.25.0
Pillow==8.0.0
urllib3==1.26.4
PyYAML==5.3.1
Jinja2==2.11.2
numpy==1.19.0
tensorflow==2.4.0
EOF
    
    log_success "Created requirements.txt with multiple CVEs"
}

create_vulnerable_pom_xml() {
    log_info "Creating vulnerable pom.xml (CVE-2022-22965 - Spring4Shell)"
    
    cat > "$TEST_DIR/pom.xml" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 
         http://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>
    
    <groupId>com.test</groupId>
    <artifactId>vulnerable-app</artifactId>
    <version>1.0.0</version>
    
    <dependencies>
        <!-- Spring4Shell vulnerability -->
        <dependency>
            <groupId>org.springframework</groupId>
            <artifactId>spring-core</artifactId>
            <version>5.3.17</version>
        </dependency>
        
        <!-- Log4Shell vulnerability -->
        <dependency>
            <groupId>org.apache.logging.log4j</groupId>
            <artifactId>log4j-core</artifactId>
            <version>2.14.1</version>
        </dependency>
        
        <!-- Jackson deserialization -->
        <dependency>
            <groupId>com.fasterxml.jackson.core</groupId>
            <artifactId>jackson-databind</artifactId>
            <version>2.9.8</version>
        </dependency>
    </dependencies>
</project>
EOF
    
    log_success "Created pom.xml with Spring4Shell and Log4Shell"
}

create_vulnerable_gemfile() {
    log_info "Creating vulnerable Gemfile (Ruby on Rails)"
    
    cat > "$TEST_DIR/Gemfile" << 'EOF'
source 'https://rubygems.org'

gem 'rails', '5.2.3'
gem 'nokogiri', '1.10.4'
gem 'rack', '2.0.7'
gem 'loofah', '2.2.3'
gem 'actionview', '5.2.3'
EOF
    
    log_success "Created Gemfile with known vulnerabilities"
}

################################################################################
# Database Validation Functions
################################################################################

check_mitre_data_populated() {
    log_info "Checking MITRE ATT&CK data population..."
    
    # Check tactics
    TACTICS_COUNT=$(run_psql "SELECT COUNT(*) FROM mitre_attack_tactics;")
    if [ "$TACTICS_COUNT" -ge 12 ]; then
        log_success "MITRE tactics populated: $TACTICS_COUNT tactics"
    else
        log_error "MITRE tactics not populated. Expected >= 12, got $TACTICS_COUNT"
        return 1
    fi
    
    # Check techniques
    TECHNIQUES_COUNT=$(run_psql "SELECT COUNT(*) FROM mitre_attack_techniques;")
    if [ "$TECHNIQUES_COUNT" -ge 50 ]; then
        log_success "MITRE techniques populated: $TECHNIQUES_COUNT techniques"
    else
        log_error "MITRE techniques not populated. Expected >= 50, got $TECHNIQUES_COUNT"
        return 1
    fi
    
    # Check CWE mappings
    CWE_MAPPINGS=$(run_psql "SELECT COUNT(*) FROM cwe_to_attack_mapping;")
    if [ "$CWE_MAPPINGS" -ge 50 ]; then
        log_success "CWE mappings populated: $CWE_MAPPINGS mappings"
    else
        log_error "CWE mappings not populated. Expected >= 50, got $CWE_MAPPINGS"
        return 1
    fi
    
    return 0
}

check_specific_cwe_mappings() {
    log_info "Validating specific CWE → ATT&CK mappings..."
    
    # Check CWE-78 → T1059 (Command Injection → Command Execution)
    MAPPING=$(run_psql "SELECT technique_id FROM cwe_to_attack_mapping WHERE cwe_id = 'CWE-78' AND technique_id = 'T1059';")
    
    if [ "$MAPPING" = "T1059" ]; then
        log_success "CWE-78 → T1059 mapping verified"
    else
        log_error "CWE-78 → T1059 mapping not found"
    fi
    
    # Check CWE-89 → T1190 (SQL Injection → Exploit Public-Facing)
    MAPPING=$(run_psql "SELECT technique_id FROM cwe_to_attack_mapping WHERE cwe_id = 'CWE-89' AND technique_id = 'T1190';")
    
    if [ "$MAPPING" = "T1190" ]; then
        log_success "CWE-89 → T1190 mapping verified"
    else
        log_error "CWE-89 → T1190 mapping not found"
    fi
}

check_vulnerability_data() {
    log_info "Checking vulnerability data..."
    
    VULN_COUNT=$(run_psql "SELECT COUNT(*) FROM threat_intelligence_vulnerabilities WHERE is_active = true;")
    
    if [ "$VULN_COUNT" -gt 0 ]; then
        log_success "Vulnerability data present: $VULN_COUNT active CVEs"
    else
        log_warning "No vulnerability data found. Run NVD sync first."
    fi
    
    # Check for specific high-profile CVEs
    SPRING4SHELL=$(run_psql "SELECT cve_id FROM threat_intelligence_vulnerabilities WHERE cve_id = 'CVE-2022-22965';")
    
    if [ "$SPRING4SHELL" = "CVE-2022-22965" ]; then
        log_success "Spring4Shell (CVE-2022-22965) found in database"
    else
        log_warning "Spring4Shell not in database (may not be synced yet)"
    fi
    
    LOG4SHELL=$(run_psql "SELECT cve_id FROM threat_intelligence_vulnerabilities WHERE cve_id = 'CVE-2021-44228';")
    
    if [ "$LOG4SHELL" = "CVE-2021-44228" ]; then
        log_success "Log4Shell (CVE-2021-44228) found in database"
    else
        log_warning "Log4Shell not in database (may not be synced yet)"
    fi
}

check_attack_techniques_enrichment() {
    log_info "Checking if correlations are enriched with ATT&CK techniques..."
    
    ENRICHED_COUNT=$(run_psql "SELECT COUNT(*) FROM threat_intelligence_correlations WHERE attack_techniques IS NOT NULL AND jsonb_array_length(attack_techniques) > 0;")
    
    if [ "$ENRICHED_COUNT" -gt 0 ]; then
        log_success "Found $ENRICHED_COUNT correlations with ATT&CK techniques"
        
        # Show sample enriched correlation
        SAMPLE=$(run_psql "SELECT c.cve_id, c.kill_chain_phase, c.attack_techniques::text FROM threat_intelligence_correlations c WHERE c.attack_techniques IS NOT NULL LIMIT 1;" | head -1)
        
        if [ -n "$SAMPLE" ]; then
            log_info "Sample enriched correlation: $SAMPLE"
        fi
    else
        log_warning "No enriched correlations found. Run MITRE sync after NVD sync."
    fi
}

check_kill_chain_phases() {
    log_info "Validating kill chain phase assignments..."
    
    PHASES=$(run_psql "SELECT DISTINCT kill_chain_phase FROM threat_intelligence_correlations WHERE kill_chain_phase IS NOT NULL;")
    
    if [ -n "$PHASES" ]; then
        log_success "Kill chain phases assigned:"
        echo "$PHASES" | while read -r phase; do
            COUNT=$(run_psql "SELECT COUNT(*) FROM threat_intelligence_correlations WHERE kill_chain_phase = '$phase';")
            log_info "  - $phase: $COUNT vulnerabilities"
        done
    else
        log_warning "No kill chain phases assigned yet"
    fi
}

################################################################################
# API Testing Functions
################################################################################

test_attack_path_api() {
    log_info "Testing attack path API endpoint..."
    
    if [ -z "$ADMIN_TOKEN" ]; then
        log_warning "Skipping API tests (no token)"
        return 0
    fi
    
    RESPONSE=$(curl -s -X GET "$API_URL/api/v1/threat-intel/attack-path" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json")
    
    # Check if response is valid JSON
    if echo "$RESPONSE" | jq empty 2>/dev/null; then
        TOTAL_VULNS=$(echo "$RESPONSE" | jq -r '.total_vulnerabilities // 0')
        PHASES=$(echo "$RESPONSE" | jq -r '.phases | length // 0')
        
        log_success "Attack path API responded: $TOTAL_VULNS vulnerabilities across $PHASES phases"
        
        # Show phase breakdown
        if [ "$PHASES" -gt 0 ]; then
            echo "$RESPONSE" | jq -r '.phases[] | "  - \(.phase): \(.vulnerability_count) vulns"'
        fi
    else
        log_error "Attack path API returned invalid JSON: $RESPONSE"
    fi
}

test_kev_statistics_api() {
    log_info "Testing CISA KEV statistics API..."
    
    if [ -z "$ADMIN_TOKEN" ]; then
        log_warning "Skipping API tests (no token)"
        return 0
    fi
    
    RESPONSE=$(curl -s -X GET "$API_URL/api/v1/threat-intel/kev/statistics" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json")
    
    if echo "$RESPONSE" | jq empty 2>/dev/null; then
        KEV_COUNT=$(echo "$RESPONSE" | jq -r '.total_kev_correlations // 0')
        CRITICAL=$(echo "$RESPONSE" | jq -r '.critical_count // 0')
        
        log_success "KEV statistics: $KEV_COUNT total, $CRITICAL critical"
    else
        log_error "KEV statistics API returned invalid JSON"
    fi
}

test_vulnerability_stats_api() {
    log_info "Testing vulnerability statistics API..."
    
    if [ -z "$ADMIN_TOKEN" ]; then
        log_warning "Skipping API tests (no token)"
        return 0
    fi
    
    RESPONSE=$(curl -s -X GET "$API_URL/api/v1/threat-intel/statistics" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json")
    
    if echo "$RESPONSE" | jq empty 2>/dev/null; then
        log_success "Vulnerability statistics API responded successfully"
        echo "$RESPONSE" | jq '.'
    else
        log_warning "Vulnerability statistics API not available yet"
    fi
}

################################################################################
# Manual Sync Functions
################################################################################

trigger_nvd_sync() {
    log_info "Triggering NVD sync (this may take several minutes)..."
    
    if [ -z "$ADMIN_TOKEN" ]; then
        log_warning "Cannot trigger sync without admin token"
        return 1
    fi
    
    RESPONSE=$(curl -s -X POST "$API_URL/api/v1/threat-intel/sync/nvd" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json")
    
    if echo "$RESPONSE" | jq empty 2>/dev/null; then
        STATUS=$(echo "$RESPONSE" | jq -r '.status // "unknown"')
        RECORDS=$(echo "$RESPONSE" | jq -r '.records_synced // 0')
        
        if [ "$STATUS" = "success" ]; then
            log_success "NVD sync completed: $RECORDS records synced"
        else
            log_error "NVD sync failed: $RESPONSE"
        fi
    else
        log_error "NVD sync request failed: $RESPONSE"
    fi
}

trigger_cisa_sync() {
    log_info "Triggering CISA KEV sync..."
    
    if [ -z "$ADMIN_TOKEN" ]; then
        log_warning "Cannot trigger sync without admin token"
        return 1
    fi
    
    RESPONSE=$(curl -s -X POST "$API_URL/api/v1/threat-intel/sync/cisa" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json")
    
    if echo "$RESPONSE" | jq empty 2>/dev/null; then
        STATUS=$(echo "$RESPONSE" | jq -r '.status // "unknown"')
        RECORDS=$(echo "$RESPONSE" | jq -r '.records_synced // 0')
        
        if [ "$STATUS" = "success" ]; then
            log_success "CISA KEV sync completed: $RECORDS records synced"
        else
            log_error "CISA sync failed: $RESPONSE"
        fi
    else
        log_error "CISA sync request failed: $RESPONSE"
    fi
}

trigger_mitre_sync() {
    log_info "Triggering MITRE ATT&CK sync..."
    
    if [ -z "$ADMIN_TOKEN" ]; then
        log_warning "Cannot trigger sync without admin token"
        return 1
    fi
    
    RESPONSE=$(curl -s -X POST "$API_URL/api/v1/threat-intel/sync/mitre" \
        -H "Authorization: Bearer $ADMIN_TOKEN" \
        -H "Content-Type: application/json")
    
    if echo "$RESPONSE" | jq empty 2>/dev/null; then
        STATUS=$(echo "$RESPONSE" | jq -r '.status // "unknown"')
        RECORDS=$(echo "$RESPONSE" | jq -r '.records_synced // 0')
        
        if [ "$STATUS" = "success" ]; then
            log_success "MITRE ATT&CK sync completed: $RECORDS records synced"
        else
            log_error "MITRE sync failed: $RESPONSE"
        fi
    else
        log_error "MITRE sync request failed: $RESPONSE"
    fi
}

################################################################################
# Test Execution Functions
################################################################################

run_database_tests() {
    echo ""
    log_info "========================================="
    log_info "DATABASE VALIDATION TESTS"
    log_info "========================================="
    
    check_mitre_data_populated
    check_specific_cwe_mappings
    check_vulnerability_data
    check_attack_techniques_enrichment
    check_kill_chain_phases
}

run_api_tests() {
    echo ""
    log_info "========================================="
    log_info "API ENDPOINT TESTS"
    log_info "========================================="
    
    test_attack_path_api
    test_kev_statistics_api
    test_vulnerability_stats_api
}

run_sync_tests() {
    echo ""
    log_info "========================================="
    log_info "THREAT INTELLIGENCE SYNC TESTS"
    log_info "========================================="
    
    # Ask user if they want to run syncs
    read -p "Run threat intelligence syncs? This may take 10-30 minutes. (y/N): " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        trigger_nvd_sync
        sleep 5
        trigger_cisa_sync
        sleep 5
        trigger_mitre_sync
        sleep 10
        
        log_info "Re-running validation after sync..."
        run_database_tests
    else
        log_info "Skipping sync tests"
    fi
}

create_test_artifacts() {
    echo ""
    log_info "========================================="
    log_info "CREATING VULNERABLE TEST ARTIFACTS"
    log_info "========================================="
    
    create_vulnerable_package_json
    create_vulnerable_requirements_txt
    create_vulnerable_pom_xml
    create_vulnerable_gemfile
    
    log_success "All test artifacts created in: $TEST_DIR"
    log_info "You can now upload these files to test vulnerability scanning"
}

################################################################################
# SQL Query Examples
################################################################################

show_query_examples() {
    echo ""
    log_info "========================================="
    log_info "USEFUL SQL QUERIES FOR VALIDATION"
    log_info "========================================="
    
    echo ""
    log_info "1. View attack surface by kill chain phase:"
    echo "   SELECT * FROM attack_surface_by_phase;"
    
    echo ""
    log_info "2. View technique coverage:"
    echo "   SELECT * FROM technique_coverage LIMIT 10;"
    
    echo ""
    log_info "3. Get attack techniques for a CVE:"
    echo "   SELECT * FROM get_attack_techniques_for_cve('CVE-2022-22965');"
    
    echo ""
    log_info "4. View CWE → ATT&CK mappings:"
    echo "   SELECT * FROM cwe_to_attack_mapping ORDER BY confidence DESC LIMIT 20;"
    
    echo ""
    log_info "5. View enriched correlations:"
    echo "   SELECT cve_id, kill_chain_phase, attack_techniques"
    echo "   FROM threat_intelligence_correlations"
    echo "   WHERE attack_techniques IS NOT NULL LIMIT 5;"
}

################################################################################
# Main Execution
################################################################################

main() {
    echo ""
    log_info "========================================="
    log_info "THREAT INTELLIGENCE TEST SUITE"
    log_info "========================================="
    echo ""
    
    # Check prerequisites
    check_prerequisites
    
    # Get admin token
    get_admin_token || true
    
    # Create test artifacts
    create_test_artifacts
    
    # Run database tests
    run_database_tests
    
    # Run API tests
    run_api_tests
    
    # Optionally run syncs
    run_sync_tests
    
    # Show query examples
    show_query_examples
    
    # Summary
    echo ""
    log_info "========================================="
    log_info "TEST SUMMARY"
    log_info "========================================="
    log_success "Passed: $PASSED tests"
    if [ "$FAILED" -gt 0 ]; then
        log_error "Failed: $FAILED tests"
    fi
    
    echo ""
    log_info "Next steps:"
    log_info "1. Upload test artifacts from: $TEST_DIR"
    log_info "2. Run vulnerability scans"
    log_info "3. Check correlations with ATT&CK mappings"
    log_info "4. View attack path analysis in UI"
    
    if [ "$FAILED" -gt 0 ]; then
        exit 1
    fi
}

# Run main function
main "$@"
