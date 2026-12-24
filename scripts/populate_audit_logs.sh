#!/bin/bash

# Direct Database Population for Dashboard Metrics
# This script directly inserts audit log records into the database

set -e

echo "🔧 Populating Audit Logs for Dashboard Metrics"
echo "=============================================="

# Database connection parameters (adjust if needed)
DB_HOST="localhost"
DB_PORT="5432"
DB_NAME="securestor"
DB_USER="securestor"
DB_PASSWORD="securestor"

# Colors for output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m'

print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

# Check if psql is available
if ! command -v psql &> /dev/null; then
    print_warning "psql not found. Trying alternative approach..."
    
    # Try using docker if SecureStore is running in container
    if docker ps | grep -q postgres; then
        POSTGRES_CONTAINER=$(docker ps --format "{{.Names}}" | grep postgres | head -1)
        print_status "Found PostgreSQL container: $POSTGRES_CONTAINER"
        PSQL_CMD="docker exec -i $POSTGRES_CONTAINER psql -U $DB_USER -d $DB_NAME"
    else
        print_warning "No PostgreSQL access found. Please ensure PostgreSQL is accessible."
        exit 1
    fi
else
    PSQL_CMD="psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME"
fi

print_status "Inserting sample audit log records..."

# Create SQL to insert sample audit logs for today
SQL_SCRIPT="
-- Insert download activity for today
INSERT INTO audit_logs (event_type, resource_id, resource_type, user_id, action, timestamp, ip_address) VALUES
('artifact_access', '14', 'artifact', 'alice.developer@company.com', 'download', NOW() - INTERVAL '2 hours', '192.168.1.100'),
('artifact_access', '15', 'artifact', 'bob.devops@company.com', 'download', NOW() - INTERVAL '3 hours', '192.168.1.101'),
('artifact_access', '17', 'artifact', 'charlie.security@company.com', 'download', NOW() - INTERVAL '1 hour', '192.168.1.102'),
('artifact_access', '18', 'artifact', 'diana.architect@company.com', 'download', NOW() - INTERVAL '4 hours', '192.168.1.103'),
('artifact_access', '19', 'artifact', 'eve.tester@company.com', 'download', NOW() - INTERVAL '30 minutes', '192.168.1.104'),
('artifact_access', '20', 'artifact', 'alice.developer@company.com', 'download', NOW() - INTERVAL '5 hours', '192.168.1.100'),
('artifact_access', '21', 'artifact', 'bob.devops@company.com', 'download', NOW() - INTERVAL '6 hours', '192.168.1.101'),
('artifact_access', '22', 'artifact', 'charlie.security@company.com', 'download', NOW() - INTERVAL '7 hours', '192.168.1.102');

-- Insert user activity for today  
INSERT INTO audit_logs (event_type, resource_id, resource_type, user_id, action, timestamp, ip_address) VALUES
('user_session', 'dashboard', 'system', 'alice.developer@company.com', 'login', NOW() - INTERVAL '8 hours', '192.168.1.100'),
('user_session', 'dashboard', 'system', 'bob.devops@company.com', 'login', NOW() - INTERVAL '7 hours', '192.168.1.101'),
('user_session', 'dashboard', 'system', 'charlie.security@company.com', 'login', NOW() - INTERVAL '6 hours', '192.168.1.102'),
('user_session', 'dashboard', 'system', 'diana.architect@company.com', 'login', NOW() - INTERVAL '5 hours', '192.168.1.103'),
('user_session', 'dashboard', 'system', 'eve.tester@company.com', 'login', NOW() - INTERVAL '4 hours', '192.168.1.104'),
('page_view', 'dashboard', 'system', 'alice.developer@company.com', 'view', NOW() - INTERVAL '3 hours', '192.168.1.100'),
('page_view', 'repositories', 'system', 'bob.devops@company.com', 'view', NOW() - INTERVAL '2 hours', '192.168.1.101'),
('search', 'artifacts', 'system', 'charlie.security@company.com', 'search', NOW() - INTERVAL '1 hour', '192.168.1.102'),
('compliance_check', 'policies', 'system', 'diana.architect@company.com', 'check', NOW() - INTERVAL '30 minutes', '192.168.1.103'),
('report_generation', 'compliance', 'system', 'eve.tester@company.com', 'generate', NOW() - INTERVAL '15 minutes', '192.168.1.104');

-- Insert some historical data for trend calculations
INSERT INTO audit_logs (event_type, resource_id, resource_type, user_id, action, timestamp, ip_address) VALUES
('artifact_access', '14', 'artifact', 'user1@company.com', 'download', NOW() - INTERVAL '1 day', '192.168.1.200'),
('artifact_access', '15', 'artifact', 'user2@company.com', 'download', NOW() - INTERVAL '1 day', '192.168.1.201'),
('artifact_access', '16', 'artifact', 'user3@company.com', 'download', NOW() - INTERVAL '2 days', '192.168.1.202'),
('user_session', 'dashboard', 'system', 'user1@company.com', 'login', NOW() - INTERVAL '1 day', '192.168.1.200'),
('user_session', 'dashboard', 'system', 'user2@company.com', 'login', NOW() - INTERVAL '1 day', '192.168.1.201'),
('user_session', 'dashboard', 'system', 'user3@company.com', 'login', NOW() - INTERVAL '2 days', '192.168.1.202');
"

# Execute the SQL
echo "$SQL_SCRIPT" | $PSQL_CMD

if [ $? -eq 0 ]; then
    print_success "Successfully inserted audit log records"
    
    print_status "Checking audit log counts..."
    echo "SELECT 
        COUNT(*) as total_logs,
        COUNT(CASE WHEN action = 'download' AND timestamp >= CURRENT_DATE THEN 1 END) as downloads_today,
        COUNT(DISTINCT CASE WHEN timestamp >= CURRENT_DATE THEN user_id END) as active_users_today
    FROM audit_logs;" | $PSQL_CMD
    
    print_status "Checking updated dashboard stats..."
    sleep 2  # Give the system a moment to process
    
    curl -s "http://localhost:8080/api/v1/stats/dashboard" | jq '{
        totalArtifacts,
        downloadsToday,
        activeUsers,
        trends
    }'
    
    print_success "Dashboard metrics should now show realistic numbers!"
    
else
    print_warning "Failed to insert audit log records"
    print_warning "Make sure PostgreSQL is running and accessible"
    print_warning "You may need to adjust the database connection parameters in this script"
fi