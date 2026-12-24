#!/bin/bash

# Test Data Insertion Script for SecureStore
# This script inserts sample data for development and testing purposes
# DO NOT run this on production databases

# Database connection parameters (can be overridden by environment variables)
DB_HOST=${DB_HOST:-localhost}
DB_PORT=${DB_PORT:-5432}
DB_USER=${DB_USER:-postgres}
DB_PASS=${DB_PASS:-password}
DB_NAME=${DB_NAME:-securestor_test}

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${YELLOW}SecureStore Test Data Insertion Script${NC}"
echo "==========================================="

# Check if psql is available
if ! command -v psql &> /dev/null; then
    echo -e "${RED}Error: psql is not installed or not in PATH${NC}"
    exit 1
fi

# Test database connection
echo "Testing database connection..."
if ! PGPASSWORD=$DB_PASS psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME -c "\q" 2>/dev/null; then
    echo -e "${RED}Error: Cannot connect to database. Please check your connection parameters.${NC}"
    echo "Connection string: postgresql://$DB_USER:***@$DB_HOST:$DB_PORT/$DB_NAME"
    exit 1
fi

echo -e "${GREEN}Database connection successful!${NC}"

# Insert test data
echo "Inserting test data..."

PGPASSWORD=$DB_PASS psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME << 'EOF'
-- Insert test tenant
INSERT INTO tenants_uuid (tenant_id, tenant_name, contact_email, logo_url, status) 
VALUES (
    '550e8400-e29b-41d4-a716-446655440000',
    'Acme Corporation', 
    'admin@acme.com', 
    'https://acme.com/logo.png', 
    'active'
) ON CONFLICT (tenant_name) DO NOTHING;

-- Insert test users
INSERT INTO users_uuid (user_id, tenant_id, username, email, first_name, last_name, display_name, is_active, is_email_verified, password_hash) 
VALUES 
    (
        '550e8400-e29b-41d4-a716-446655440001',
        '550e8400-e29b-41d4-a716-446655440000',
        'admin',
        'admin@acme.com',
        'System',
        'Administrator',
        'System Administrator',
        true,
        true,
        '$2a$10$example.hash.for.development.only'
    ),
    (
        '550e8400-e29b-41d4-a716-446655440002',
        '550e8400-e29b-41d4-a716-446655440000',
        'developer',
        'dev@acme.com',
        'John',
        'Developer',
        'John Developer',
        true,
        true,
        '$2a$10$example.hash.for.development.only'
    ),
    (
        '550e8400-e29b-41d4-a716-446655440003',
        '550e8400-e29b-41d4-a716-446655440000',
        'security_officer',
        'security@acme.com',
        'Jane',
        'Security',
        'Jane Security Officer',
        true,
        true,
        '$2a$10$example.hash.for.development.only'
    )
ON CONFLICT (tenant_id, username) DO NOTHING;

-- Insert test repositories
INSERT INTO repositories_uuid (repository_id, tenant_id, name, type, description) 
VALUES 
    (
        '660e8400-e29b-41d4-a716-446655440000',
        '550e8400-e29b-41d4-a716-446655440000',
        'maven-central-mirror',
        'maven',
        'Maven Central Repository Mirror for secure artifact management'
    ),
    (
        '660e8400-e29b-41d4-a716-446655440001',
        '550e8400-e29b-41d4-a716-446655440000',
        'npm-registry-mirror',
        'npm',
        'NPM Registry Mirror for Node.js packages'
    ),
    (
        '660e8400-e29b-41d4-a716-446655440002',
        '550e8400-e29b-41d4-a716-446655440000',
        'docker-hub-mirror',
        'docker',
        'Docker Hub Mirror for container images'
    ),
    (
        '660e8400-e29b-41d4-a716-446655440003',
        '550e8400-e29b-41d4-a716-446655440000',
        'private-releases',
        'maven',
        'Private Maven repository for internal releases'
    )
ON CONFLICT (tenant_id, name) DO NOTHING;

-- Insert test artifacts
INSERT INTO artifacts_uuid (artifact_id, tenant_id, repository_id, name, version, type, size, checksum, uploaded_by) 
VALUES 
    (
        '770e8400-e29b-41d4-a716-446655440000',
        '550e8400-e29b-41d4-a716-446655440000',
        '660e8400-e29b-41d4-a716-446655440000',
        'commons-collections',
        '3.2.1',
        'jar',
        561000,
        'f951934aa5ae5a88d7e6dfaa9d32f368',
        '550e8400-e29b-41d4-a716-446655440002'
    ),
    (
        '770e8400-e29b-41d4-a716-446655440001',
        '550e8400-e29b-41d4-a716-446655440000',
        '660e8400-e29b-41d4-a716-446655440000',
        'log4j-core',
        '2.14.1',
        'jar',
        1698000,
        'abc123def456789012345678901234567890abcd',
        '550e8400-e29b-41d4-a716-446655440002'
    ),
    (
        '770e8400-e29b-41d4-a716-446655440002',
        '550e8400-e29b-41d4-a716-446655440000',
        '660e8400-e29b-41d4-a716-446655440001',
        'express',
        '4.18.2',
        'npm',
        215000,
        'def456789012345678901234567890abcdef12',
        '550e8400-e29b-41d4-a716-446655440002'
    ),
    (
        '770e8400-e29b-41d4-a716-446655440003',
        '550e8400-e29b-41d4-a716-446655440000',
        '660e8400-e29b-41d4-a716-446655440002',
        'nginx',
        'latest',
        'docker',
        142000000,
        '123456789012345678901234567890123456789012345678901234567890abcd',
        '550e8400-e29b-41d4-a716-446655440001'
    )
ON CONFLICT (tenant_id, repository_id, name, version) DO NOTHING;

\echo 'Test data insertion completed!'

-- Display summary
\echo ''
\echo 'Data Summary:'
\echo '============='

SELECT 'Tenants' as table_name, COUNT(*) as record_count FROM tenants_uuid
UNION ALL
SELECT 'Users', COUNT(*) FROM users_uuid
UNION ALL  
SELECT 'Repositories', COUNT(*) FROM repositories_uuid
UNION ALL
SELECT 'Artifacts', COUNT(*) FROM artifacts_uuid;

\echo ''
\echo 'Test Users Created:'
\echo 'Username: admin, Email: admin@acme.com'
\echo 'Username: developer, Email: dev@acme.com'  
\echo 'Username: security_officer, Email: security@acme.com'
\echo ''
\echo 'Note: All passwords are set to development hash. Update in production!'

EOF

if [ $? -eq 0 ]; then
    echo -e "${GREEN}Test data insertion completed successfully!${NC}"
    echo -e "${YELLOW}WARNING: This data is for development/testing only. Do not use in production.${NC}"
else
    echo -e "${RED}Test data insertion failed!${NC}"
    exit 1
fi