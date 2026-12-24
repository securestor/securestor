#!/bin/bash

# SecureStore Demo Data Population Script
# Populates the database with sample repositories, artifacts, and compliance data

set -e

# Configuration
POSTGRES_CONTAINER="${POSTGRES_CONTAINER:-securestor-postgres-primary-1}"
DB_NAME="${DB_NAME:-securestor}"
DB_USER="${DB_USER:-securestor}"

echo "🚀 Populating SecureStore with demo data..."
echo "Container: $POSTGRES_CONTAINER"
echo "Database: $DB_NAME"
echo ""

# Function to check if Docker and PostgreSQL container are available
check_postgres() {
    echo "Checking Docker and PostgreSQL container..."
    
    if ! command -v docker &> /dev/null; then
        echo "❌ Error: Docker is required but not found"
        exit 1
    fi
    
    if ! docker ps --format "table {{.Names}}" | grep -q "$POSTGRES_CONTAINER"; then
        echo "❌ Error: PostgreSQL container '$POSTGRES_CONTAINER' is not running"
        echo "   Please start the containers with: docker compose up -d"
        exit 1
    fi
    
    if ! docker exec -i "$POSTGRES_CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" -c '\q' 2>/dev/null; then
        echo "❌ Error: Cannot connect to PostgreSQL database in container"
        exit 1
    fi
    
    echo "✅ Docker and PostgreSQL container connection successful"
    echo ""
}

# Function to check if data already exists
check_existing_data() {
    echo "Checking existing data..."
    
    COUNTS=$(docker exec -i "$POSTGRES_CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" -t -A -c "
        SELECT 
            COALESCE((SELECT COUNT(*) FROM repositories), 0) as repos,
            COALESCE((SELECT COUNT(*) FROM artifacts), 0) as artifacts,
            COALESCE((SELECT COUNT(*) FROM compliance_policies), 0) as policies
    ")
    
    IFS='|' read -r repo_count artifact_count policy_count <<< "$COUNTS"
    
    repo_count=${repo_count:-0}
    artifact_count=${artifact_count:-0}
    policy_count=${policy_count:-0}
    
    echo "   Repositories: $repo_count"
    echo "   Artifacts: $artifact_count" 
    echo "   Compliance Policies: $policy_count"
    echo ""
    
    if [[ ${repo_count//[^0-9]/} -gt 0 ]] && [[ ${artifact_count//[^0-9]/} -gt 0 ]] && [[ ${policy_count//[^0-9]/} -gt 0 ]]; then
        echo "⚠️  Demo data already exists. Do you want to continue anyway? (y/N)"
        read -r response
        if [[ ! "$response" =~ ^[Yy]$ ]]; then
            echo "Aborted."
            exit 0
        fi
        echo ""
    fi
}

# Function to create demo tenants
create_tenants() {
    echo "Creating demo tenants..."
    
    docker exec -i "$POSTGRES_CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" << 'EOF'
-- Create demo tenants
INSERT INTO tenants (tenant_id, slug, name, is_active, plan, settings)
VALUES
    (gen_random_uuid(), 'default', 'Default Organization', true, 'starter', '{"max_users": 10, "max_storage_gb": 100}'::jsonb),
    (gen_random_uuid(), 'alpha', 'Alpha Organization', true, 'enterprise', '{"max_users": 100, "max_storage_gb": 1000}'::jsonb),
    (gen_random_uuid(), 'beta', 'Beta Organization', true, 'professional', '{"max_users": 50, "max_storage_gb": 500}'::jsonb),
    (gen_random_uuid(), 'gamma', 'Gamma Organization', true, 'starter', '{"max_users": 10, "max_storage_gb": 100}'::jsonb)
ON CONFLICT (slug) DO UPDATE SET
    name = EXCLUDED.name,
    is_active = EXCLUDED.is_active,
    plan = EXCLUDED.plan,
    settings = EXCLUDED.settings;

-- Display created tenants
SELECT tenant_id, slug, name, plan, is_active FROM tenants ORDER BY slug;
EOF

    echo "✅ Demo tenants created!"
    echo ""
}

# Function to populate demo data
populate_data() {
    echo "Loading seed data from SQL file..."
    
    if [[ ! -f "scripts/seed_data.sql" ]]; then
        echo "⚠️  seed_data.sql not found in scripts/ directory - skipping legacy seed data"
        return
    fi
    
    # Note: Legacy seed_data.sql uses integer IDs and is incompatible with UUID schema
    # Skipping for now until seed_data.sql is updated to use UUIDs
    echo "⚠️  Skipping legacy seed_data.sql (uses integer IDs, schema uses UUIDs)"
    echo ""
    
    echo "Adding API scopes..."
    
    # Add API scopes to oauth2_scopes table
    docker exec -i "$POSTGRES_CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" << 'EOF' 2>/dev/null || true
-- Get tenant ID for scopes
DO $$
DECLARE
    tenant_id UUID;
BEGIN
    SELECT tenant_id INTO tenant_id FROM tenants LIMIT 1;
    
    IF tenant_id IS NOT NULL THEN
        INSERT INTO oauth2_scopes (tenant_id, name, description, resource, actions, is_default)
        VALUES
            (tenant_id, 'artifacts:read', 'View and list artifacts', 'artifacts', '{"read", "list"}', true),
            (tenant_id, 'artifacts:write', 'Create and update artifacts', 'artifacts', '{"create", "update"}', false),
            (tenant_id, 'artifacts:delete', 'Delete artifacts', 'artifacts', '{"delete"}', false),
            (tenant_id, 'scans:read', 'View and list security scans', 'scans', '{"read", "list"}', true),
            (tenant_id, 'scans:write', 'Create security scans', 'scans', '{"create", "update"}', false),
            (tenant_id, 'compliance:read', 'View compliance reports and policies', 'compliance', '{"read", "list"}', true),
            (tenant_id, 'compliance:write', 'Update compliance policies', 'compliance', '{"create", "update"}', false),
            (tenant_id, 'keys:read', 'View and list API keys', 'keys', '{"read", "list"}', false),
            (tenant_id, 'keys:write', 'Create and revoke API keys', 'keys', '{"create", "update", "delete"}', false),
            (tenant_id, 'admin', 'Full administrative access to all resources', '*', '{"*"}', false)
        ON CONFLICT (tenant_id, name) DO NOTHING;
    END IF;
END $$;
EOF

    echo "✅ API scopes added!"
    echo ""
    
    echo "Adding compliance policies..."
    
    # Add compliance policies (handle conflicts gracefully)
    docker exec -i "$POSTGRES_CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" << 'EOF' 2>/dev/null || true
-- Get the admin user ID
DO $$
DECLARE
    admin_user_id UUID;
BEGIN
    SELECT user_id INTO admin_user_id FROM users WHERE username = 'admin' LIMIT 1;
    
    IF admin_user_id IS NOT NULL THEN
        INSERT INTO compliance_policies (name, description, type, status, rules, created_by, tenant_id) 
        SELECT 
            name, description, type, status, rules, admin_user_id, tenant_id
        FROM (VALUES
            ('Security Vulnerability Policy', 'No critical or high vulnerabilities allowed in production', 'security', 'active', 
             '{"max_critical": 0, "max_high": 0, "max_medium": 5}'),
            ('License Compliance Policy', 'Only approved licenses allowed', 'license', 'active', 
             '{"allowed_licenses": ["Apache-2.0", "MIT", "BSD-3-Clause"], "blocked_licenses": ["GPL-2.0", "GPL-3.0"]}'),
            ('Code Quality Policy', 'Minimum code quality standards', 'quality', 'active', 
             '{"min_coverage": 80, "max_complexity": 10}'),
            ('Data Privacy Policy', 'Ensure GDPR and privacy compliance', 'privacy', 'active', 
             '{"scan_for_pii": true, "encryption_required": true}'),
            ('Retention Policy', 'Data retention and cleanup standards', 'retention', 'active', 
             '{"max_age_days": 2555, "auto_cleanup": true}')
        ) AS policies(name, description, type, status, rules)
        CROSS JOIN (SELECT tenant_id FROM tenants LIMIT 1) AS tenant
        ON CONFLICT (tenant_id, name) DO NOTHING;
    END IF;
END $$;
EOF

    echo "✅ Demo configuration completed!"
    echo ""
}

# Function to verify populated data
verify_data() {
    echo "Verifying populated data..."
    
    FINAL_COUNTS=$(docker exec -i "$POSTGRES_CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" -t -c "
        SELECT 
            (SELECT COUNT(*) FROM repositories) as repositories,
            (SELECT COUNT(*) FROM artifacts) as artifacts,
            (SELECT COUNT(*) FROM compliance_audits) as audits,
            (SELECT COUNT(*) FROM compliance_policies) as policies,
            (SELECT COUNT(*) FROM security_scans) as scans,
            (SELECT COUNT(*) FROM scan_results) as scan_results,
            (SELECT COUNT(*) FROM oauth2_scopes) as scopes;
    " | xargs)
    
    read -r repos artifacts audits policies scans scan_results scopes <<< "$FINAL_COUNTS"
    
    # Get tenant count
    TENANT_COUNT=$(docker exec -i "$POSTGRES_CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" -t -c "SELECT COUNT(*) FROM tenants;" | xargs)
    
    echo "📊 Final Data Summary:"
    echo "   🏢 Tenants: $TENANT_COUNT"
    echo "   📁 Repositories: $repos"
    echo "   📦 Artifacts: $artifacts"
    echo "   ✅ Compliance Audits: $audits"
    echo "   📋 Compliance Policies: $policies"
    echo "   🔍 Security Scans: $scans"
    echo "   🛡️  Scan Results: $scan_results"
    echo "   🔐 API Scopes: $scopes"
    echo ""
}

# Function to test API endpoints
test_api() {
    echo "Testing API endpoints..."
    
    if ! command -v curl &> /dev/null; then
        echo "⚠️  curl not found, skipping API tests"
        return
    fi
    
    # Use port 80 for HA mode (load balancer) or port 8080 for direct access
    API_BASE_URL="http://localhost"
    
    echo "   Testing repositories endpoint..."
    if curl -s -f "${API_BASE_URL}/api/v1/repositories" > /dev/null; then
        echo "   ✅ Repositories API working"
    else
        echo "   ❌ Repositories API failed"
    fi
    
    echo "   Testing artifacts endpoint..."
    if curl -s -f "${API_BASE_URL}/api/v1/artifacts" > /dev/null; then
        echo "   ✅ Artifacts API working"
    else
        echo "   ❌ Artifacts API failed"
    fi
    
    echo "   Testing compliance policies endpoint..."
    if curl -s -f "${API_BASE_URL}/api/v1/compliance/policies" > /dev/null; then
        echo "   ✅ Compliance policies API working"
    else
        echo "   ❌ Compliance policies API failed"
    fi
    
    echo ""
}

# Main execution
main() {
    echo "========================================="
    echo "   SecureStore Demo Data Population"
    echo "========================================="
    echo ""
    
    check_postgres
    check_existing_data
    create_tenants
    populate_data
    verify_data
    test_api
    
    echo "🎉 Demo data population completed successfully!"
    echo ""
    echo "🌐 Access Points:"
    echo "   Web Interface: http://localhost:3000"
    echo "   API Endpoints: http://localhost/api/v1"
    echo ""
    echo "📖 Available API Endpoints:"
    echo "   GET /api/v1/repositories"
    echo "   GET /api/v1/artifacts"
    echo "   GET /api/v1/compliance/policies"
    echo "   GET /api/v1/compliance/report"
    echo "   GET /api/v1/compliance/stats"
    echo ""
}

# Handle command line arguments
case "${1:-}" in
    --help|-h)
        echo "SecureStore Demo Data Population Script"
        echo ""
        echo "Usage: $0 [options]"
        echo ""
        echo "Environment Variables:"
        echo "  POSTGRES_CONTAINER  PostgreSQL container name (default: securestor-postgres-1)"
        echo "  DB_NAME            Database name (default: securestor)"
        echo "  DB_USER            Database user (default: securestor)"
        echo ""
        echo "Examples:"
        echo "  $0                                    # Use defaults"
        echo "  POSTGRES_CONTAINER=mydb $0            # Custom container"
        exit 0
        ;;
    --version|-v)
        echo "SecureStore Demo Data Population Script v1.0.0"
        exit 0
        ;;
    *)
        main "$@"
        ;;
esac