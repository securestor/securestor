#!/bin/bash
# Production Tenant Initialization Script (Docker-aware version)
# Ensures essential tenants exist in production deployments
# Safe to run multiple times (idempotent)

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
DB_HOST="${DB_HOST:-localhost}"
DB_PORT="${DB_PORT:-5432}"
DB_NAME="${DB_NAME:-securestor}"
DB_USER="${DB_USER:-securestor}"
DB_PASSWORD="${DB_PASSWORD:-securestor123}"
DOCKER_CONTAINER="${DOCKER_CONTAINER:-securestor-postgres-primary-1}"

echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║   SecureStore - Production Tenant Initialization          ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""

# Detect if running in Docker environment
USE_DOCKER=false
if docker ps --format '{{.Names}}' 2>/dev/null | grep -q "$DOCKER_CONTAINER"; then
    USE_DOCKER=true
    echo -e "${BLUE}🐳 Docker container detected: $DOCKER_CONTAINER${NC}"
    echo "   Using docker exec for database access"
elif command -v psql &> /dev/null; then
    echo -e "${BLUE}💻 Using local psql client${NC}"
    echo -e "${YELLOW}📋 Database configuration:${NC}"
    echo "   Host: $DB_HOST"
    echo "   Port: $DB_PORT"
    echo "   Database: $DB_NAME"
    echo "   User: $DB_USER"
else
    echo -e "${RED}❌ Error: Neither Docker container nor psql found${NC}"
    echo "   Options:"
    echo "   1. Install PostgreSQL client: brew install postgresql (macOS)"
    echo "   2. Set DOCKER_CONTAINER environment variable"
    echo "   3. Ensure Docker container is running"
    exit 1
fi
echo ""

# Function to run SQL command
run_sql() {
    local sql="$1"
    if [ "$USE_DOCKER" = true ]; then
        docker exec -i "$DOCKER_CONTAINER" sh -c "PGPASSWORD=$DB_PASSWORD psql -U $DB_USER -d $DB_NAME -c \"$sql\""
    else
        PGPASSWORD=$DB_PASSWORD psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -c "$sql"
    fi
}

# Function to run SQL from stdin
run_sql_file() {
    if [ "$USE_DOCKER" = true ]; then
        docker exec -i "$DOCKER_CONTAINER" sh -c "PGPASSWORD=$DB_PASSWORD psql -U $DB_USER -d $DB_NAME"
    else
        PGPASSWORD=$DB_PASSWORD psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME"
    fi
}

# Test database connection
echo -e "${BLUE}🔌 Testing database connection...${NC}"
if ! run_sql "SELECT 1;" > /dev/null 2>&1; then
    echo -e "${RED}❌ Failed to connect to database${NC}"
    echo "   Please check your database credentials and connection"
    exit 1
fi
echo -e "${GREEN}✅ Database connection successful${NC}"
echo ""

# Run migration 032 (creates default and admin tenants)
echo -e "${BLUE}🚀 Running tenant initialization migration...${NC}"
run_sql_file <<'EOF'
-- Migration 032: Seed Default Tenants (Idempotent)

INSERT INTO tenants (
    tenant_id, name, slug, description, contact_email, is_active, 
    plan, max_users, max_repositories, features, settings
)
VALUES (
    '00000000-0000-0000-0000-000000000001',
    'Default Tenant',
    'default',
    'Default tenant for non-subdomain access',
    'admin@securestor.local',
    true,
    'enterprise',
    1000,
    10000,
    ARRAY['all']::text[],
    '{"security":{"mfa_required":false,"password_min_length":12}}'::jsonb
)
ON CONFLICT (slug) DO UPDATE SET updated_at = NOW();

INSERT INTO tenants (
    tenant_id, name, slug, description, contact_email, is_active,
    plan, max_users, max_repositories, features, settings
)
VALUES (
    '11111111-1111-1111-1111-111111111111',
    'Admin Organization',
    'admin',
    'Administrative tenant for system management',
    'admin@securestor.local',
    true,
    'enterprise',
    100,
    1000,
    ARRAY['all']::text[],
    '{"security":{"mfa_required":true,"password_min_length":16}}'::jsonb
)
ON CONFLICT (slug) DO UPDATE SET updated_at = NOW();

-- Create index if not exists
CREATE INDEX IF NOT EXISTS idx_tenants_slug_active ON tenants(slug, is_active);
EOF

if [ $? -eq 0 ]; then
    echo -e "${GREEN}✅ Tenant initialization complete${NC}"
else
    echo -e "${RED}❌ Failed to initialize tenants${NC}"
    exit 1
fi
echo ""

# Verify tenants
echo -e "${BLUE}🔍 Verifying tenant creation...${NC}"
TENANT_CHECK=$(run_sql "SELECT COUNT(*) FROM tenants WHERE slug IN ('default', 'admin');" 2>/dev/null | grep -o '[0-9]\+' | head -1)

if [ "$TENANT_CHECK" -ge 2 ]; then
    echo -e "${GREEN}✅ Both default and admin tenants verified${NC}"
    
    # Show tenant details
    echo ""
    echo -e "${BLUE}📊 Tenant Summary:${NC}"
    run_sql "
        SELECT 
            LEFT(tenant_id::text, 8) as id,
            name,
            slug,
            plan,
            is_active as active,
            max_users,
            max_repositories as max_repos
        FROM tenants 
        WHERE slug IN ('default', 'admin')
        ORDER BY slug;
    "
else
    echo -e "${RED}❌ Warning: Expected 2 tenants, found ${TENANT_CHECK:-0}${NC}"
    exit 1
fi

echo ""
echo -e "${GREEN}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║              ✅ Tenant Initialization Complete              ║${NC}"
echo -e "${GREEN}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${YELLOW}📝 Next Steps:${NC}"
echo "   1. Test tenant validation:"
echo "      curl http://localhost/api/v1/tenants/validate/default"
echo "      curl http://localhost/api/v1/tenants/validate/admin"
echo ""
echo "   2. Access the application:"
echo "      Default: https://securestor.io (or http://localhost)"
echo "      Admin:   https://admin.securestor.io (or http://admin.localhost)"
echo ""
echo "   3. Login with default credentials:"
echo "      Username: admin"
echo "      Password: admin123"
echo "      Tenant:   admin"
echo ""
echo -e "${RED}   ⚠️  IMPORTANT: Change default password immediately!${NC}"
echo ""
echo -e "${YELLOW}📚 For more information, see:${NC}"
echo "   - PRODUCTION_TENANT_MANAGEMENT.md"
echo "   - SAAS_DEPLOYMENT_GUIDE.md"
echo ""
