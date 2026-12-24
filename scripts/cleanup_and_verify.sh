#!/bin/bash

# Script to clean up default tenant and verify setup

set -e

echo "======================================"
echo "Step 1: Getting Default Tenant ID"
echo "======================================"

# Get the actual default tenant ID from database
DEFAULT_TENANT_ID=$(docker-compose exec -T postgres-primary psql -U securestor -d securestor -t -c "SELECT tenant_id FROM tenants WHERE slug = 'default';" | tr -d ' \n')

if [ -z "$DEFAULT_TENANT_ID" ]; then
    echo "❌ Default tenant not found! Please check your database."
    exit 1
fi

echo "Default tenant ID: ${DEFAULT_TENANT_ID}"
echo "✅ Tenant found"

echo ""
echo "======================================"
echo "Step 2: Cleaning Database"
echo "======================================"

# Delete artifacts and related data
docker-compose exec -T postgres-primary psql -U securestor -d securestor << EOF
-- Delete artifact dependencies first
DELETE FROM scan_results WHERE artifact_id IN (SELECT artifact_id FROM artifacts WHERE tenant_id = '${DEFAULT_TENANT_ID}');
DELETE FROM vulnerabilities WHERE artifact_id IN (SELECT artifact_id FROM artifacts WHERE tenant_id = '${DEFAULT_TENANT_ID}');
DELETE FROM compliance WHERE artifact_id IN (SELECT artifact_id FROM artifacts WHERE tenant_id = '${DEFAULT_TENANT_ID}');

-- Delete artifacts
DELETE FROM artifacts WHERE tenant_id = '${DEFAULT_TENANT_ID}';

-- Delete repositories
DELETE FROM repositories WHERE tenant_id = '${DEFAULT_TENANT_ID}';

-- Verify counts
SELECT 
    (SELECT COUNT(*) FROM artifacts WHERE tenant_id = '${DEFAULT_TENANT_ID}') as remaining_artifacts,
    (SELECT COUNT(*) FROM repositories WHERE tenant_id = '${DEFAULT_TENANT_ID}') as remaining_repositories;
EOF

echo ""
echo "✅ Database cleaned"

echo ""
echo "======================================"
echo "Step 2: Clearing Cache"
echo "======================================"

docker-compose exec -T redis-master redis-cli FLUSHDB > /dev/null

echo "✅ Redis cache cleared"

echo ""
echo "======================================"
echo "Step 3: Creating Remote Proxy Repos"
echo "======================================"

# Insert repositories directly into database
docker-compose exec -T postgres-primary psql -U securestor -d securestor << EOF
-- Create NPM remote proxy repository
INSERT INTO repositories (
    repository_id, tenant_id, name, type, description, 
    public_access, enable_indexing, remote_url, status,
    settings, created_at, updated_at
) VALUES (
    gen_random_uuid(),
    '${DEFAULT_TENANT_ID}',
    'npm-proxy',
    'npm',
    'NPM Remote Proxy with Cache',
    true,
    true,
    'https://registry.npmjs.org',
    'active',
    '{"repository_type": "remote", "cache_enabled": true, "cache_ttl": 3600}'::jsonb,
    NOW(),
    NOW()
);

-- Create Maven remote proxy repository  
INSERT INTO repositories (
    repository_id, tenant_id, name, type, description,
    public_access, enable_indexing, remote_url, status,
    settings, created_at, updated_at
) VALUES (
    gen_random_uuid(),
    '${DEFAULT_TENANT_ID}',
    'maven-central',
    'maven',
    'Maven Central Proxy with Cache',
    true,
    true,
    'https://repo1.maven.org/maven2',
    'active',
    '{"repository_type": "remote", "cache_enabled": true, "cache_ttl": 3600}'::jsonb,
    NOW(),
    NOW()
);

-- Create PyPI remote proxy repository
INSERT INTO repositories (
    repository_id, tenant_id, name, type, description,
    public_access, enable_indexing, remote_url, status,
    settings, created_at, updated_at
) VALUES (
    gen_random_uuid(),
    '${DEFAULT_TENANT_ID}',
    'pypi-proxy',
    'pypi',
    'PyPI Remote Proxy with Cache',
    true,
    true,
    'https://pypi.org',
    'active',
    '{"repository_type": "remote", "cache_enabled": true, "cache_ttl": 3600}'::jsonb,
    NOW(),
    NOW()
);

-- Create Docker Hub remote proxy repository
INSERT INTO repositories (
    repository_id, tenant_id, name, type, description,
    public_access, enable_indexing, remote_url, status,
    settings, created_at, updated_at
) VALUES (
    gen_random_uuid(),
    '${DEFAULT_TENANT_ID}',
    'docker-hub',
    'docker',
    'Docker Hub Proxy with Cache',
    true,
    true,
    'https://registry-1.docker.io',
    'active',
    '{"repository_type": "remote", "cache_enabled": true, "cache_ttl": 3600}'::jsonb,
    NOW(),
    NOW()
);

-- Verify repositories created
SELECT name, type, remote_url, status 
FROM repositories 
WHERE tenant_id = '${DEFAULT_TENANT_ID}'
ORDER BY created_at;
EOF

echo ""
echo "✅ Remote proxy repositories created"

echo ""
echo "======================================"
echo "Step 4: Verification"
echo "======================================"

echo ""
echo "Repository count:"
docker-compose exec -T postgres-primary psql -U securestor -d securestor -t -c "SELECT COUNT(*) FROM repositories WHERE tenant_id = '${DEFAULT_TENANT_ID}';"

echo ""
echo "Artifact count:"
docker-compose exec -T postgres-primary psql -U securestor -d securestor -t -c "SELECT COUNT(*) FROM artifacts WHERE tenant_id = '${DEFAULT_TENANT_ID}';"

echo ""
echo "Cache entries:"
docker-compose exec -T redis-master redis-cli DBSIZE

echo ""
echo "======================================"
echo "✅ Cleanup and Setup Complete!"
echo "======================================"
echo ""
echo "Summary:"
echo "- Default tenant artifacts: DELETED"
echo "- Default tenant repositories: DELETED"  
echo "- Redis cache: CLEARED"
echo "- New remote proxy repos: CREATED"
echo "  * npm-proxy (NPM)"
echo "  * maven-central (Maven)"
echo "  * pypi-proxy (PyPI)"
echo "  * docker-hub (Docker)"
echo ""
echo "Next steps:"
echo "1. Login to UI: http://localhost:3000"
echo "2. View repositories in default tenant"
echo "3. Test remote proxy by fetching a package"
echo "4. Check cache management UI"
echo ""
