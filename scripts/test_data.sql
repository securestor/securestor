-- Test Data for SecureStore Development Environment
-- WARNING: This is sample data for development/testing only
-- DO NOT use this data in production environments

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
    -- System Administrator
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
    -- Developer User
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
    -- Security Officer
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
    -- Maven Central Mirror
    (
        '660e8400-e29b-41d4-a716-446655440000',
        '550e8400-e29b-41d4-a716-446655440000',
        'maven-central-mirror',
        'maven',
        'Maven Central Repository Mirror for secure artifact management'
    ),
    -- NPM Registry Mirror
    (
        '660e8400-e29b-41d4-a716-446655440001',
        '550e8400-e29b-41d4-a716-446655440000',
        'npm-registry-mirror',
        'npm',
        'NPM Registry Mirror for Node.js packages'
    ),
    -- Docker Hub Mirror
    (
        '660e8400-e29b-41d4-a716-446655440002',
        '550e8400-e29b-41d4-a716-446655440000',
        'docker-hub-mirror',
        'docker',
        'Docker Hub Mirror for container images'
    ),
    -- Private Releases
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
    -- Vulnerable Commons Collections (for security testing)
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
    -- Log4j Core (known vulnerability for testing)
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
    -- Express.js NPM Package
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
    -- Nginx Docker Image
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
    ),
    -- Internal Application JAR
    (
        '770e8400-e29b-41d4-a716-446655440004',
        '550e8400-e29b-41d4-a716-446655440000',
        '660e8400-e29b-41d4-a716-446655440003',
        'acme-internal-api',
        '1.0.0',
        'jar',
        2400000,
        'internal123456789012345678901234567890abcd',
        '550e8400-e29b-41d4-a716-446655440002'
    )
ON CONFLICT (tenant_id, repository_id, name, version) DO NOTHING;

-- Display summary of inserted data
SELECT 'Data insertion completed!' as message;

SELECT 'Summary:' as info;
SELECT 'Tenants' as table_name, COUNT(*) as records FROM tenants_uuid
UNION ALL
SELECT 'Users', COUNT(*) FROM users_uuid
UNION ALL  
SELECT 'Repositories', COUNT(*) FROM repositories_uuid
UNION ALL
SELECT 'Artifacts', COUNT(*) FROM artifacts_uuid;