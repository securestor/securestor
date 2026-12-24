-- Enterprise-Grade Database Schema Refactoring
-- Drops all _uuid suffixed tables and recreates with clean, professional naming
-- Includes comprehensive indexes, constraints, and audit capabilities

BEGIN;

-- Step 1: Drop all existing _uuid tables
-- This ensures a clean slate for the enterprise schema
DROP TABLE IF EXISTS artifact_tags_uuid CASCADE;
DROP TABLE IF EXISTS artifacts_uuid CASCADE;
DROP TABLE IF EXISTS audit_logs_uuid CASCADE;
DROP TABLE IF EXISTS compliance_audits_uuid CASCADE;
DROP TABLE IF EXISTS permissions_uuid CASCADE;
DROP TABLE IF EXISTS repositories_uuid CASCADE;
DROP TABLE IF EXISTS role_permissions_uuid CASCADE;
DROP TABLE IF EXISTS roles_uuid CASCADE;
DROP TABLE IF EXISTS security_policies_uuid CASCADE;
DROP TABLE IF EXISTS storage_policies_uuid CASCADE;
DROP TABLE IF EXISTS tenant_settings_uuid CASCADE;
DROP TABLE IF EXISTS tenants_uuid CASCADE;
DROP TABLE IF EXISTS user_invite_roles_uuid CASCADE;
DROP TABLE IF EXISTS user_invites_uuid CASCADE;
DROP TABLE IF EXISTS user_roles_uuid CASCADE;
DROP TABLE IF EXISTS user_sessions_uuid CASCADE;
DROP TABLE IF EXISTS users_uuid CASCADE;

-- Also drop any remaining legacy tables to ensure clean migration
DROP TABLE IF EXISTS artifact_tags CASCADE;
DROP TABLE IF EXISTS artifacts CASCADE;
DROP TABLE IF EXISTS compliance_audits CASCADE;
DROP TABLE IF EXISTS vulnerabilities CASCADE;
DROP TABLE IF EXISTS security_scans CASCADE;
DROP TABLE IF EXISTS artifact_indexing CASCADE;
DROP TABLE IF EXISTS storage_metadata CASCADE;

-- Step 2: Create Core Enterprise Tables with Professional Schema

-- Tenants table (Multi-tenant foundation)
CREATE TABLE tenants (
    tenant_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    tenant_name VARCHAR(150) NOT NULL UNIQUE,
    contact_email VARCHAR(150) NOT NULL,
    logo_url TEXT,
    status VARCHAR(20) DEFAULT 'active' CHECK (status IN ('active', 'inactive', 'suspended')),
    billing_plan VARCHAR(50) DEFAULT 'standard',
    max_storage_gb BIGINT DEFAULT 100,
    max_users INTEGER DEFAULT 50,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    
    -- Enterprise constraints
    CONSTRAINT tenants_email_format CHECK (contact_email ~* '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'),
    CONSTRAINT tenants_name_length CHECK (LENGTH(tenant_name) >= 2)
);

-- Users table (Authentication & Authorization)
CREATE TABLE users (
    user_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    username VARCHAR(100) NOT NULL,
    email VARCHAR(255) NOT NULL,
    first_name VARCHAR(100),
    last_name VARCHAR(100),
    display_name VARCHAR(200),
    is_active BOOLEAN DEFAULT TRUE,
    is_email_verified BOOLEAN DEFAULT FALSE,
    password_hash VARCHAR(255),
    last_login TIMESTAMP WITH TIME ZONE,
    failed_login_attempts INTEGER DEFAULT 0,
    account_locked_until TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    
    -- Enterprise constraints
    CONSTRAINT users_tenant_username UNIQUE(tenant_id, username),
    CONSTRAINT users_tenant_email UNIQUE(tenant_id, email),
    CONSTRAINT users_email_format CHECK (email ~* '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'),
    CONSTRAINT users_username_length CHECK (LENGTH(username) >= 3),
    CONSTRAINT users_failed_attempts CHECK (failed_login_attempts >= 0 AND failed_login_attempts <= 10)
);

-- Roles table (Role-Based Access Control)
CREATE TABLE roles (
    role_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    role_name VARCHAR(100) NOT NULL,
    description TEXT,
    is_system_role BOOLEAN DEFAULT FALSE,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    
    -- Enterprise constraints
    CONSTRAINT roles_tenant_name UNIQUE(tenant_id, role_name),
    CONSTRAINT roles_name_length CHECK (LENGTH(role_name) >= 2)
);

-- Permissions table (Granular Access Control)
CREATE TABLE permissions (
    permission_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    permission_name VARCHAR(100) NOT NULL UNIQUE,
    resource VARCHAR(50) NOT NULL,
    action VARCHAR(50) NOT NULL,
    description TEXT,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    
    -- Enterprise constraints
    CONSTRAINT permissions_resource_action UNIQUE(resource, action),
    CONSTRAINT permissions_name_format CHECK (permission_name ~* '^[a-z0-9_]+$')
);

-- Role Permissions junction table
CREATE TABLE role_permissions (
    role_permission_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    role_id UUID NOT NULL REFERENCES roles(role_id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions(permission_id) ON DELETE CASCADE,
    granted_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    granted_by UUID REFERENCES users(user_id),
    
    -- Enterprise constraints
    CONSTRAINT role_permissions_unique UNIQUE(role_id, permission_id)
);

-- User Roles junction table
CREATE TABLE user_roles (
    user_role_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles(role_id) ON DELETE CASCADE,
    assigned_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    assigned_by UUID REFERENCES users(user_id),
    expires_at TIMESTAMP WITH TIME ZONE,
    
    -- Enterprise constraints
    CONSTRAINT user_roles_unique UNIQUE(user_id, role_id),
    CONSTRAINT user_roles_expiry_future CHECK (expires_at IS NULL OR expires_at > assigned_at)
);

-- Repositories table (Artifact Storage Organization)
CREATE TABLE repositories (
    repository_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    type VARCHAR(50) NOT NULL CHECK (type IN ('maven', 'npm', 'docker', 'pypi', 'helm', 'generic')),
    repository_type VARCHAR(50),
    description TEXT,
    public_access BOOLEAN DEFAULT FALSE,
    enable_indexing BOOLEAN DEFAULT TRUE,
    max_size_gb BIGINT DEFAULT 10,
    retention_days INTEGER DEFAULT 365,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    
    -- Enterprise constraints
    CONSTRAINT repositories_tenant_name UNIQUE(tenant_id, name),
    CONSTRAINT repositories_name_format CHECK (name ~* '^[a-zA-Z0-9][a-zA-Z0-9._-]*[a-zA-Z0-9]$'),
    CONSTRAINT repositories_retention_valid CHECK (retention_days > 0 AND retention_days <= 3650),
    CONSTRAINT repositories_size_valid CHECK (max_size_gb > 0 AND max_size_gb <= 10240)
);

-- Artifacts table (Core Asset Management)
CREATE TABLE artifacts (
    artifact_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    repository_id UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    version VARCHAR(100) NOT NULL,
    type VARCHAR(50) NOT NULL CHECK (type IN ('maven', 'npm', 'docker', 'pypi', 'helm', 'generic')),
    size BIGINT NOT NULL CHECK (size >= 0),
    checksum VARCHAR(255) NOT NULL,
    uploaded_by UUID NOT NULL REFERENCES users(user_id),
    uploaded_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    downloads BIGINT DEFAULT 0 CHECK (downloads >= 0),
    license VARCHAR(255),
    metadata JSONB,
    tags TEXT[],
    is_public BOOLEAN DEFAULT FALSE,
    is_vulnerable BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    
    -- Enterprise constraints
    CONSTRAINT artifacts_tenant_repo_name_version UNIQUE(tenant_id, repository_id, name, version),
    CONSTRAINT artifacts_checksum_format CHECK (checksum ~* '^(sha256|sha512|md5):[a-fA-F0-9]+$'),
    CONSTRAINT artifacts_name_length CHECK (LENGTH(name) >= 1 AND LENGTH(name) <= 255),
    CONSTRAINT artifacts_version_length CHECK (LENGTH(version) >= 1 AND LENGTH(version) <= 100)
);

-- Step 3: Create Supporting Tables for Enterprise Features

-- Artifact Tags (Metadata & Organization)
CREATE TABLE artifact_tags (
    tag_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
    tag_name VARCHAR(100) NOT NULL,
    tag_value VARCHAR(255),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    created_by UUID REFERENCES users(user_id),
    
    -- Enterprise constraints
    CONSTRAINT artifact_tags_unique UNIQUE(artifact_id, tag_name),
    CONSTRAINT artifact_tags_name_format CHECK (tag_name ~* '^[a-zA-Z0-9._-]+$')
);

-- Compliance Audits (Regulatory & Security)
CREATE TABLE compliance_audits (
    audit_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
    status VARCHAR(50) DEFAULT 'pending' CHECK (status IN ('pending', 'passed', 'failed', 'warning')),
    score INTEGER DEFAULT 0 CHECK (score >= 0 AND score <= 100),
    auditor VARCHAR(100) NOT NULL DEFAULT 'system',
    license_compliance VARCHAR(50) DEFAULT 'pending',
    security_scan VARCHAR(50) DEFAULT 'pending',
    code_quality VARCHAR(50) DEFAULT 'pending',
    data_privacy VARCHAR(50) DEFAULT 'pending',
    audited_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    last_audit TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    checks JSONB DEFAULT '{"licenseCompliance": "pending", "securityScan": "pending", "codeQuality": "pending", "dataPrivacy": "pending"}',
    report_url TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Security Scans (Vulnerability Management)
CREATE TABLE security_scans (
    scan_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
    scanner_type VARCHAR(50) NOT NULL,
    scan_status VARCHAR(50) DEFAULT 'pending' CHECK (scan_status IN ('pending', 'running', 'completed', 'failed', 'cancelled')),
    vulnerability_count INTEGER DEFAULT 0 CHECK (vulnerability_count >= 0),
    critical_count INTEGER DEFAULT 0 CHECK (critical_count >= 0),
    high_count INTEGER DEFAULT 0 CHECK (high_count >= 0),
    medium_count INTEGER DEFAULT 0 CHECK (medium_count >= 0),
    low_count INTEGER DEFAULT 0 CHECK (low_count >= 0),
    scan_duration_seconds INTEGER,
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    
    -- Enterprise constraints
    CONSTRAINT security_scans_duration_valid CHECK (scan_duration_seconds IS NULL OR scan_duration_seconds >= 0),
    CONSTRAINT security_scans_completion_order CHECK (completed_at IS NULL OR started_at IS NULL OR completed_at >= started_at)
);

-- Vulnerabilities (Detailed Security Findings)
CREATE TABLE vulnerabilities (
    vulnerability_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
    scan_id UUID REFERENCES security_scans(scan_id) ON DELETE CASCADE,
    cve_id VARCHAR(50),
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    title VARCHAR(255) NOT NULL,
    description TEXT,
    affected_package VARCHAR(255),
    affected_version VARCHAR(100),
    fixed_version VARCHAR(100),
    cvss_score DECIMAL(3,1) CHECK (cvss_score >= 0.0 AND cvss_score <= 10.0),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    
    -- Enterprise constraints
    CONSTRAINT vulnerabilities_cve_format CHECK (cve_id IS NULL OR cve_id ~* '^CVE-[0-9]{4}-[0-9]+$')
);

-- Artifact Indexing (Search & Discovery)
CREATE TABLE artifact_indexing (
    indexing_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
    index_status VARCHAR(50) NOT NULL DEFAULT 'pending' CHECK (index_status IN ('pending', 'indexing', 'completed', 'failed')),
    search_content TEXT,
    keywords TEXT[],
    indexed_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Storage Metadata (Physical Storage Tracking)
CREATE TABLE storage_metadata (
    storage_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
    storage_backend VARCHAR(50) NOT NULL,
    storage_location JSONB NOT NULL,
    encryption_status VARCHAR(50) NOT NULL DEFAULT 'pending' CHECK (encryption_status IN ('pending', 'encrypted', 'unencrypted', 'failed')),
    erasure_coding JSONB,
    checksum VARCHAR(128),
    size BIGINT CHECK (size >= 0),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    last_verified TIMESTAMP WITH TIME ZONE,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    
    -- Enterprise constraints
    CONSTRAINT storage_metadata_artifact_unique UNIQUE (artifact_id)
);

-- Audit Logs (Enterprise Audit Trail)
CREATE TABLE audit_logs (
    log_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    tenant_id UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(user_id) ON DELETE SET NULL,
    event_type VARCHAR(100) NOT NULL,
    event_details JSONB,
    resource_type VARCHAR(50),
    resource_id UUID,
    ip_address INET,
    user_agent TEXT,
    success BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    
    -- Enterprise constraints
    CONSTRAINT audit_logs_event_type_format CHECK (event_type ~* '^[a-z_]+$')
);

-- Step 4: Create Enterprise-Grade Indexes for Performance

-- Core entity indexes
CREATE INDEX idx_tenants_status ON tenants(status) WHERE status = 'active';
CREATE INDEX idx_users_tenant_active ON users(tenant_id, is_active);
CREATE INDEX idx_users_email_lookup ON users(email) WHERE is_active = true;
CREATE INDEX idx_users_last_login ON users(last_login);

-- Role-based access indexes
CREATE INDEX idx_roles_tenant_active ON roles(tenant_id, is_active);
CREATE INDEX idx_user_roles_user ON user_roles(user_id);
CREATE INDEX idx_user_roles_expiry ON user_roles(expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX idx_role_permissions_role ON role_permissions(role_id);

-- Repository and artifact indexes
CREATE INDEX idx_repositories_tenant_type ON repositories(tenant_id, type);
CREATE INDEX idx_artifacts_tenant_repo ON artifacts(tenant_id, repository_id);
CREATE INDEX idx_artifacts_type_public ON artifacts(type, is_public);
CREATE INDEX idx_artifacts_uploaded_by ON artifacts(uploaded_by);
CREATE INDEX idx_artifacts_uploaded_at ON artifacts(uploaded_at);
CREATE INDEX idx_artifacts_name_version ON artifacts(name, version);
CREATE INDEX idx_artifacts_checksum ON artifacts(checksum);
CREATE INDEX idx_artifacts_vulnerable ON artifacts(is_vulnerable) WHERE is_vulnerable = true;

-- Tag and metadata indexes
CREATE INDEX idx_artifact_tags_artifact ON artifact_tags(artifact_id);
CREATE INDEX idx_artifact_tags_name ON artifact_tags(tag_name);
CREATE GIN INDEX idx_artifacts_metadata ON artifacts USING gin(metadata);
CREATE GIN INDEX idx_artifacts_tags ON artifacts USING gin(tags);

-- Compliance and security indexes
CREATE INDEX idx_compliance_audits_artifact ON compliance_audits(artifact_id);
CREATE INDEX idx_compliance_audits_status ON compliance_audits(status);
CREATE INDEX idx_compliance_audits_last_audit ON compliance_audits(last_audit);
CREATE INDEX idx_security_scans_artifact ON security_scans(artifact_id);
CREATE INDEX idx_security_scans_status ON security_scans(scan_status);
CREATE INDEX idx_vulnerabilities_artifact ON vulnerabilities(artifact_id);
CREATE INDEX idx_vulnerabilities_severity ON vulnerabilities(severity);
CREATE INDEX idx_vulnerabilities_cve ON vulnerabilities(cve_id) WHERE cve_id IS NOT NULL;

-- Indexing and storage indexes
CREATE INDEX idx_artifact_indexing_artifact ON artifact_indexing(artifact_id);
CREATE INDEX idx_artifact_indexing_status ON artifact_indexing(index_status);
CREATE GIN INDEX idx_artifact_indexing_keywords ON artifact_indexing USING gin(keywords);
CREATE INDEX idx_storage_metadata_artifact ON storage_metadata(artifact_id);
CREATE INDEX idx_storage_metadata_backend ON storage_metadata(storage_backend);

-- Audit and monitoring indexes
CREATE INDEX idx_audit_logs_tenant ON audit_logs(tenant_id);
CREATE INDEX idx_audit_logs_user ON audit_logs(user_id);
CREATE INDEX idx_audit_logs_event_type ON audit_logs(event_type);
CREATE INDEX idx_audit_logs_created_at ON audit_logs(created_at);
CREATE INDEX idx_audit_logs_resource ON audit_logs(resource_type, resource_id);

-- Step 5: Add Enterprise Comments for Documentation
COMMENT ON TABLE tenants IS 'Multi-tenant organization management with billing and resource limits';
COMMENT ON TABLE users IS 'User authentication and profile management with security controls';
COMMENT ON TABLE roles IS 'Role-based access control system for authorization';
COMMENT ON TABLE permissions IS 'Granular permissions for fine-grained access control';
COMMENT ON TABLE repositories IS 'Artifact repository management with type-specific configuration';
COMMENT ON TABLE artifacts IS 'Core artifact storage with comprehensive metadata and security tracking';
COMMENT ON TABLE artifact_tags IS 'Flexible tagging system for artifact organization and discovery';
COMMENT ON TABLE compliance_audits IS 'Regulatory compliance tracking and audit trail';
COMMENT ON TABLE security_scans IS 'Vulnerability scanning results and security analysis';
COMMENT ON TABLE vulnerabilities IS 'Detailed vulnerability findings from security scans';
COMMENT ON TABLE artifact_indexing IS 'Full-text search and content indexing for artifacts';
COMMENT ON TABLE storage_metadata IS 'Physical storage location and encryption metadata';
COMMENT ON TABLE audit_logs IS 'Comprehensive audit trail for compliance and security monitoring';

COMMIT;

-- Step 6: Post-migration verification queries
-- Run these to verify the migration completed successfully:
/*
-- Check table existence and row counts
SELECT 
    table_name,
    (SELECT count(*) FROM information_schema.columns WHERE table_name = t.table_name) as column_count
FROM information_schema.tables t 
WHERE table_schema = 'public' 
AND table_type = 'BASE TABLE'
AND table_name NOT LIKE '%_uuid'
ORDER BY table_name;

-- Verify foreign key constraints
SELECT 
    tc.table_name, 
    kcu.column_name, 
    ccu.table_name AS foreign_table_name,
    ccu.column_name AS foreign_column_name 
FROM information_schema.table_constraints AS tc 
JOIN information_schema.key_column_usage AS kcu
    ON tc.constraint_name = kcu.constraint_name
    AND tc.table_schema = kcu.table_schema
JOIN information_schema.constraint_column_usage AS ccu
    ON ccu.constraint_name = tc.constraint_name
    AND ccu.table_schema = tc.table_schema
WHERE tc.constraint_type = 'FOREIGN KEY' 
AND tc.table_schema = 'public'
ORDER BY tc.table_name, kcu.column_name;

-- Check indexes
SELECT 
    schemaname,
    tablename,
    indexname,
    indexdef
FROM pg_indexes 
WHERE schemaname = 'public'
ORDER BY tablename, indexname;
*/