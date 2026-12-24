-- Compatible Enterprise Schema with Clean Names
-- This schema uses clean table names (no _uuid suffix) but maintains 
-- compatibility with existing application models (integer PKs)

-- Drop existing tables to recreate with compatible schema
DROP TABLE IF EXISTS compliance_audits CASCADE;
DROP TABLE IF EXISTS artifacts CASCADE;
DROP TABLE IF EXISTS repositories CASCADE;
DROP TABLE IF EXISTS users CASCADE;
DROP TABLE IF EXISTS tenants CASCADE;

-- Create tenants table (compatible with application)
CREATE TABLE tenants (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) UNIQUE NOT NULL,
    slug VARCHAR(50) UNIQUE NOT NULL,
    description TEXT,
    is_active BOOLEAN DEFAULT true,
    settings JSONB DEFAULT '{}',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_by INTEGER  -- Will add FK constraint later
);

-- Create users table (compatible with application)  
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    tenant_id INTEGER REFERENCES tenants(id) ON DELETE CASCADE,
    username VARCHAR(100) NOT NULL,
    email VARCHAR(150) NOT NULL,
    first_name VARCHAR(100),
    last_name VARCHAR(100),
    display_name VARCHAR(200),
    sub VARCHAR(255) UNIQUE,  -- For OAuth/OIDC
    password_hash VARCHAR(255), -- For local auth
    is_active BOOLEAN DEFAULT true,
    is_email_verified BOOLEAN DEFAULT false,
    mfa_required BOOLEAN DEFAULT false,
    mfa_enforced_at TIMESTAMP,
    last_login_at TIMESTAMP,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    CONSTRAINT users_username_tenant_unique UNIQUE (tenant_id, username),
    CONSTRAINT users_email_tenant_unique UNIQUE (tenant_id, email),
    CONSTRAINT users_email_format CHECK (email ~* '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'),
    CONSTRAINT users_username_length CHECK (LENGTH(username) >= 3 AND LENGTH(username) <= 100)
);

-- Create repositories table (compatible with application)
CREATE TABLE repositories (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL UNIQUE,
    type VARCHAR(50) NOT NULL,
    repository_type VARCHAR(50) NOT NULL,
    description TEXT,
    public_access BOOLEAN DEFAULT false,
    enable_indexing BOOLEAN DEFAULT true,
    remote_url TEXT,
    status VARCHAR(20) DEFAULT 'active',
    settings JSONB DEFAULT '{}',
    enable_encryption BOOLEAN DEFAULT false,
    enable_replication BOOLEAN DEFAULT false,
    replication_targets JSONB DEFAULT '[]',
    sync_frequency VARCHAR(50),
    cloud_provider VARCHAR(50),
    cloud_region VARCHAR(100),
    cloud_config JSONB DEFAULT '{}',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create artifacts table (compatible with application)
CREATE TABLE artifacts (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    version VARCHAR(100) NOT NULL,
    type VARCHAR(50) NOT NULL,
    repository_id INTEGER REFERENCES repositories(id) ON DELETE CASCADE,
    size BIGINT NOT NULL,
    checksum VARCHAR(255) NOT NULL,
    uploaded_by VARCHAR(255) NOT NULL,
    uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    downloads INTEGER DEFAULT 0,
    license VARCHAR(100),
    metadata JSONB,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name, version, repository_id)
);

-- Create compliance_audits table (compatible with application)
CREATE TABLE compliance_audits (
    id SERIAL PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    artifact_id INTEGER NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    scan_type VARCHAR(50) NOT NULL CHECK (scan_type IN ('vulnerability', 'license', 'security', 'policy')),
    status VARCHAR(20) NOT NULL CHECK (status IN ('passed', 'failed', 'warning', 'pending')),
    score INTEGER CHECK (score >= 0 AND score <= 100),
    findings JSONB,
    recommendations TEXT[],
    scanned_by INTEGER REFERENCES users(id),
    scanned_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Create performance indexes
CREATE INDEX idx_tenants_is_active ON tenants(is_active);
CREATE INDEX idx_tenants_name ON tenants(name);

CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_username ON users(username);
CREATE INDEX idx_users_active ON users(is_active);

CREATE INDEX idx_repositories_type ON repositories(type);
CREATE INDEX idx_repositories_name ON repositories(name);

CREATE INDEX idx_artifacts_name_version ON artifacts(name, version);
CREATE INDEX idx_artifacts_checksum ON artifacts(checksum);
CREATE INDEX idx_artifacts_uploaded_by ON artifacts(uploaded_by);
CREATE INDEX idx_artifacts_type ON artifacts(type);

CREATE INDEX idx_compliance_artifact ON compliance_audits(artifact_id);
CREATE INDEX idx_compliance_status ON compliance_audits(status);
CREATE INDEX idx_compliance_scan_type ON compliance_audits(scan_type);

-- Create updated_at triggers
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trigger_tenants_updated_at BEFORE UPDATE ON tenants FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
CREATE TRIGGER trigger_users_updated_at BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
CREATE TRIGGER trigger_repositories_updated_at BEFORE UPDATE ON repositories FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
CREATE TRIGGER trigger_artifacts_updated_at BEFORE UPDATE ON artifacts FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

COMMIT;

-- Create test data
INSERT INTO tenants (name, slug, description, is_active) 
VALUES ('Test Company', 'test-company', 'Test company for demonstration', true) 
ON CONFLICT (slug) DO NOTHING;

INSERT INTO users (username, email, first_name, last_name, is_active, is_email_verified) 
SELECT 'admin', 'admin@testcompany.com', 'Admin', 'User', true, true
WHERE NOT EXISTS (SELECT 1 FROM users WHERE username = 'admin');

INSERT INTO repositories (name, type, repository_type, description, public_access, enable_indexing) 
SELECT 'test-repo', 'maven', 'maven', 'Test repository for demonstration', false, true
WHERE NOT EXISTS (SELECT 1 FROM repositories WHERE name = 'test-repo');