-- Professional Database Schema Recreation: UUID-based Tables
-- This migration drops existing tables with integer artifact_id columns 
-- and recreates them with proper UUID schema for referential integrity

BEGIN;

-- Step 1: Drop existing tables that have integer artifact_id columns
-- These tables will be recreated with proper UUID schema
DROP TABLE IF EXISTS artifact_tags CASCADE;
DROP TABLE IF EXISTS compliance_audits CASCADE; 
DROP TABLE IF EXISTS vulnerabilities CASCADE;
DROP TABLE IF EXISTS security_scans CASCADE;
DROP TABLE IF EXISTS artifact_indexing CASCADE;
DROP TABLE IF EXISTS storage_metadata CASCADE;

-- Step 2: Recreate tables with proper UUID schema and referential integrity

-- Create artifact_tags table with UUID
CREATE TABLE artifact_tags (
    id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    artifact_id UUID NOT NULL REFERENCES artifacts_uuid(artifact_id) ON DELETE CASCADE,
    tag VARCHAR(100) NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT artifact_tags_artifact_id_tag_key UNIQUE (artifact_id, tag)
);

-- Create compliance_audits table with UUID  
CREATE TABLE compliance_audits (
    id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    artifact_id UUID NOT NULL REFERENCES artifacts_uuid(artifact_id) ON DELETE CASCADE,
    status VARCHAR(50) NOT NULL,
    score INTEGER NOT NULL CHECK (score >= 0 AND score <= 100),
    auditor VARCHAR(255) NOT NULL,
    license_compliance VARCHAR(50),
    security_scan VARCHAR(50), 
    code_quality VARCHAR(50),
    data_privacy VARCHAR(50),
    audited_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Create vulnerabilities table with UUID
CREATE TABLE vulnerabilities (
    id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    artifact_id UUID NOT NULL REFERENCES artifacts_uuid(artifact_id) ON DELETE CASCADE,
    critical INTEGER DEFAULT 0,
    high INTEGER DEFAULT 0,
    medium INTEGER DEFAULT 0,
    low INTEGER DEFAULT 0,
    total INTEGER DEFAULT 0,
    scan_date TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    scanner VARCHAR(100),
    scan_version VARCHAR(50),
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Create security_scans table with UUID
CREATE TABLE security_scans (
    id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    artifact_id UUID NOT NULL REFERENCES artifacts_uuid(artifact_id) ON DELETE CASCADE,
    scan_type VARCHAR(50) NOT NULL,
    scanner VARCHAR(100),
    scan_version VARCHAR(50),
    status VARCHAR(50) NOT NULL DEFAULT 'pending',
    started_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP WITHOUT TIME ZONE,
    results JSONB,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Create artifact_indexing table with UUID
CREATE TABLE artifact_indexing (
    id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    artifact_id UUID NOT NULL REFERENCES artifacts_uuid(artifact_id) ON DELETE CASCADE,
    index_status VARCHAR(50) NOT NULL DEFAULT 'pending',
    search_content TEXT,
    keywords TEXT[],
    indexed_at TIMESTAMP WITHOUT TIME ZONE,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Step 3: Create optimized indexes for performance

-- artifact_tags indexes
CREATE INDEX idx_artifact_tags_artifact_id ON artifact_tags(artifact_id);
CREATE INDEX idx_artifact_tags_tag ON artifact_tags(tag);

-- compliance_audits indexes
CREATE INDEX idx_compliance_audits_artifact_id ON compliance_audits(artifact_id);
CREATE INDEX idx_compliance_audits_status ON compliance_audits(status);
CREATE INDEX idx_compliance_audits_audited_at ON compliance_audits(audited_at);

-- vulnerabilities indexes
CREATE INDEX idx_vulnerabilities_artifact_id ON vulnerabilities(artifact_id);
CREATE INDEX idx_vulnerabilities_scan_date ON vulnerabilities(scan_date);
CREATE INDEX idx_vulnerabilities_scanner ON vulnerabilities(scanner);

-- security_scans indexes
CREATE INDEX idx_security_scans_artifact_id ON security_scans(artifact_id);
CREATE INDEX idx_security_scans_status ON security_scans(status);
CREATE INDEX idx_security_scans_scan_type ON security_scans(scan_type);
CREATE INDEX idx_security_scans_started_at ON security_scans(started_at);

-- artifact_indexing indexes
CREATE INDEX idx_artifact_indexing_artifact_id ON artifact_indexing(artifact_id);
CREATE INDEX idx_artifact_indexing_status ON artifact_indexing(index_status);
CREATE INDEX idx_artifact_indexing_keywords ON artifact_indexing USING GIN(keywords);

-- Step 4: Add comments for documentation
COMMENT ON TABLE artifact_tags IS 'Tags associated with artifacts for categorization and search';
COMMENT ON TABLE compliance_audits IS 'Compliance audit records for artifacts';
COMMENT ON TABLE vulnerabilities IS 'Vulnerability scan results for artifacts';
COMMENT ON TABLE security_scans IS 'Security scan execution records';
COMMENT ON TABLE artifact_indexing IS 'Search indexing data for artifacts';

-- Create storage_metadata table with UUID
CREATE TABLE storage_metadata (
    id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    artifact_id UUID NOT NULL REFERENCES artifacts_uuid(artifact_id) ON DELETE CASCADE,
    storage_backend VARCHAR(50) NOT NULL,
    storage_location JSONB NOT NULL,
    encryption_status VARCHAR(50) NOT NULL DEFAULT 'pending',
    erasure_coding JSONB,
    checksum VARCHAR(128),
    size BIGINT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_verified TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    CONSTRAINT storage_metadata_artifact_id_key UNIQUE (artifact_id)
);

-- Create indexes for storage_metadata
CREATE INDEX idx_storage_metadata_artifact_id ON storage_metadata(artifact_id);
CREATE INDEX idx_storage_metadata_backend ON storage_metadata(storage_backend);

-- Add comment
COMMENT ON TABLE storage_metadata IS 'Storage metadata for artifacts with UUID-based relationships';

COMMIT;

-- Post-migration verification queries
-- Run these to verify the migration completed successfully:
/*
SELECT 'artifact_tags' as table_name, COUNT(*) as row_count FROM artifact_tags;
SELECT 'compliance_audits' as table_name, COUNT(*) as row_count FROM compliance_audits;
SELECT 'vulnerabilities' as table_name, COUNT(*) as row_count FROM vulnerabilities;
SELECT 'security_scans' as table_name, COUNT(*) as row_count FROM security_scans;
SELECT 'artifact_indexing' as table_name, COUNT(*) as row_count FROM artifact_indexing;

-- Verify foreign key relationships work
SELECT a.artifact_id, a.name, COUNT(t.id) as tag_count 
FROM artifacts_uuid a 
LEFT JOIN artifact_tags t ON a.artifact_id = t.artifact_id 
GROUP BY a.artifact_id, a.name;
*/