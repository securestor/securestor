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

-- Step 2: Recreate tables with proper UUID schema and referential integrity

-- Create artifact_tags table with UUID
CREATE TABLE artifact_tags (
    id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    artifact_id UUID NOT NULL REFERENCES artifacts_uuid(artifact_id) ON DELETE CASCADE,
    tag VARCHAR(100) NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT artifact_tags_artifact_id_tag_key UNIQUE (artifact_id, tag)
);

-- compliance_audits table migration  
ALTER TABLE compliance_audits ADD COLUMN IF NOT EXISTS artifact_id_uuid UUID;

-- vulnerabilities table migration
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS artifact_id_uuid UUID;

-- security_scans table migration
ALTER TABLE security_scans ADD COLUMN IF NOT EXISTS artifact_id_uuid UUID;

-- artifact_indexing table migration
ALTER TABLE artifact_indexing ADD COLUMN IF NOT EXISTS artifact_id_uuid UUID;

-- Step 3: Populate UUID columns by joining with artifacts_uuid table
-- This maps the old integer IDs to the new UUID values

-- Update artifact_tags
UPDATE artifact_tags 
SET artifact_id_uuid = au.artifact_id
FROM artifacts_uuid au, artifacts a
WHERE artifact_tags.artifact_id = a.id 
  AND a.name = au.name 
  AND a.version = au.version
  AND artifact_tags.artifact_id_uuid IS NULL;

-- Update compliance_audits
UPDATE compliance_audits 
SET artifact_id_uuid = au.artifact_id
FROM artifacts_uuid au, artifacts a
WHERE compliance_audits.artifact_id = a.id 
  AND a.name = au.name 
  AND a.version = au.version
  AND compliance_audits.artifact_id_uuid IS NULL;

-- Update vulnerabilities
UPDATE vulnerabilities 
SET artifact_id_uuid = au.artifact_id
FROM artifacts_uuid au, artifacts a
WHERE vulnerabilities.artifact_id = a.id 
  AND a.name = au.name 
  AND a.version = au.version
  AND vulnerabilities.artifact_id_uuid IS NULL;

-- Update security_scans
UPDATE security_scans 
SET artifact_id_uuid = au.artifact_id
FROM artifacts_uuid au, artifacts a
WHERE security_scans.artifact_id = a.id 
  AND a.name = au.name 
  AND a.version = au.version
  AND security_scans.artifact_id_uuid IS NULL;

-- Update artifact_indexing
UPDATE artifact_indexing 
SET artifact_id_uuid = au.artifact_id
FROM artifacts_uuid au, artifacts a
WHERE artifact_indexing.artifact_id = a.id 
  AND a.name = au.name 
  AND a.version = au.version
  AND artifact_indexing.artifact_id_uuid IS NULL;

-- Step 4: Drop foreign key constraints (if any) on the old integer columns
-- Note: These may not exist, so we use IF EXISTS where supported

-- Step 5: Drop the old integer artifact_id columns
ALTER TABLE artifact_tags DROP COLUMN IF EXISTS artifact_id;
ALTER TABLE compliance_audits DROP COLUMN IF EXISTS artifact_id;
ALTER TABLE vulnerabilities DROP COLUMN IF EXISTS artifact_id;
ALTER TABLE security_scans DROP COLUMN IF EXISTS artifact_id;
ALTER TABLE artifact_indexing DROP COLUMN IF EXISTS artifact_id;

-- Step 6: Rename the UUID columns to artifact_id
ALTER TABLE artifact_tags RENAME COLUMN artifact_id_uuid TO artifact_id;
ALTER TABLE compliance_audits RENAME COLUMN artifact_id_uuid TO artifact_id;
ALTER TABLE vulnerabilities RENAME COLUMN artifact_id_uuid TO artifact_id;
ALTER TABLE security_scans RENAME COLUMN artifact_id_uuid TO artifact_id;
ALTER TABLE artifact_indexing RENAME COLUMN artifact_id_uuid TO artifact_id;

-- Step 7: Add NOT NULL constraints on the new artifact_id columns
ALTER TABLE artifact_tags ALTER COLUMN artifact_id SET NOT NULL;
ALTER TABLE compliance_audits ALTER COLUMN artifact_id SET NOT NULL;
ALTER TABLE vulnerabilities ALTER COLUMN artifact_id SET NOT NULL;
ALTER TABLE security_scans ALTER COLUMN artifact_id SET NOT NULL;
ALTER TABLE artifact_indexing ALTER COLUMN artifact_id SET NOT NULL;

-- Step 8: Recreate indexes on the new artifact_id columns
-- artifact_tags indexes
DROP INDEX IF EXISTS idx_artifact_tags_artifact_id;
CREATE INDEX idx_artifact_tags_artifact_id ON artifact_tags(artifact_id);

-- compliance_audits indexes  
DROP INDEX IF EXISTS idx_compliance_audits_artifact_id;
CREATE INDEX idx_compliance_audits_artifact_id ON compliance_audits(artifact_id);

-- vulnerabilities indexes
DROP INDEX IF EXISTS idx_vulnerabilities_artifact_id;
CREATE INDEX idx_vulnerabilities_artifact_id ON vulnerabilities(artifact_id);

-- security_scans indexes
DROP INDEX IF EXISTS idx_security_scans_artifact_id;
CREATE INDEX idx_security_scans_artifact_id ON security_scans(artifact_id);

-- artifact_indexing indexes
DROP INDEX IF EXISTS idx_artifact_indexing_artifact_id;
CREATE INDEX idx_artifact_indexing_artifact_id ON artifact_indexing(artifact_id);

-- Step 9: Add foreign key constraints to artifacts_uuid table
ALTER TABLE artifact_tags 
  ADD CONSTRAINT fk_artifact_tags_artifact_id 
  FOREIGN KEY (artifact_id) REFERENCES artifacts_uuid(artifact_id);

ALTER TABLE compliance_audits 
  ADD CONSTRAINT fk_compliance_audits_artifact_id 
  FOREIGN KEY (artifact_id) REFERENCES artifacts_uuid(artifact_id);

ALTER TABLE vulnerabilities 
  ADD CONSTRAINT fk_vulnerabilities_artifact_id 
  FOREIGN KEY (artifact_id) REFERENCES artifacts_uuid(artifact_id);

ALTER TABLE security_scans 
  ADD CONSTRAINT fk_security_scans_artifact_id 
  FOREIGN KEY (artifact_id) REFERENCES artifacts_uuid(artifact_id);

ALTER TABLE artifact_indexing 
  ADD CONSTRAINT fk_artifact_indexing_artifact_id 
  FOREIGN KEY (artifact_id) REFERENCES artifacts_uuid(artifact_id);

-- Step 10: Update unique constraints where needed
-- artifact_tags: recreate unique constraint on (artifact_id, tag)
DROP INDEX IF EXISTS artifact_tags_artifact_id_tag_key;
ALTER TABLE artifact_tags 
  ADD CONSTRAINT artifact_tags_artifact_id_tag_key 
  UNIQUE (artifact_id, tag);

COMMIT;

-- Verification queries (run these after the migration)
-- SELECT 'artifact_tags' as table_name, COUNT(*) as row_count FROM artifact_tags;
-- SELECT 'compliance_audits' as table_name, COUNT(*) as row_count FROM compliance_audits;
-- SELECT 'vulnerabilities' as table_name, COUNT(*) as row_count FROM vulnerabilities;
-- SELECT 'security_scans' as table_name, COUNT(*) as row_count FROM security_scans;
-- SELECT 'artifact_indexing' as table_name, COUNT(*) as row_count FROM artifact_indexing;