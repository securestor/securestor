-- Rollback Migration: Convert artifact_id columns from UUID back to integer
-- This rollback script reverts the UUID migration if needed
-- WARNING: This will only work if the old artifacts table still exists

BEGIN;

-- Step 1: Add temporary integer columns
ALTER TABLE artifact_tags ADD COLUMN IF NOT EXISTS artifact_id_int INTEGER;
ALTER TABLE compliance_audits ADD COLUMN IF NOT EXISTS artifact_id_int INTEGER;  
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS artifact_id_int INTEGER;
ALTER TABLE security_scans ADD COLUMN IF NOT EXISTS artifact_id_int INTEGER;
ALTER TABLE artifact_indexing ADD COLUMN IF NOT EXISTS artifact_id_int INTEGER;

-- Step 2: Populate integer columns by joining with artifacts table (if it exists)
-- This maps the UUID values back to integer IDs
UPDATE artifact_tags 
SET artifact_id_int = a.id
FROM artifacts a, artifacts_uuid au
WHERE artifact_tags.artifact_id = au.artifact_id 
  AND au.name = a.name 
  AND au.version = a.version
  AND artifact_tags.artifact_id_int IS NULL;

UPDATE compliance_audits 
SET artifact_id_int = a.id
FROM artifacts a, artifacts_uuid au
WHERE compliance_audits.artifact_id = au.artifact_id 
  AND au.name = a.name 
  AND au.version = a.version
  AND compliance_audits.artifact_id_int IS NULL;

UPDATE vulnerabilities 
SET artifact_id_int = a.id
FROM artifacts a, artifacts_uuid au
WHERE vulnerabilities.artifact_id = au.artifact_id 
  AND au.name = a.name 
  AND au.version = a.version
  AND vulnerabilities.artifact_id_int IS NULL;

UPDATE security_scans 
SET artifact_id_int = a.id
FROM artifacts a, artifacts_uuid au
WHERE security_scans.artifact_id = au.artifact_id 
  AND au.name = a.name 
  AND au.version = a.version
  AND security_scans.artifact_id_int IS NULL;

UPDATE artifact_indexing 
SET artifact_id_int = a.id
FROM artifacts a, artifacts_uuid au
WHERE artifact_indexing.artifact_id = au.artifact_id 
  AND au.name = a.name 
  AND au.version = a.version
  AND artifact_indexing.artifact_id_int IS NULL;

-- Step 3: Drop foreign key constraints
ALTER TABLE artifact_tags DROP CONSTRAINT IF EXISTS fk_artifact_tags_artifact_id;
ALTER TABLE compliance_audits DROP CONSTRAINT IF EXISTS fk_compliance_audits_artifact_id;
ALTER TABLE vulnerabilities DROP CONSTRAINT IF EXISTS fk_vulnerabilities_artifact_id;
ALTER TABLE security_scans DROP CONSTRAINT IF EXISTS fk_security_scans_artifact_id;
ALTER TABLE artifact_indexing DROP CONSTRAINT IF EXISTS fk_artifact_indexing_artifact_id;

-- Step 4: Drop UUID columns
ALTER TABLE artifact_tags DROP COLUMN artifact_id;
ALTER TABLE compliance_audits DROP COLUMN artifact_id;
ALTER TABLE vulnerabilities DROP COLUMN artifact_id;
ALTER TABLE security_scans DROP COLUMN artifact_id;
ALTER TABLE artifact_indexing DROP COLUMN artifact_id;

-- Step 5: Rename integer columns back to artifact_id
ALTER TABLE artifact_tags RENAME COLUMN artifact_id_int TO artifact_id;
ALTER TABLE compliance_audits RENAME COLUMN artifact_id_int TO artifact_id;
ALTER TABLE vulnerabilities RENAME COLUMN artifact_id_int TO artifact_id;
ALTER TABLE security_scans RENAME COLUMN artifact_id_int TO artifact_id;
ALTER TABLE artifact_indexing RENAME COLUMN artifact_id_int TO artifact_id;

-- Step 6: Recreate constraints and indexes
ALTER TABLE artifact_tags ALTER COLUMN artifact_id SET NOT NULL;
ALTER TABLE compliance_audits ALTER COLUMN artifact_id SET NOT NULL;
ALTER TABLE vulnerabilities ALTER COLUMN artifact_id SET NOT NULL;
ALTER TABLE security_scans ALTER COLUMN artifact_id SET NOT NULL;
ALTER TABLE artifact_indexing ALTER COLUMN artifact_id SET NOT NULL;

-- Recreate indexes
CREATE INDEX IF NOT EXISTS idx_artifact_tags_artifact_id ON artifact_tags(artifact_id);
CREATE INDEX IF NOT EXISTS idx_compliance_audits_artifact_id ON compliance_audits(artifact_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_artifact_id ON vulnerabilities(artifact_id);
CREATE INDEX IF NOT EXISTS idx_security_scans_artifact_id ON security_scans(artifact_id);
CREATE INDEX IF NOT EXISTS idx_artifact_indexing_artifact_id ON artifact_indexing(artifact_id);

-- Recreate unique constraint for artifact_tags
ALTER TABLE artifact_tags ADD CONSTRAINT artifact_tags_artifact_id_tag_key UNIQUE (artifact_id, tag);

COMMIT;