-- The removed orphan properties and the corrected repositories stay as they
-- are, and so does the index on the value's hash: the old one refuses values
-- that may have been stored since.
DROP INDEX IF EXISTS idx_artifact_properties_tags;
DROP TRIGGER IF EXISTS artifacts_delete_properties ON artifacts;
DROP FUNCTION IF EXISTS delete_artifact_properties();
ALTER TABLE erasure_certificates DROP COLUMN IF EXISTS signed_body;
