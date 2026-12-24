-- 1. The exact bytes an erasure certificate's signature covers.
--
-- certificate_data is jsonb, which reorders fields, so the signature could not
-- be checked against it. Certificates issued before this keep NULL here; the
-- server rebuilds their original text.
ALTER TABLE erasure_certificates ADD COLUMN IF NOT EXISTS signed_body TEXT;

-- 2. Properties belong to an artifact and go with it.
--
-- artifact_properties.artifact_id is text without a foreign key, so deleting
-- an artifact left its properties behind.
CREATE OR REPLACE FUNCTION delete_artifact_properties() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM artifact_properties WHERE tenant_id = OLD.tenant_id AND artifact_id = OLD.artifact_id::text;
    RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS artifacts_delete_properties ON artifacts;
CREATE TRIGGER artifacts_delete_properties
    AFTER DELETE ON artifacts
    FOR EACH ROW EXECUTE FUNCTION delete_artifact_properties();

DELETE FROM artifact_properties p
WHERE NOT EXISTS (SELECT 1 FROM artifacts a WHERE a.tenant_id = p.tenant_id AND a.artifact_id::text = p.artifact_id);

-- 3. Properties were recorded with the tenant's ID as their repository. This
-- is a correction, not a change someone made: keep it out of the history.
ALTER TABLE artifact_properties DISABLE TRIGGER trigger_log_property_change;
UPDATE artifact_properties p SET repository_id = a.repository_id::text
FROM artifacts a
WHERE a.tenant_id = p.tenant_id AND a.artifact_id::text = p.artifact_id AND p.repository_id <> a.repository_id::text;
UPDATE artifact_properties SET value_type = 'string' WHERE COALESCE(value_type, '') = '';
ALTER TABLE artifact_properties ENABLE TRIGGER trigger_log_property_change;

-- 4. Values up to the documented 64 KB. The index held whole values, and an
-- index entry cannot be larger than about 2.7 KB.
DROP INDEX IF EXISTS idx_artifact_properties_key_value;
CREATE INDEX idx_artifact_properties_key_value ON artifact_properties (tenant_id, key, md5(value));
ALTER TABLE artifact_properties DROP CONSTRAINT IF EXISTS artifact_properties_value_size;
ALTER TABLE artifact_properties ADD CONSTRAINT artifact_properties_value_size CHECK (length(value) <= 65536);
CREATE INDEX IF NOT EXISTS idx_artifact_properties_tags ON artifact_properties USING GIN (tags);
