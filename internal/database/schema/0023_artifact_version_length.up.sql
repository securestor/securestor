-- Artifact versions of up to 255 characters.
--
-- A PyPI artifact's version is its file name, and wheel names with several
-- platform tags are longer than the 100 characters the column allowed, so
-- uploading them failed.

DO $$
DECLARE
    def text := pg_get_viewdef('artifacts_with_signatures'::regclass);
BEGIN
    -- The view selects artifacts.version, so its type cannot change underneath it
    DROP VIEW artifacts_with_signatures;
    ALTER TABLE artifacts ALTER COLUMN version TYPE VARCHAR(255);
    EXECUTE 'CREATE VIEW artifacts_with_signatures AS ' || def;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securestor_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON artifacts_with_signatures TO securestor_app;
    END IF;
END $$;

ALTER TABLE artifact_versions ALTER COLUMN version TYPE VARCHAR(255);
ALTER TABLE legal_hold_artifacts ALTER COLUMN artifact_version TYPE VARCHAR(255);
ALTER TABLE cached_artifacts ALTER COLUMN artifact_version TYPE VARCHAR(255);
