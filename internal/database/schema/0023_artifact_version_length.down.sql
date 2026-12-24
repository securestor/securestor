-- Fails, changing nothing, while an artifact has a version longer than 100
-- characters: shortening it could make two versions the same.

DO $$
DECLARE
    def text := pg_get_viewdef('artifacts_with_signatures'::regclass);
BEGIN
    -- The view selects artifacts.version, so its type cannot change underneath it
    DROP VIEW artifacts_with_signatures;
    ALTER TABLE artifacts ALTER COLUMN version TYPE VARCHAR(100);
    EXECUTE 'CREATE VIEW artifacts_with_signatures AS ' || def;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securestor_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON artifacts_with_signatures TO securestor_app;
    END IF;
END $$;

ALTER TABLE artifact_versions ALTER COLUMN version TYPE VARCHAR(100);
ALTER TABLE legal_hold_artifacts ALTER COLUMN artifact_version TYPE VARCHAR(100);
ALTER TABLE cached_artifacts ALTER COLUMN artifact_version TYPE VARCHAR(100);
