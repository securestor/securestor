-- Threat-intelligence matches for artifact versions of up to 255 characters.
--
-- 0023 extended artifacts.version, but not the copy kept here, so matches of
-- an artifact with a longer version could not be saved.

DO $$
DECLARE
    def text := pg_get_viewdef('artifact_threat_risk'::regclass);
BEGIN
    -- The view selects artifact_version, so its type cannot change underneath it
    DROP VIEW artifact_threat_risk;
    ALTER TABLE threat_intelligence_correlations ALTER COLUMN artifact_version TYPE VARCHAR(255);
    EXECUTE 'CREATE VIEW artifact_threat_risk AS ' || def;
    COMMENT ON VIEW artifact_threat_risk IS 'Risk assessment for artifacts based on threat intelligence correlations';
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securestor_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON artifact_threat_risk TO securestor_app;
    END IF;
END $$;
