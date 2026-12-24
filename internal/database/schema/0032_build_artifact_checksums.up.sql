-- The bytes a build was tested with are the bytes it is released with: a
-- build records the checksum of each artifact, and the content of an artifact
-- cannot be replaced while a build in a lifecycle stage contains it.
ALTER TABLE build_artifacts ADD COLUMN checksum VARCHAR(255);

-- What earlier builds contained was not recorded: take what is there now.
UPDATE build_artifacts ba SET checksum = a.checksum
FROM artifacts a WHERE a.artifact_id = ba.artifact_id;

CREATE FUNCTION artifacts_promoted_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.checksum IS DISTINCT FROM OLD.checksum AND EXISTS (
        SELECT 1 FROM build_artifacts ba JOIN build_stages bs ON bs.build_id = ba.build_id
        WHERE ba.artifact_id = OLD.artifact_id) THEN
        RAISE EXCEPTION 'artifact % belongs to a promoted build', OLD.artifact_id
            USING ERRCODE = 'PB001';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER artifacts_promoted_guard
    BEFORE UPDATE OF checksum ON artifacts
    FOR EACH ROW EXECUTE FUNCTION artifacts_promoted_guard();
