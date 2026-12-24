DROP TRIGGER artifacts_promoted_guard ON artifacts;
DROP FUNCTION artifacts_promoted_guard();
ALTER TABLE build_artifacts DROP COLUMN checksum;
