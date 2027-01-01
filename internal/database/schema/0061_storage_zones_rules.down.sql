-- An older version does not know folder zones.
DO $$
BEGIN
	IF EXISTS (SELECT 1 FROM storage_zones WHERE kind = 'folder') THEN
		RAISE EXCEPTION 'there are storage zones in folders that the older version does not know; move their repositories to another zone and delete them first';
	END IF;
END $$;
DROP INDEX idx_artifacts_tenant_checksum;
DROP TABLE storage_statements;
ALTER TABLE storage_servers DROP COLUMN unseen_zones, DROP COLUMN folders;
DROP INDEX idx_storage_zones_folder;
DROP INDEX idx_storage_zones_single;
CREATE UNIQUE INDEX idx_storage_zones_single ON storage_zones (kind) WHERE kind <> 'object_store';
ALTER TABLE storage_zones DROP CONSTRAINT storage_zones_kind_check,
	ADD CONSTRAINT storage_zones_kind_check CHECK (kind IN ('default', 'disk', 'object_store')),
	DROP COLUMN online_lookups, DROP COLUMN same_file, DROP COLUMN in_backup;
