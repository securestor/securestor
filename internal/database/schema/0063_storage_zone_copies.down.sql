-- An older version does not know copies in zones: it would never remove them.
DO $$
BEGIN
	IF EXISTS (SELECT 1 FROM storage_zone_targets) OR EXISTS (SELECT 1 FROM blob_copies) OR EXISTS (SELECT 1 FROM blob_pending WHERE is_copy) THEN
		RAISE EXCEPTION 'there are copies in storage zones that the older version does not know; stop copying between the zones first, and wait until the copies are gone';
	END IF;
END $$;
ALTER TABLE copy_recalls DROP COLUMN nodes_only;
DROP TABLE node_copies_waiting;
ALTER TABLE replication_nodes DROP COLUMN converting_since, DROP COLUMN zone_id;
ALTER TABLE storage_servers DROP COLUMN copies;
DROP TABLE zone_checks;
ALTER TABLE storage_zones DROP COLUMN read_from_copies_at, DROP COLUMN copies_checked_at;
ALTER TABLE blob_pending DROP COLUMN is_copy;
DROP TABLE blob_copies;
DROP TABLE storage_zone_targets;
