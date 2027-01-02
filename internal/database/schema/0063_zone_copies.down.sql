-- An older version would leave the copies behind when it deletes a file.
DO $$
BEGIN
	IF EXISTS (SELECT 1 FROM zone_copy_targets) OR EXISTS (SELECT 1 FROM blob_copies) OR EXISTS (SELECT 1 FROM blob_pending WHERE copy) THEN
		RAISE EXCEPTION 'storage zones have copies that the older version does not know; stop copying between zones first, and wait until the copies are removed';
	END IF;
END $$;
ALTER TABLE storage_servers DROP COLUMN copies;
ALTER TABLE blob_pending DROP COLUMN copy;
DROP TABLE blob_copies;
DROP TABLE zone_copying;
DROP TABLE zone_copy_targets;
