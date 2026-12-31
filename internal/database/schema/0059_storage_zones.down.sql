-- An older version looks for every file in Default, under its own name.
DO $$
BEGIN
	IF EXISTS (SELECT 1 FROM blob_locations WHERE zone_id <> '00000000-0000-0000-0000-000000000001' OR object_key <> storage_id)
		OR EXISTS (SELECT 1 FROM blob_pending WHERE zone_id <> '00000000-0000-0000-0000-000000000001')
		OR EXISTS (SELECT 1 FROM repositories WHERE zone_id IS NOT NULL) THEN
		RAISE EXCEPTION 'files are in storage zones that the older version does not know; move every repository back to the zone Default first';
	END IF;
END $$;
DELETE FROM storage_servers;
ALTER TABLE storage_servers DROP COLUMN zones;
ALTER TABLE storage_servers ADD COLUMN store VARCHAR(20) NOT NULL CHECK (store IN ('disk', 'object_store', 'settings')),
	ADD COLUMN sees_disk BOOLEAN NOT NULL DEFAULT false, ADD COLUMN paused BOOLEAN NOT NULL DEFAULT false;
DROP TABLE zone_moves;
DROP TABLE blob_pending;
DROP TABLE blob_locations;
ALTER TABLE repositories DROP COLUMN unrecorded_files;
ALTER TABLE repositories DROP COLUMN zone_id;
ALTER TABLE tenants DROP COLUMN default_zone_id;
DROP TABLE storage_zone_tenants;
DROP TABLE storage_zones;
