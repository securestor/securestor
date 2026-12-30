-- The object store may hold the only copy of the artifacts. Without this row the server would look
-- for them on its disks.
DO $$
BEGIN
	IF EXISTS (SELECT 1 FROM storage_connection WHERE state = 'switched') THEN
		RAISE EXCEPTION 'artifacts are stored in the object store connected in Platform Admin > Storage; put its settings into BLOB_BACKEND and the other BLOB_ settings, delete the row in storage_connection, then try again';
	END IF;
END $$;
DROP TABLE storage_installation;
DROP TABLE storage_servers;
DROP TABLE storage_connection;
