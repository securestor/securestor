-- Folder zones, and the rules about what may leave a zone.
ALTER TABLE storage_zones DROP CONSTRAINT storage_zones_kind_check,
	-- 'folder': a folder that the server's administrator has approved, such as a network drive
	ADD CONSTRAINT storage_zones_kind_check CHECK (kind IN ('default', 'disk', 'object_store', 'folder')),
	-- scans may ask services on the internet about the names of packages
	ADD COLUMN online_lookups BOOLEAN NOT NULL DEFAULT true,
	-- confined zones: a file of the zone that is uploaded to a repository elsewhere
	ADD COLUMN same_file VARCHAR(10) NOT NULL DEFAULT 'warn' CHECK (same_file IN ('allow', 'warn', 'block')),
	-- of a folder; the disks are always in the backup, and object stores never
	ADD COLUMN in_backup BOOLEAN NOT NULL DEFAULT true;
DROP INDEX idx_storage_zones_single;
CREATE UNIQUE INDEX idx_storage_zones_single ON storage_zones (kind) WHERE kind IN ('default', 'disk');
CREATE UNIQUE INDEX idx_storage_zones_folder ON storage_zones ((settings->>'folder')) WHERE kind = 'folder';

-- What each server can reach. NULL: it runs a version that does not know folders.
ALTER TABLE storage_servers ADD COLUMN folders TEXT[], ADD COLUMN unseen_zones UUID[] NOT NULL DEFAULT '{}';

-- What the administrator says about places that SecureStor cannot check, such
-- as where the backup folder is.
CREATE TABLE storage_statements (
	subject VARCHAR(50) PRIMARY KEY,
	statement TEXT NOT NULL,
	stated_by VARCHAR(255) NOT NULL DEFAULT '',
	stated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Finds the same file in another repository
CREATE INDEX IF NOT EXISTS idx_artifacts_tenant_checksum ON artifacts (tenant_id, checksum);
