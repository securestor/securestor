-- Storage zones: a place for files. Each repository belongs to one.

CREATE TABLE storage_zones (
	zone_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	name VARCHAR(100) NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	-- 'default': what the installation used before zones, its disks or its bucket.
	-- 'disk': the server's disks, for an installation whose default is a bucket.
	kind VARCHAR(20) NOT NULL CHECK (kind IN ('default', 'disk', 'object_store')),
	confined BOOLEAN NOT NULL DEFAULT false, -- files may not leave the zone
	all_tenants BOOLEAN NOT NULL DEFAULT false, -- otherwise storage_zone_tenants
	settings JSONB NOT NULL DEFAULT '{}', -- of an object store, without secrets
	secrets TEXT NOT NULL DEFAULT '', -- encrypted with the installation's KMS; empty: the server's own identity
	zone_key TEXT NOT NULL DEFAULT '', -- encrypts the files of an object store; encrypted with the installation's KMS
	revision BIGINT NOT NULL DEFAULT 1, -- changes with the connection, so that servers open it again
	created_by VARCHAR(255) NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	CHECK (kind <> 'object_store' OR zone_key <> '')
);
CREATE UNIQUE INDEX idx_storage_zones_name ON storage_zones (lower(name));
CREATE UNIQUE INDEX idx_storage_zones_single ON storage_zones (kind) WHERE kind <> 'object_store';
INSERT INTO storage_zones (zone_id, name, kind, all_tenants)
	VALUES ('00000000-0000-0000-0000-000000000001', 'Default', 'default', true);

CREATE TABLE storage_zone_tenants (
	zone_id UUID NOT NULL REFERENCES storage_zones(zone_id) ON DELETE CASCADE,
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	PRIMARY KEY (zone_id, tenant_id)
);
CREATE INDEX idx_storage_zone_tenants_tenant ON storage_zone_tenants (tenant_id);

-- NULL is the zone Default
ALTER TABLE tenants ADD COLUMN default_zone_id UUID REFERENCES storage_zones(zone_id);
ALTER TABLE repositories ADD COLUMN zone_id UUID REFERENCES storage_zones(zone_id);
CREATE INDEX idx_repositories_zone ON repositories (zone_id) WHERE zone_id IS NOT NULL;
-- Files from before zones have no row in blob_locations until they are recorded.
-- They are in Default. True: the repository may have such files.
ALTER TABLE repositories ADD COLUMN unrecorded_files BOOLEAN NOT NULL DEFAULT true;

-- Where each stored file is. No references: the rows are needed to remove the
-- files after their repository or tenant is gone.
CREATE TABLE blob_locations (
	tenant_id UUID NOT NULL,
	repository_id UUID NOT NULL,
	storage_id TEXT NOT NULL,
	zone_id UUID NOT NULL REFERENCES storage_zones(zone_id),
	object_key TEXT NOT NULL, -- random, except for files written to Default
	generation UUID NOT NULL, -- new with every write
	size BIGINT NOT NULL,
	sha256 TEXT NOT NULL, -- of the bytes given to the storage layer
	stored_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	PRIMARY KEY (tenant_id, repository_id, storage_id)
);
CREATE INDEX idx_blob_locations_zone ON blob_locations (zone_id, repository_id);
CREATE INDEX idx_blob_locations_spare ON blob_locations (tenant_id)
	WHERE zone_id = '00000000-0000-0000-0000-000000000001' AND object_key <> storage_id;
-- Unfinished uploads are looked up by their own ID
CREATE INDEX idx_blob_locations_staged ON blob_locations (storage_id text_pattern_ops) WHERE storage_id LIKE 'registry-uploads/%';

-- Bytes that no row in blob_locations names: being written, or to be removed.
CREATE TABLE blob_pending (
	pending_id UUID PRIMARY KEY,
	tenant_id UUID NOT NULL,
	repository_id UUID NOT NULL,
	storage_id TEXT NOT NULL,
	zone_id UUID NOT NULL REFERENCES storage_zones(zone_id),
	object_key TEXT NOT NULL,
	state VARCHAR(10) NOT NULL CHECK (state IN ('writing', 'removing', 'deleting')),
	due_at TIMESTAMPTZ NOT NULL, -- removing: not before; otherwise the server has stopped if this passes
	attempts INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_blob_pending_due ON blob_pending (due_at);
CREATE INDEX idx_blob_pending_file ON blob_pending (tenant_id, repository_id, storage_id);
CREATE INDEX idx_blob_pending_zone ON blob_pending (zone_id);

-- Moves of repositories. The target is always repositories.zone_id.
CREATE TABLE zone_moves (
	move_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	repository_id UUID NOT NULL, -- no reference: the record outlives the repository
	repository_name TEXT NOT NULL,
	from_zone UUID NOT NULL REFERENCES storage_zones(zone_id) ON DELETE CASCADE,
	to_zone UUID NOT NULL REFERENCES storage_zones(zone_id) ON DELETE CASCADE,
	from_name TEXT NOT NULL,
	to_name TEXT NOT NULL,
	state VARCHAR(10) NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'done', 'replaced')),
	reason TEXT NOT NULL DEFAULT '',
	files_moved BIGINT NOT NULL DEFAULT 0,
	bytes_moved BIGINT NOT NULL DEFAULT 0,
	files_left BIGINT, -- NULL: not counted yet
	waiting_for TEXT NOT NULL DEFAULT '',
	attempts INTEGER NOT NULL DEFAULT 0,
	next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	lease_until TIMESTAMPTZ, -- a server is working on it
	created_by VARCHAR(255) NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	finished_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX idx_zone_moves_open ON zone_moves (repository_id) WHERE state = 'open';
CREATE INDEX idx_zone_moves_tenant ON zone_moves (tenant_id, created_at DESC);

-- Zones can be used once every running server knows them
ALTER TABLE storage_servers ADD COLUMN zones BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE storage_servers DROP COLUMN store, DROP COLUMN sees_disk, DROP COLUMN paused;
