-- Copies between storage zones, and reading from a copy when a zone fails.

-- Where a zone copies to. A target gets copies of the files that belong to the
-- zone, not of copies in it.
CREATE TABLE storage_zone_targets (
	zone_id UUID NOT NULL REFERENCES storage_zones(zone_id) ON DELETE CASCADE,
	target_id UUID NOT NULL REFERENCES storage_zones(zone_id),
	created_by VARCHAR(255) NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	PRIMARY KEY (zone_id, target_id),
	CHECK (zone_id <> target_id)
);
CREATE INDEX idx_storage_zone_targets_target ON storage_zone_targets (target_id);

-- One row for each copy that exists or has to be made. Like blob_locations it
-- has no references: the rows are needed to remove the bytes afterwards.
CREATE TABLE blob_copies (
	tenant_id UUID NOT NULL,
	repository_id UUID NOT NULL,
	storage_id TEXT NOT NULL,
	zone_id UUID NOT NULL REFERENCES storage_zones(zone_id),
	-- What is there. It is a copy of the file only while the generation is that
	-- of blob_locations; an older one stays until the new one has been made
	object_key TEXT NOT NULL DEFAULT '', -- '': nothing yet
	generation UUID,
	size BIGINT NOT NULL DEFAULT 0,
	stored_at TIMESTAMPTZ,
	state VARCHAR(10) NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'stored')),
	behind BOOLEAN NOT NULL DEFAULT false, -- of a file that was there before: after new files
	waiting_since TIMESTAMPTZ NOT NULL DEFAULT now(),
	attempts INTEGER NOT NULL DEFAULT 0,
	next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	lease_until TIMESTAMPTZ, -- a server is copying
	last_error TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (tenant_id, repository_id, storage_id, zone_id),
	CHECK (state = 'waiting' OR object_key <> '')
);
CREATE INDEX idx_blob_copies_due ON blob_copies (zone_id, behind, next_attempt_at) WHERE state = 'waiting';
CREATE INDEX idx_blob_copies_zone ON blob_copies (zone_id, tenant_id, repository_id, storage_id);
-- Backups look up what a folder holds
CREATE INDEX idx_blob_copies_object ON blob_copies (zone_id, object_key) WHERE object_key <> '';
-- To find what is waiting the longest
CREATE INDEX idx_blob_copies_age ON blob_copies (zone_id, waiting_since) WHERE state = 'waiting';

-- The bytes are of a copy: uploads and moves of the file do not wait for them
ALTER TABLE blob_pending ADD COLUMN is_copy BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE storage_zones
	-- When the files of the zone were last compared with the copies that should
	-- be there. NULL: to be done now
	ADD COLUMN copies_checked_at TIMESTAMPTZ,
	-- When files of the zone were last read from a copy, because of a failure
	ADD COLUMN read_from_copies_at TIMESTAMPTZ;

-- Reading every file of a zone, and repairing it from its other places.
CREATE TABLE zone_checks (
	zone_id UUID PRIMARY KEY REFERENCES storage_zones(zone_id) ON DELETE CASCADE,
	state VARCHAR(10) NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'done', 'stopped')),
	phase VARCHAR(10) NOT NULL DEFAULT 'files' CHECK (phase IN ('files', 'copies')),
	after_file TEXT NOT NULL DEFAULT '', -- the last one that was checked: the IDs of its key, with a slash between
	files_checked BIGINT NOT NULL DEFAULT 0,
	files_repaired BIGINT NOT NULL DEFAULT 0,
	files_lost BIGINT NOT NULL DEFAULT 0, -- damaged or missing, without a good copy
	last_error TEXT NOT NULL DEFAULT '',
	attempts INTEGER NOT NULL DEFAULT 0,
	next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	started_by VARCHAR(255) NOT NULL DEFAULT '',
	started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	finished_at TIMESTAMPTZ
);

-- Copies between zones can be used once every running server knows them
ALTER TABLE storage_servers ADD COLUMN copies BOOLEAN NOT NULL DEFAULT false;

-- The storage nodes from before zones: a node that is being replaced by a zone,
-- and files that still have to be copied to the nodes.
ALTER TABLE replication_nodes
	ADD COLUMN zone_id UUID REFERENCES storage_zones(zone_id) ON DELETE SET NULL,
	ADD COLUMN converting_since TIMESTAMPTZ;
CREATE TABLE node_copies_waiting (
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	repository_id UUID NOT NULL,
	storage_id TEXT NOT NULL,
	node_ids TEXT[] NOT NULL, -- that did not get it
	attempts INTEGER NOT NULL DEFAULT 0,
	next_attempt_at TIMESTAMPTZ NOT NULL,
	waiting_since TIMESTAMPTZ NOT NULL DEFAULT now(),
	PRIMARY KEY (tenant_id, repository_id, storage_id)
);
CREATE INDEX idx_node_copies_waiting_due ON node_copies_waiting (next_attempt_at);

-- Started by a move to another zone: copies in zones are not recalled
ALTER TABLE copy_recalls ADD COLUMN nodes_only BOOLEAN NOT NULL DEFAULT false;
