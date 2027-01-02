-- Copies of files in other storage zones (internal/zones/copies.go).

-- Where a zone copies its files to. A confined zone copies only to confined ones.
CREATE TABLE zone_copy_targets (
	zone_id UUID NOT NULL REFERENCES storage_zones(zone_id) ON DELETE CASCADE,
	target_zone_id UUID NOT NULL REFERENCES storage_zones(zone_id),
	created_by VARCHAR(255) NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	PRIMARY KEY (zone_id, target_zone_id),
	CHECK (zone_id <> target_zone_id)
);
CREATE INDEX idx_zone_copy_targets_target ON zone_copy_targets (target_zone_id);

-- One row for each zone that is, or was, a target.
CREATE TABLE zone_copying (
	zone_id UUID PRIMARY KEY REFERENCES storage_zones(zone_id) ON DELETE CASCADE,
	check_due_at TIMESTAMPTZ NOT NULL DEFAULT now(), -- when files and copies are compared again
	failures INTEGER NOT NULL DEFAULT 0, -- since the last copy that succeeded
	paused_until TIMESTAMPTZ, -- the zone does not take copies; tried again then
	last_error TEXT NOT NULL DEFAULT '',
	failed_at TIMESTAMPTZ
);

-- The copy of a file in a target. No reference to the repository: the row is
-- needed to remove the copy after it is gone.
CREATE TABLE blob_copies (
	tenant_id UUID NOT NULL,
	repository_id UUID NOT NULL,
	storage_id TEXT NOT NULL,
	zone_id UUID NOT NULL REFERENCES storage_zones(zone_id), -- the target
	-- What is there; NULL: nothing yet. It is a copy of the file as it is now if
	-- size and sha256 are those in blob_locations
	object_key TEXT,
	size BIGINT,
	sha256 TEXT,
	stored_at TIMESTAMPTZ,
	-- waiting: to be copied, again if object_key is set
	state VARCHAR(10) NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'stored')),
	backfill BOOLEAN NOT NULL DEFAULT false, -- new files go first
	waiting_since TIMESTAMPTZ NOT NULL DEFAULT now(),
	attempts INTEGER NOT NULL DEFAULT 0,
	next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	lease_until TIMESTAMPTZ, -- a server is working on it
	last_error TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (tenant_id, repository_id, storage_id, zone_id),
	CHECK ((object_key IS NULL) = (size IS NULL) AND (object_key IS NULL) = (sha256 IS NULL)),
	CHECK (state = 'waiting' OR object_key IS NOT NULL)
);
CREATE INDEX idx_blob_copies_waiting ON blob_copies (zone_id, backfill, next_attempt_at) WHERE state = 'waiting';
CREATE INDEX idx_blob_copies_object ON blob_copies (zone_id, object_key);

-- The bytes are, or were to be, a copy and not the file itself.
ALTER TABLE blob_pending ADD COLUMN copy BOOLEAN NOT NULL DEFAULT false;

-- Zones can copy once every running server knows copies.
ALTER TABLE storage_servers ADD COLUMN copies BOOLEAN NOT NULL DEFAULT false;
