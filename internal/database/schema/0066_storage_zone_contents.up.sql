-- What the report about stored files needs to know.

-- Since when a file is in its zone; stored_at stays the time of the upload when
-- a file is moved. NULL: recorded by an older version.
ALTER TABLE blob_locations ADD COLUMN zone_since TIMESTAMPTZ;

-- After reading every file, a check also lists what is in the zone.
ALTER TABLE zone_checks DROP CONSTRAINT zone_checks_phase_check,
	ADD CONSTRAINT zone_checks_phase_check CHECK (phase IN ('files', 'copies', 'listing')),
	ADD COLUMN files_unknown BIGINT NOT NULL DEFAULT 0, -- that no row mentions
	ADD COLUMN listed BOOLEAN NOT NULL DEFAULT false; -- whether the zone was listed: checks before this version did not

-- What the latest check of a zone found and could not repair.
CREATE TABLE zone_check_findings (
	finding_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	zone_id UUID NOT NULL REFERENCES storage_zones(zone_id) ON DELETE CASCADE,
	problem VARCHAR(10) NOT NULL CHECK (problem IN ('lost', 'unknown')),
	-- Of an unknown file in an object store nobody can tell: its name is random
	tenant_id UUID,
	repository_id UUID,
	storage_id TEXT NOT NULL DEFAULT '', -- of a lost file
	generation UUID, -- of a lost file: once it is written again, this is settled
	object_key TEXT NOT NULL,
	found_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- To look up whether a listed file is known
CREATE INDEX idx_blob_locations_key ON blob_locations (object_key);
CREATE INDEX idx_blob_copies_key ON blob_copies (object_key);

CREATE INDEX idx_zone_check_findings_zone ON zone_check_findings (zone_id, tenant_id);
