DROP TABLE zone_check_findings;
DROP INDEX idx_blob_locations_key;
DROP INDEX idx_blob_copies_key;
UPDATE zone_checks SET state = 'stopped', phase = 'copies', finished_at = now() WHERE phase = 'listing' AND state = 'open';
UPDATE zone_checks SET phase = 'copies' WHERE phase = 'listing';
ALTER TABLE zone_checks DROP COLUMN files_unknown, DROP COLUMN listed,
	DROP CONSTRAINT zone_checks_phase_check,
	ADD CONSTRAINT zone_checks_phase_check CHECK (phase IN ('files', 'copies'));
ALTER TABLE blob_locations DROP COLUMN zone_since;
